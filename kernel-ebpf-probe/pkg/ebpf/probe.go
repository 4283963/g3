package ebpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/g3/kernel-ebpf-probe/pkg/config"
	"go.uber.org/zap"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" bpf ../bpf/tc_probe.c

type PacketEvent struct {
	Timestamp uint64
	PID       uint32
	UID       uint32
	Comm      string
	IPVersion uint8
	Protocol  uint8
	SrcAddr   net.IP
	DstAddr   net.IP
	SrcPort   uint16
	DstPort   uint16
	Payload   []byte
}

type EventHandler func(*PacketEvent)

type BPFStats struct {
	EventsTotal           uint64
	EventsDroppedRingbuf  uint64
	EventsSampled         uint64
	EventsFiltered        uint64
	PayloadTruncated      uint64
	PacketsBlocked        uint64
}

type RuntimeConfig struct {
	SampleRate      uint32
	MaxPayloadSize  uint32
	Enabled         bool
	BlockingEnabled bool
}

type BlockEntry struct {
	IP            net.IP
	BlockedAt     uint64
	ExpireAt      uint64
	BlockReason   uint32
	BlockedPackets uint32
}

type BlockReason uint32

const (
	BlockReasonSQLInjection BlockReason = 1
	BlockReasonXSS          BlockReason = 2
	BlockReasonRCE          BlockReason = 3
	BlockReasonBruteForce   BlockReason = 4
	BlockReasonManual       BlockReason = 99
)

type Probe struct {
	cfg           *config.ProbeConfig
	logger        *zap.Logger
	objs          *bpfObjects
	links         []link.Link
	rb            *ringbuf.Reader
	handler       EventHandler
	stopChan      chan struct{}
	statsStopChan chan struct{}
	wg            sync.WaitGroup
	running       bool
	mu            sync.Mutex
	workerPool    []chan []byte
	workerCount   int
	batchSize     int
}

func NewProbe(cfg *config.ProbeConfig, logger *zap.Logger) *Probe {
	workerCount := runtime.NumCPU() * 2
	if workerCount > 8 {
		workerCount = 8
	}

	return &Probe{
		cfg:           cfg,
		logger:        logger,
		stopChan:      make(chan struct{}),
		statsStopChan: make(chan struct{}),
		workerCount:   workerCount,
		batchSize:     500,
	}
}

func (p *Probe) Load() error {
	var err error
	p.objs, err = loadBpf()
	if err != nil {
		return fmt.Errorf("failed to load eBPF objects: %w", err)
	}

	if err := p.populateTargetPorts(); err != nil {
		return fmt.Errorf("failed to populate target ports: %w", err)
	}

	if err := p.populateTargetCIDRs(); err != nil {
		return fmt.Errorf("failed to populate target CIDRs: %w", err)
	}

	if err := p.initRuntimeConfig(); err != nil {
		return fmt.Errorf("failed to init runtime config: %w", err)
	}

	p.initWorkerPool()
	return nil
}

func (p *Probe) initRuntimeConfig() error {
	key := uint32(0)
	cfg := struct {
		SampleRate      uint32
		MaxPayloadSize  uint32
		Enabled         uint32
		BlockingEnabled uint32
	}{
		SampleRate:      uint32(p.cfg.SampleRate),
		MaxPayloadSize:  uint32(p.cfg.MaxPayloadSize),
		Enabled:         1,
		BlockingEnabled: 0,
	}
	if p.cfg.BlockingEnabled {
		cfg.BlockingEnabled = 1
	}

	if err := p.objs.ConfigMap.Put(&key, &cfg); err != nil {
		return fmt.Errorf("failed to set runtime config: %w", err)
	}

	p.logger.Info("Runtime config initialized",
		zap.Uint32("sample_rate", cfg.SampleRate),
		zap.Uint32("max_payload", cfg.MaxPayloadSize),
		zap.Bool("blocking_enabled", p.cfg.BlockingEnabled),
	)
	return nil
}

func (p *Probe) SetRuntimeConfig(cfg *RuntimeConfig) error {
	key := uint32(0)
	bpfCfg := struct {
		SampleRate      uint32
		MaxPayloadSize  uint32
		Enabled         uint32
		BlockingEnabled uint32
	}{
		SampleRate:      cfg.SampleRate,
		MaxPayloadSize:  cfg.MaxPayloadSize,
		Enabled:         0,
		BlockingEnabled: 0,
	}
	if cfg.Enabled {
		bpfCfg.Enabled = 1
	}
	if cfg.BlockingEnabled {
		bpfCfg.BlockingEnabled = 1
	}

	if err := p.objs.ConfigMap.Put(&key, &bpfCfg); err != nil {
		return fmt.Errorf("failed to update runtime config: %w", err)
	}

	p.logger.Info("Runtime config updated",
		zap.Uint32("sample_rate", bpfCfg.SampleRate),
		zap.Uint32("max_payload", bpfCfg.MaxPayloadSize),
		zap.Bool("enabled", cfg.Enabled),
		zap.Bool("blocking_enabled", cfg.BlockingEnabled),
	)
	return nil
}

func (p *Probe) GetStats() (*BPFStats, error) {
	key := uint32(0)
	var totalStats BPFStats

	for cpu := 0; cpu < runtime.NumCPU(); cpu++ {
		var stats struct {
			EventsTotal          uint64
			EventsDroppedRingbuf uint64
			EventsSampled        uint64
			EventsFiltered       uint64
			PayloadTruncated     uint64
			PacketsBlocked       uint64
		}

		if err := p.objs.StatsMap.Lookup(&key, &stats); err != nil {
			continue
		}

		totalStats.EventsTotal += stats.EventsTotal
		totalStats.EventsDroppedRingbuf += stats.EventsDroppedRingbuf
		totalStats.EventsSampled += stats.EventsSampled
		totalStats.EventsFiltered += stats.EventsFiltered
		totalStats.PayloadTruncated += stats.PayloadTruncated
		totalStats.PacketsBlocked += stats.PacketsBlocked
	}

	return &totalStats, nil
}

func (p *Probe) BlockIP(ip net.IP, reason BlockReason, duration time.Duration) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("only IPv4 is supported")
	}

	key := binary.LittleEndian.Uint32(ip4)
	now := uint64(time.Now().UnixNano())

	entry := struct {
		BlockedAt      uint64
		ExpireAt       uint64
		BlockReason    uint32
		BlockedPackets uint32
	}{
		BlockedAt:   now,
		BlockReason: uint32(reason),
	}

	if duration > 0 {
		entry.ExpireAt = now + uint64(duration.Nanoseconds())
	}

	if err := p.objs.BlockedIps.Put(&key, &entry); err != nil {
		return fmt.Errorf("failed to block IP %s: %w", ip, err)
	}

	p.logger.Info("IP blocked",
		zap.String("ip", ip.String()),
		zap.Uint32("reason", uint32(reason)),
		zap.Duration("duration", duration),
	)
	return nil
}

func (p *Probe) UnblockIP(ip net.IP) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("only IPv4 is supported")
	}

	key := binary.LittleEndian.Uint32(ip4)
	if err := p.objs.BlockedIps.Delete(&key); err != nil {
		return fmt.Errorf("failed to unblock IP %s: %w", ip, err)
	}

	p.logger.Info("IP unblocked", zap.String("ip", ip.String()))
	return nil
}

func (p *Probe) IsIPBlocked(ip net.IP) (bool, *BlockEntry, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return false, nil, fmt.Errorf("only IPv4 is supported")
	}

	key := binary.LittleEndian.Uint32(ip4)
	var entry struct {
		BlockedAt      uint64
		ExpireAt       uint64
		BlockReason    uint32
		BlockedPackets uint32
	}

	if err := p.objs.BlockedIps.Lookup(&key, &entry); err != nil {
		return false, nil, nil
	}

	return true, &BlockEntry{
		IP:             ip,
		BlockedAt:      entry.BlockedAt,
		ExpireAt:       entry.ExpireAt,
		BlockReason:    entry.BlockReason,
		BlockedPackets: entry.BlockedPackets,
	}, nil
}

func (p *Probe) GetBlockedIPs() ([]*BlockEntry, error) {
	var entries []*BlockEntry

	iter := p.objs.BlockedIps.Iterate()
	var key uint32
	var entry struct {
		BlockedAt      uint64
		ExpireAt       uint64
		BlockReason    uint32
		BlockedPackets uint32
	}

	for iter.Next(&key, &entry) {
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, key)

		entries = append(entries, &BlockEntry{
			IP:             ip,
			BlockedAt:      entry.BlockedAt,
			ExpireAt:       entry.ExpireAt,
			BlockReason:    entry.BlockReason,
			BlockedPackets: entry.BlockedPackets,
		})
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate blocked IPs: %w", err)
	}

	return entries, nil
}

func (p *Probe) EnableBlocking(enabled bool) error {
	return p.SetRuntimeConfig(&RuntimeConfig{
		BlockingEnabled: enabled,
	})
}

func (p *Probe) initWorkerPool() {
	p.workerPool = make([]chan []byte, p.workerCount)
	for i := 0; i < p.workerCount; i++ {
		p.workerPool[i] = make(chan []byte, p.batchSize*2)
		p.wg.Add(1)
		go p.worker(i, p.workerPool[i])
	}
}

func (p *Probe) worker(id int, jobs <-chan []byte) {
	defer p.wg.Done()

	for data := range jobs {
		event := p.parseEvent(data)
		if event != nil && p.handler != nil {
			p.handler(event)
		}
	}
}

func (p *Probe) populateTargetPorts() error {
	for _, port := range p.cfg.TargetPorts {
		key := uint16(port)
		value := uint32(1)
		if err := p.objs.TargetPorts.Put(&key, &value); err != nil {
			return fmt.Errorf("failed to add port %d: %w", port, err)
		}
		p.logger.Debug("Added target port", zap.Int("port", port))
	}
	return nil
}

func (p *Probe) populateTargetCIDRs() error {
	for _, cidr := range p.cfg.TargetCIDRs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("invalid CIDR %s: %w", cidr, err)
		}

		ones, _ := ipNet.Mask.Size()
		ip := ipNet.IP.To4()
		if ip == nil {
			continue
		}

		var key [4]uint32
		key[0] = uint32(ones)
		key[1] = binary.LittleEndian.Uint32(ip)

		value := uint32(1)
		if err := p.objs.TargetCidrs.Put(&key, &value); err != nil {
			return fmt.Errorf("failed to add CIDR %s: %w", cidr, err)
		}
		p.logger.Debug("Added target CIDR", zap.String("cidr", cidr))
	}
	return nil
}

func (p *Probe) Attach() error {
	iface, err := net.InterfaceByName(p.cfg.Interface)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %w", p.cfg.Interface, err)
	}

	tcLink, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   p.objs.TcIngress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		return fmt.Errorf("failed to attach TC ingress: %w", err)
	}
	p.links = append(p.links, tcLink)
	p.logger.Info("Attached TC ingress hook", zap.String("interface", p.cfg.Interface))

	kprobeLink, err := link.Kprobe("tcp_sendmsg", p.objs.TcpSendmsg, nil)
	if err != nil {
		p.logger.Warn("Failed to attach tcp_sendmsg kprobe", zap.Error(err))
	} else {
		p.links = append(p.links, kprobeLink)
		p.logger.Info("Attached tcp_sendmsg kprobe")
	}

	return nil
}

func (p *Probe) Start(handler EventHandler) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("probe already running")
	}

	p.handler = handler

	var err error
	p.rb, err = ringbuf.NewReader(p.objs.Events)
	if err != nil {
		return fmt.Errorf("failed to create ring buffer reader: %w", err)
	}

	p.running = true
	p.wg.Add(1)
	go p.eventLoop()
	p.wg.Add(1)
	go p.statsReporter()

	p.logger.Info("eBPF probe started",
		zap.Int("worker_count", p.workerCount),
		zap.Int("batch_size", p.batchSize),
	)
	return nil
}

func (p *Probe) eventLoop() {
	defer p.wg.Done()
	defer func() {
		for _, ch := range p.workerPool {
			close(ch)
		}
	}()

	nextWorker := 0
	for {
		select {
		case <-p.stopChan:
			return
		default:
			record, err := p.rb.Read()
			if err != nil {
				select {
				case <-p.stopChan:
					return
				default:
				}
				if err == ringbuf.ErrClosed {
					return
				}
				p.logger.Error("Error reading from ring buffer", zap.Error(err))
				continue
			}

			data := make([]byte, len(record.RawSample))
			copy(data, record.RawSample)

			worker := p.workerPool[nextWorker%p.workerCount]
			select {
			case worker <- data:
			default:
				p.logger.Warn("Worker channel full, dropping event",
					zap.Int("worker_id", nextWorker%p.workerCount),
				)
			}
			nextWorker++
		}
	}
}

func (p *Probe) statsReporter() {
	defer p.wg.Done()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	var lastStats *BPFStats
	for {
		select {
		case <-p.statsStopChan:
			return
		case <-ticker.C:
			stats, err := p.GetStats()
			if err != nil {
				p.logger.Warn("Failed to get BPF stats", zap.Error(err))
				continue
			}

			dropRate := 0.0
			if stats.EventsTotal > 0 {
				dropRate = float64(stats.EventsDroppedRingbuf) / float64(stats.EventsTotal) * 100
			}

			if lastStats != nil {
				p.logger.Info("BPF probe stats",
					zap.Uint64("total_events", stats.EventsTotal-lastStats.EventsTotal),
					zap.Uint64("dropped", stats.EventsDroppedRingbuf-lastStats.EventsDroppedRingbuf),
					zap.Uint64("sampled", stats.EventsSampled-lastStats.EventsSampled),
					zap.Uint64("filtered", stats.EventsFiltered-lastStats.EventsFiltered),
					zap.Uint64("truncated", stats.PayloadTruncated-lastStats.PayloadTruncated),
					zap.Uint64("blocked", stats.PacketsBlocked-lastStats.PacketsBlocked),
					zap.Float64("drop_rate_pct", dropRate),
				)

				if dropRate > 10 {
					p.logger.Warn("High ring buffer drop rate detected",
						zap.Float64("drop_rate_pct", dropRate),
					)
				}
			}
			lastStats = stats
		}
	}
}

func (p *Probe) parseEvent(data []byte) *PacketEvent {
	if len(data) < 32 {
		return nil
	}

	event := &PacketEvent{
		Timestamp: binary.LittleEndian.Uint64(data[0:8]),
		PID:       binary.LittleEndian.Uint32(data[8:12]),
		UID:       binary.LittleEndian.Uint32(data[12:16]),
	}

	comm := make([]byte, 16)
	copy(comm, data[16:32])
	event.Comm = string(comm[:clen(comm)])

	event.IPVersion = data[32]
	event.Protocol = data[33]
	event.SrcAddr = make(net.IP, 4)
	binary.LittleEndian.PutUint32(event.SrcAddr, binary.LittleEndian.Uint32(data[36:40]))
	event.DstAddr = make(net.IP, 4)
	binary.LittleEndian.PutUint32(event.DstAddr, binary.LittleEndian.Uint32(data[40:44]))
	event.SrcPort = binary.LittleEndian.Uint16(data[44:46])
	event.DstPort = binary.LittleEndian.Uint16(data[46:48])

	payloadLen := binary.LittleEndian.Uint32(data[48:52])
	if payloadLen > 0 && int(52+payloadLen) <= len(data) {
		event.Payload = make([]byte, payloadLen)
		copy(event.Payload, data[52:52+payloadLen])
	}

	return event
}

func clen(s []byte) int {
	for i, c := range s {
		if c == 0 {
			return i
		}
	}
	return len(s)
}

func (p *Probe) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return
	}

	close(p.stopChan)
	close(p.statsStopChan)

	if p.rb != nil {
		p.rb.Close()
	}

	p.wg.Wait()

	for _, l := range p.links {
		l.Close()
	}
	p.links = nil

	if p.objs != nil {
		p.objs.Close()
	}

	p.running = false
	p.logger.Info("eBPF probe stopped")
}

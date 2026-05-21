package reader

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/g3/audit-analyzer/pkg/models"
	"go.uber.org/zap"
)

type RingBufferReader struct {
	path        string
	logger      *zap.Logger
	rb          *ringbuf.Reader
	out         chan *models.RawPacket
	workerCount int
	batchSize   int
	workers     []chan []byte
	wg          sync.WaitGroup
	stats       *ReaderStats
	statsMu     sync.Mutex
}

type ReaderStats struct {
	TotalRead      uint64
	Parsed         uint64
	DroppedChannel uint64
	LastReport     time.Time
}

func NewRingBufferReader(path string, logger *zap.Logger) *RingBufferReader {
	workerCount := 4
	return &RingBufferReader{
		path:        path,
		logger:      logger,
		out:         make(chan *models.RawPacket, 50000),
		workerCount: workerCount,
		batchSize:   1000,
		workers:     make([]chan []byte, workerCount),
		stats:       &ReaderStats{LastReport: time.Now()},
	}
}

func (r *RingBufferReader) Start(ctx context.Context) error {
	var err error
	r.rb, err = ringbuf.NewReader(nil)
	if err != nil {
		return fmt.Errorf("failed to open ring buffer: %w", err)
	}

	for i := 0; i < r.workerCount; i++ {
		r.workers[i] = make(chan []byte, r.batchSize*2)
		r.wg.Add(1)
		go r.worker(ctx, i, r.workers[i])
	}

	r.logger.Info("Ring buffer reader started",
		zap.String("path", r.path),
		zap.Int("worker_count", r.workerCount),
		zap.Int("batch_size", r.batchSize),
	)

	go r.readLoop(ctx)
	go r.statsReporter(ctx)
	return nil
}

func (r *RingBufferReader) readLoop(ctx context.Context) {
	defer func() {
		for _, ch := range r.workers {
			close(ch)
		}
		r.wg.Wait()
		close(r.out)
		r.rb.Close()
	}()

	nextWorker := 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
			record, err := r.rb.Read()
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if err == ringbuf.ErrClosed {
					return
				}
				r.logger.Error("Error reading from ring buffer", zap.Error(err))
				continue
			}

			r.statsMu.Lock()
			r.stats.TotalRead++
			r.statsMu.Unlock()

			data := make([]byte, len(record.RawSample))
			copy(data, record.RawSample)

			worker := r.workers[nextWorker%r.workerCount]
			select {
			case worker <- data:
			default:
				r.statsMu.Lock()
				r.stats.DroppedChannel++
				r.statsMu.Unlock()
				r.logger.Warn("Worker channel full, dropping",
					zap.Int("worker", nextWorker%r.workerCount),
				)
			}
			nextWorker++
		}
	}
}

func (r *RingBufferReader) worker(ctx context.Context, id int, jobs <-chan []byte) {
	defer r.wg.Done()

	for data := range jobs {
		packet := r.parseRawPacket(data)
		if packet != nil {
			r.statsMu.Lock()
			r.stats.Parsed++
			r.statsMu.Unlock()

			select {
			case r.out <- packet:
			default:
				r.statsMu.Lock()
				r.stats.DroppedChannel++
				r.statsMu.Unlock()
			}
		}
	}
}

func (r *RingBufferReader) statsReporter(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.statsMu.Lock()
			now := time.Now()
			elapsed := now.Sub(r.stats.LastReport).Seconds()
			if elapsed > 0 {
				readPerSec := float64(r.stats.TotalRead) / elapsed
				parsePerSec := float64(r.stats.Parsed) / elapsed
				r.logger.Info("Ring buffer reader stats",
					zap.Uint64("total_read", r.stats.TotalRead),
					zap.Uint64("parsed", r.stats.Parsed),
					zap.Uint64("dropped", r.stats.DroppedChannel),
					zap.Float64("read_per_sec", readPerSec),
					zap.Float64("parse_per_sec", parsePerSec),
					zap.Int("output_channel_len", len(r.out)),
				)
			}
			r.statsMu.Unlock()
		}
	}
}

func (r *RingBufferReader) parseRawPacket(data []byte) *models.RawPacket {
	if len(data) < 52 {
		return nil
	}

	timestamp := time.Unix(0, int64(littleEndianUint64(data[0:8])))
	pid := littleEndianUint32(data[8:12])
	uid := littleEndianUint32(data[12:16])

	comm := make([]byte, 16)
	copy(comm, data[16:32])
	commStr := string(comm[:clen(comm)])

	ipVersion := data[32]
	protocol := data[33]

	srcIP := make(net.IP, 4)
	littleEndianPutUint32(srcIP, littleEndianUint32(data[36:40]))
	dstIP := make(net.IP, 4)
	littleEndianPutUint32(dstIP, littleEndianUint32(data[40:44]))

	srcPort := littleEndianUint16(data[44:46])
	dstPort := littleEndianUint16(data[46:48])

	payloadLen := littleEndianUint32(data[48:52])
	var payload []byte
	if payloadLen > 0 && int(52+payloadLen) <= len(data) {
		payload = data[52 : 52+payloadLen]
	}

	protoStr := "unknown"
	switch protocol {
	case 6:
		protoStr = "tcp"
	case 17:
		protoStr = "udp"
	}

	return &models.RawPacket{
		Timestamp: timestamp,
		PID:       pid,
		UID:       uid,
		Comm:      commStr,
		SrcIP:     srcIP.String(),
		DstIP:     dstIP.String(),
		SrcPort:   srcPort,
		DstPort:   dstPort,
		Protocol:  protoStr,
		Payload:   payload,
	}
}

func (r *RingBufferReader) Output() <-chan *models.RawPacket {
	return r.out
}

func (r *RingBufferReader) Stop() {
	if r.rb != nil {
		r.rb.Close()
	}
}

func littleEndianUint64(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func littleEndianUint32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func littleEndianUint16(b []byte) uint16 {
	return uint16(b[0]) | uint16(b[1])<<8
}

func littleEndianPutUint32(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

func clen(s []byte) int {
	for i, c := range s {
		if c == 0 {
			return i
		}
	}
	return len(s)
}

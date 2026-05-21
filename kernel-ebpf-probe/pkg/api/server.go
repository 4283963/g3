package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/g3/kernel-ebpf-probe/pkg/ebpf"
	"go.uber.org/zap"
)

type Server struct {
	probe  *ebpf.Probe
	logger *zap.Logger
	mux    *http.ServeMux
	server *http.Server
}

func NewServer(probe *ebpf.Probe, logger *zap.Logger, addr string) *Server {
	s := &Server{
		probe:  probe,
		logger: logger,
		mux:    http.NewServeMux(),
	}

	s.mux.HandleFunc("/api/v1/block/ip", s.handleBlockIP)
	s.mux.HandleFunc("/api/v1/unblock/ip", s.handleUnblockIP)
	s.mux.HandleFunc("/api/v1/blocked", s.handleGetBlockedIPs)
	s.mux.HandleFunc("/api/v1/block/enable", s.handleEnableBlocking)
	s.mux.HandleFunc("/api/v1/stats", s.handleGetStats)
	s.mux.HandleFunc("/api/v1/config", s.handleSetConfig)

	s.server = &http.Server{
		Addr:    addr,
		Handler: s.mux,
	}

	return s
}

func (s *Server) Start() error {
	s.logger.Info("Management API server starting",
		zap.String("addr", s.server.Addr),
	)
	return s.server.ListenAndServe()
}

func (s *Server) Stop() error {
	s.logger.Info("Management API server stopping")
	return s.server.Close()
}

type BlockIPRequest struct {
	IP       string `json:"ip"`
	Reason   uint32 `json:"reason"`
	Duration string `json:"duration"`
}

func (s *Server) handleBlockIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req BlockIPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ip := net.ParseIP(req.IP)
	if ip == nil {
		http.Error(w, "invalid IP address", http.StatusBadRequest)
		return
	}

	var duration time.Duration
	if req.Duration != "" {
		var err error
		duration, err = time.ParseDuration(req.Duration)
		if err != nil {
			http.Error(w, "invalid duration", http.StatusBadRequest)
			return
		}
	}

	if err := s.probe.BlockIP(ip, ebpf.BlockReason(req.Reason), duration); err != nil {
		s.logger.Error("Failed to block IP",
			zap.String("ip", req.IP),
			zap.Error(err),
		)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":   "blocked",
		"ip":       req.IP,
		"reason":   req.Reason,
		"duration": duration.String(),
	})
}

func (s *Server) handleUnblockIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ip := net.ParseIP(req.IP)
	if ip == nil {
		http.Error(w, "invalid IP address", http.StatusBadRequest)
		return
	}

	if err := s.probe.UnblockIP(ip); err != nil {
		s.logger.Error("Failed to unblock IP",
			zap.String("ip", req.IP),
			zap.Error(err),
		)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "unblocked",
		"ip":     req.IP,
	})
}

func (s *Server) handleGetBlockedIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	entries, err := s.probe.GetBlockedIPs()
	if err != nil {
		s.logger.Error("Failed to get blocked IPs", zap.Error(err))
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	result := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		result = append(result, map[string]interface{}{
			"ip":              e.IP.String(),
			"blocked_at":      time.Unix(0, int64(e.BlockedAt)).UTC().Format(time.RFC3339),
			"expire_at":       time.Unix(0, int64(e.ExpireAt)).UTC().Format(time.RFC3339),
			"block_reason":    e.BlockReason,
			"blocked_packets": e.BlockedPackets,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":     len(result),
		"blocked_ips": result,
	})
}

func (s *Server) handleEnableBlocking(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := s.probe.EnableBlocking(req.Enabled); err != nil {
		s.logger.Error("Failed to set blocking state",
			zap.Bool("enabled", req.Enabled),
			zap.Error(err),
		)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "ok",
		"enabled": req.Enabled,
	})
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats, err := s.probe.GetStats()
	if err != nil {
		s.logger.Error("Failed to get stats", zap.Error(err))
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

func (s *Server) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SampleRate      string `json:"sample_rate"`
		MaxPayloadSize  string `json:"max_payload_size"`
		Enabled         *bool  `json:"enabled"`
		BlockingEnabled *bool  `json:"blocking_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	cfg, err := s.probe.GetStats()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	runtimeCfg := &ebpf.RuntimeConfig{}

	if req.SampleRate != "" {
		sr, err := strconv.ParseUint(req.SampleRate, 10, 32)
		if err != nil {
			http.Error(w, "invalid sample_rate", http.StatusBadRequest)
			return
		}
		runtimeCfg.SampleRate = uint32(sr)
	}

	if req.MaxPayloadSize != "" {
		mp, err := strconv.ParseUint(req.MaxPayloadSize, 10, 32)
		if err != nil {
			http.Error(w, "invalid max_payload_size", http.StatusBadRequest)
			return
		}
		runtimeCfg.MaxPayloadSize = uint32(mp)
	}

	if req.Enabled != nil {
		runtimeCfg.Enabled = *req.Enabled
	}

	if req.BlockingEnabled != nil {
		runtimeCfg.BlockingEnabled = *req.BlockingEnabled
	}

	if err := s.probe.SetRuntimeConfig(runtimeCfg); err != nil {
		s.logger.Error("Failed to set runtime config", zap.Error(err))
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "ok",
	})
}

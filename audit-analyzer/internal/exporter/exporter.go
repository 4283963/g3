package exporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/g3/audit-analyzer/internal/config"
	"github.com/g3/audit-analyzer/pkg/models"
	"github.com/segmentio/kafka-go"
	"go.uber.org/zap"
)

type Exporter interface {
	Export(ctx context.Context, log *models.AuditLog) error
	Close() error
}

type CircuitBreakerState int32

const (
	StateClosed CircuitBreakerState = iota
	StateOpen
	StateHalfOpen
)

type KafkaExporter struct {
	cfg            *config.OutputConfig
	logger         *zap.Logger
	writer         *kafka.Writer
	circuitBreaker *CircuitBreaker
	stats          *ExporterStats
}

type ExporterStats struct {
	TotalExported    uint64
	TotalDropped     uint64
	TotalFailed      uint64
	InFlightRequests int32
}

type CircuitBreaker struct {
	state             atomic.Int32
	failureCount      atomic.Int32
	successCount      atomic.Int32
	lastFailureTime   atomic.Int64
	failureThreshold  int32
	successThreshold  int32
	openTimeout       time.Duration
	logger            *zap.Logger
}

func NewCircuitBreaker(failureThreshold, successThreshold int32, openTimeout time.Duration, logger *zap.Logger) *CircuitBreaker {
	cb := &CircuitBreaker{
		failureThreshold: failureThreshold,
		successThreshold: successThreshold,
		openTimeout:      openTimeout,
		logger:           logger,
	}
	cb.state.Store(int32(StateClosed))
	return cb
}

func (cb *CircuitBreaker) Allow() bool {
	state := CircuitBreakerState(cb.state.Load())

	switch state {
	case StateClosed:
		return true
	case StateOpen:
		if time.Now().UnixNano()-cb.lastFailureTime.Load() > int64(cb.openTimeout) {
			if cb.state.CompareAndSwap(int32(StateOpen), int32(StateHalfOpen)) {
				cb.logger.Info("Circuit breaker half-open")
				return true
			}
		}
		return false
	case StateHalfOpen:
		return true
	default:
		return true
	}
}

func (cb *CircuitBreaker) RecordSuccess() {
	state := CircuitBreakerState(cb.state.Load())
	if state == StateHalfOpen {
		if cb.successCount.Add(1) >= cb.successThreshold {
			cb.state.Store(int32(StateClosed))
			cb.failureCount.Store(0)
			cb.successCount.Store(0)
			cb.logger.Info("Circuit breaker closed")
		}
	} else {
		cb.failureCount.Store(0)
	}
}

func (cb *CircuitBreaker) RecordFailure() {
	cb.successCount.Store(0)
	if cb.failureCount.Add(1) >= cb.failureThreshold {
		prevState := cb.state.Swap(int32(StateOpen))
		if CircuitBreakerState(prevState) != StateOpen {
			cb.lastFailureTime.Store(time.Now().UnixNano())
			cb.logger.Warn("Circuit breaker opened",
				zap.Int32("failures", cb.failureThreshold),
			)
		}
	}
}

func NewKafkaExporter(cfg *config.OutputConfig, logger *zap.Logger) *KafkaExporter {
	return &KafkaExporter{
		cfg:    cfg,
		logger: logger,
		writer: &kafka.Writer{
			Addr:         kafka.TCP(cfg.KafkaBrokers),
			Topic:        cfg.KafkaTopic,
			Balancer:     &kafka.LeastBytes{},
			BatchSize:    cfg.BatchSize,
			BatchTimeout: time.Duration(cfg.FlushInterval) * time.Second,
			Async:        true,
			Completion: func(messages []kafka.Message, err error) {
				if err != nil {
					logger.Error("Kafka write batch failed", zap.Error(err))
				}
			},
		},
		circuitBreaker: NewCircuitBreaker(10, 3, 30*time.Second, logger),
		stats:          &ExporterStats{},
	}
}

func (e *KafkaExporter) Export(ctx context.Context, log *models.AuditLog) error {
	if !e.circuitBreaker.Allow() {
		atomic.AddUint64(&e.stats.TotalDropped, 1)
		return fmt.Errorf("circuit breaker open, dropping message")
	}

	data, err := json.Marshal(log)
	if err != nil {
		atomic.AddUint64(&e.stats.TotalFailed, 1)
		return fmt.Errorf("failed to marshal audit log: %w", err)
	}

	err = e.writer.WriteMessages(ctx, kafka.Message{
		Key:   []byte(log.ID),
		Value: data,
		Time:  log.Timestamp,
	})
	if err != nil {
		e.circuitBreaker.RecordFailure()
		atomic.AddUint64(&e.stats.TotalFailed, 1)
		return fmt.Errorf("failed to write to kafka: %w", err)
	}

	e.circuitBreaker.RecordSuccess()
	atomic.AddUint64(&e.stats.TotalExported, 1)
	return nil
}

func (e *KafkaExporter) Close() error {
	return e.writer.Close()
}

type StorageExporter struct {
	cfg             *config.OutputConfig
	logger          *zap.Logger
	client          *http.Client
	buffer          []*models.AuditLog
	bufferMu        sync.Mutex
	ticker          *time.Ticker
	circuitBreaker  *CircuitBreaker
	stats           *ExporterStats
	maxBufferSize   int
	dropPolicy      string
}

func NewStorageExporter(cfg *config.OutputConfig, logger *zap.Logger) *StorageExporter {
	maxBufferSize := cfg.BatchSize * 10
	if maxBufferSize > 50000 {
		maxBufferSize = 50000
	}

	e := &StorageExporter{
		cfg:    cfg,
		logger: logger,
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 100,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		buffer:         make([]*models.AuditLog, 0, cfg.BatchSize),
		ticker:         time.NewTicker(time.Duration(cfg.FlushInterval) * time.Second),
		circuitBreaker: NewCircuitBreaker(5, 2, 10*time.Second, logger),
		stats:          &ExporterStats{},
		maxBufferSize:  maxBufferSize,
		dropPolicy:     "oldest",
	}

	go e.flushLoop()
	return e
}

func (e *StorageExporter) Export(ctx context.Context, log *models.AuditLog) error {
	e.bufferMu.Lock()

	if len(e.buffer) >= e.maxBufferSize {
		switch e.dropPolicy {
		case "oldest":
			dropCount := len(e.buffer) - e.maxBufferSize + 1
			e.buffer = e.buffer[dropCount:]
			atomic.AddUint64(&e.stats.TotalDropped, uint64(dropCount))
			e.logger.Warn("Buffer overflow, dropping oldest entries", zap.Int("dropped", dropCount))
		case "newest":
			atomic.AddUint64(&e.stats.TotalDropped, 1)
			e.bufferMu.Unlock()
			return fmt.Errorf("buffer full, dropping new entry")
		}
	}

	e.buffer = append(e.buffer, log)
	shouldFlush := len(e.buffer) >= e.cfg.BatchSize
	e.bufferMu.Unlock()

	if shouldFlush {
		return e.flush()
	}

	return nil
}

func (e *StorageExporter) flushLoop() {
	for range e.ticker.C {
		if err := e.flush(); err != nil {
			e.logger.Error("Failed to flush buffer", zap.Error(err))
		}
	}
}

func (e *StorageExporter) flush() error {
	e.bufferMu.Lock()
	if len(e.buffer) == 0 {
		e.bufferMu.Unlock()
		return nil
	}

	batch := e.buffer
	e.buffer = make([]*models.AuditLog, 0, e.cfg.BatchSize)
	e.bufferMu.Unlock()

	if !e.circuitBreaker.Allow() {
		atomic.AddUint64(&e.stats.TotalDropped, uint64(len(batch)))
		e.logger.Warn("Circuit breaker open, dropping batch", zap.Int("size", len(batch)))
		return nil
	}

	atomic.AddInt32(&e.stats.InFlightRequests, 1)
	defer atomic.AddInt32(&e.stats.InFlightRequests, -1)

	data, err := json.Marshal(batch)
	if err != nil {
		atomic.AddUint64(&e.stats.TotalFailed, uint64(len(batch)))
		return fmt.Errorf("failed to marshal batch: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/audit/batch", e.cfg.StorageURL)
	req, err := http.NewRequest("POST", url, bytes.NewReader(data))
	if err != nil {
		atomic.AddUint64(&e.stats.TotalFailed, uint64(len(batch)))
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		e.circuitBreaker.RecordFailure()
		atomic.AddUint64(&e.stats.TotalFailed, uint64(len(batch)))
		return fmt.Errorf("failed to send batch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		e.circuitBreaker.RecordFailure()
		atomic.AddUint64(&e.stats.TotalFailed, uint64(len(batch)))
		return fmt.Errorf("storage engine returned status: %d", resp.StatusCode)
	}

	e.circuitBreaker.RecordSuccess()
	atomic.AddUint64(&e.stats.TotalExported, uint64(len(batch)))
	e.logger.Debug("Flushed batch", zap.Int("count", len(batch)))
	return nil
}

func (e *StorageExporter) Close() error {
	e.ticker.Stop()
	return e.flush()
}

type MultiExporter struct {
	exporters []Exporter
	logger    *zap.Logger
}

func NewMultiExporter(logger *zap.Logger, exporters ...Exporter) *MultiExporter {
	return &MultiExporter{
		exporters: exporters,
		logger:    logger,
	}
}

func (e *MultiExporter) Export(ctx context.Context, log *models.AuditLog) error {
	var lastErr error
	for _, exporter := range e.exporters {
		if err := exporter.Export(ctx, log); err != nil {
			e.logger.Error("Export failed", zap.Error(err))
			lastErr = err
		}
	}
	return lastErr
}

func (e *MultiExporter) Close() error {
	for _, exporter := range e.exporters {
		if err := exporter.Close(); err != nil {
			e.logger.Error("Failed to close exporter", zap.Error(err))
		}
	}
	return nil
}

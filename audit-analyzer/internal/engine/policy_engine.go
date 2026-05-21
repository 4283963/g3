package engine

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/g3/audit-analyzer/internal/detector"
	"go.uber.org/zap"
)

type BlockAction string

const (
	ActionBlock     BlockAction = "block"
	ActionAlert     BlockAction = "alert"
	ActionLogOnly   BlockAction = "log_only"
)

type PolicyAction struct {
	Action        BlockAction
	Duration      time.Duration
	MinConfidence float64
}

type DetectionPolicy struct {
	Type           detector.DetectionType
	Action         PolicyAction
	Description    string
	Enabled        bool
}

type BlockEvent struct {
	IP             net.IP
	Type           detector.DetectionType
	Reason         string
	MatchedPattern string
	Confidence     float64
	BlockedAt      time.Time
	Duration       time.Duration
}

type BlockManager interface {
	BlockIP(ctx context.Context, ip net.IP, reason string, duration time.Duration) error
	UnblockIP(ctx context.Context, ip net.IP) error
}

type PolicyEngine struct {
	logger       *zap.Logger
	detector     *detector.CompositeDetector
	blockManager BlockManager
	policies     map[detector.DetectionType]DetectionPolicy
	mu           sync.RWMutex
	alertChan    chan *BlockEvent
	blockedIPs   map[string]*BlockEvent
}

func NewPolicyEngine(logger *zap.Logger, blockManager BlockManager) *PolicyEngine {
	return &PolicyEngine{
		logger:       logger,
		detector:     detector.NewCompositeDetector(),
		blockManager: blockManager,
		policies:     make(map[detector.DetectionType]DetectionPolicy),
		alertChan:    make(chan *BlockEvent, 1000),
		blockedIPs:   make(map[string]*BlockEvent),
	}
}

func (e *PolicyEngine) SetDefaultPolicies() {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.policies[detector.DetectionSQLInjection] = DetectionPolicy{
		Type:        detector.DetectionSQLInjection,
		Enabled:     true,
		Description: "Block SQL injection attempts",
		Action: PolicyAction{
			Action:        ActionBlock,
			Duration:      24 * time.Hour,
			MinConfidence: 0.7,
		},
	}

	e.policies[detector.DetectionXSS] = DetectionPolicy{
		Type:        detector.DetectionXSS,
		Enabled:     true,
		Description: "Block XSS attempts",
		Action: PolicyAction{
			Action:        ActionBlock,
			Duration:      12 * time.Hour,
			MinConfidence: 0.8,
		},
	}

	e.policies[detector.DetectionRCE] = DetectionPolicy{
		Type:        detector.DetectionRCE,
		Enabled:     true,
		Description: "Block RCE attempts",
		Action: PolicyAction{
			Action:        ActionBlock,
			Duration:      72 * time.Hour,
			MinConfidence: 0.85,
		},
	}

	e.policies[detector.DetectionPathTraversal] = DetectionPolicy{
		Type:        detector.DetectionPathTraversal,
		Enabled:     true,
		Description: "Block path traversal attempts",
		Action: PolicyAction{
			Action:        ActionAlert,
			Duration:      0,
			MinConfidence: 0.7,
		},
	}

	e.logger.Info("Default security policies loaded",
		zap.Int("policy_count", len(e.policies)),
	)
}

func (e *PolicyEngine) SetPolicy(policy DetectionPolicy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policies[policy.Type] = policy
	e.logger.Info("Security policy updated",
		zap.String("type", string(policy.Type)),
		zap.Bool("enabled", policy.Enabled),
		zap.String("action", string(policy.Action.Action)),
	)
}

func (e *PolicyEngine) GetPolicies() []DetectionPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()

	policies := make([]DetectionPolicy, 0, len(e.policies))
	for _, p := range e.policies {
		policies = append(policies, p)
	}
	return policies
}

func (e *PolicyEngine) Process(ctx context.Context, ip net.IP, payload string) (*detector.DetectionResult, error) {
	if ip == nil || payload == "" {
		return nil, nil
	}

	result := e.detector.Detect(payload)
	if !result.Detected {
		return result, nil
	}

	e.mu.RLock()
	policy, ok := e.policies[result.Type]
	e.mu.RUnlock()

	if !ok || !policy.Enabled {
		e.logger.Debug("No matching policy or policy disabled",
			zap.String("type", string(result.Type)),
			zap.String("ip", ip.String()),
		)
		return result, nil
	}

	if result.Confidence < policy.Action.MinConfidence {
		e.logger.Debug("Detection confidence below threshold",
			zap.String("type", string(result.Type)),
			zap.String("ip", ip.String()),
			zap.Float64("confidence", result.Confidence),
			zap.Float64("min_confidence", policy.Action.MinConfidence),
		)
		return result, nil
	}

	blockEvent := &BlockEvent{
		IP:             ip,
		Type:           result.Type,
		Reason:         result.Description,
		MatchedPattern: result.MatchedPattern,
		Confidence:     result.Confidence,
		BlockedAt:      time.Now(),
		Duration:       policy.Action.Duration,
	}

	switch policy.Action.Action {
	case ActionBlock:
		if err := e.blockIP(ctx, blockEvent); err != nil {
			e.logger.Error("Failed to block IP",
				zap.String("ip", ip.String()),
				zap.Error(err),
			)
			return result, err
		}
	case ActionAlert:
		e.sendAlert(blockEvent)
	case ActionLogOnly:
		e.logger.Warn("Security threat detected (log only)",
			zap.String("ip", ip.String()),
			zap.String("type", string(result.Type)),
			zap.String("pattern", result.MatchedPattern),
			zap.Float64("confidence", result.Confidence),
		)
	}

	return result, nil
}

func (e *PolicyEngine) blockIP(ctx context.Context, event *BlockEvent) error {
	ipStr := event.IP.String()

	e.mu.Lock()
	if _, exists := e.blockedIPs[ipStr]; exists {
		e.mu.Unlock()
		e.logger.Debug("IP already blocked",
			zap.String("ip", ipStr),
		)
		return nil
	}
	e.blockedIPs[ipStr] = event
	e.mu.Unlock()

	e.logger.Warn("Blocking IP due to security threat",
		zap.String("ip", ipStr),
		zap.String("type", string(event.Type)),
		zap.String("pattern", event.MatchedPattern),
		zap.Float64("confidence", event.Confidence),
		zap.Duration("duration", event.Duration),
	)

	if e.blockManager != nil {
		if err := e.blockManager.BlockIP(ctx, event.IP, event.Reason, event.Duration); err != nil {
			e.mu.Lock()
			delete(e.blockedIPs, ipStr)
			e.mu.Unlock()
			return fmt.Errorf("failed to block IP %s: %w", ipStr, err)
		}
	}

	e.sendAlert(event)
	return nil
}

func (e *PolicyEngine) UnblockIP(ctx context.Context, ip net.IP) error {
	ipStr := ip.String()

	e.mu.Lock()
	delete(e.blockedIPs, ipStr)
	e.mu.Unlock()

	e.logger.Info("Unblocking IP",
		zap.String("ip", ipStr),
	)

	if e.blockManager != nil {
		if err := e.blockManager.UnblockIP(ctx, ip); err != nil {
			return fmt.Errorf("failed to unblock IP %s: %w", ipStr, err)
		}
	}

	return nil
}

func (e *PolicyEngine) sendAlert(event *BlockEvent) {
	select {
	case e.alertChan <- event:
	default:
		e.logger.Warn("Alert channel full, dropping alert",
			zap.String("ip", event.IP.String()),
			zap.String("type", string(event.Type)),
		)
	}
}

func (e *PolicyEngine) AlertChannel() <-chan *BlockEvent {
	return e.alertChan
}

func (e *PolicyEngine) GetBlockedIPs() []*BlockEvent {
	e.mu.RLock()
	defer e.mu.RUnlock()

	events := make([]*BlockEvent, 0, len(e.blockedIPs))
	for _, e := range e.blockedIPs {
		events = append(events, e)
	}
	return events
}

func (e *PolicyEngine) IsBlocked(ip net.IP) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, exists := e.blockedIPs[ip.String()]
	return exists
}

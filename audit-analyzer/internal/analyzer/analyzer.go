package analyzer

import (
	"context"
	"net"
	"time"

	"github.com/g3/audit-analyzer/internal/detector"
	"github.com/g3/audit-analyzer/internal/engine"
	"github.com/g3/audit-analyzer/internal/parser"
	"github.com/g3/audit-analyzer/pkg/models"
	"go.uber.org/zap"
)

type Analyzer struct {
	logger       *zap.Logger
	httpParser   *parser.HTTPParser
	policyEngine *engine.PolicyEngine
	alertChan    chan *engine.BlockEvent
}

type AnalysisResult struct {
	Packet          *models.RawPacket
	HTTPRequest     *parser.HTTPRequest
	HTTPResponse    *parser.HTTPResponse
	DetectionResult *detector.DetectionResult
	BlockEvent      *engine.BlockEvent
	IsBlocked       bool
}

func NewAnalyzer(logger *zap.Logger, blockManager engine.BlockManager) *Analyzer {
	httpParser := parser.NewHTTPParser(logger)
	policyEngine := engine.NewPolicyEngine(logger, blockManager)
	policyEngine.SetDefaultPolicies()

	return &Analyzer{
		logger:       logger,
		httpParser:   httpParser,
		policyEngine: policyEngine,
		alertChan:    policyEngine.AlertChannel(),
	}
}

func (a *Analyzer) Process(ctx context.Context, packet *models.RawPacket) (*AnalysisResult, error) {
	result := &AnalysisResult{
		Packet: packet,
	}

	if packet.Protocol != "tcp" || len(packet.Payload) == 0 {
		return result, nil
	}

	httpReq, err := a.httpParser.ParseRequest(packet.Payload)
	if err == nil && httpReq != nil {
		result.HTTPRequest = httpReq

		fullPayload := httpReq.Method + " " + httpReq.Path + " " + httpReq.Protocol + "\r\n"
		for k, v := range httpReq.Headers {
			fullPayload += k + ": " + v + "\r\n"
		}
		fullPayload += "\r\n" + string(httpReq.Body)

		detectResult, err := a.policyEngine.Process(ctx, net.ParseIP(packet.SrcIP), fullPayload)
		if err != nil {
			a.logger.Error("Policy engine error",
				zap.String("src_ip", packet.SrcIP),
				zap.Error(err),
			)
		}

		result.DetectionResult = detectResult
		if detectResult != nil && detectResult.Detected {
			result.IsBlocked = a.policyEngine.IsBlocked(net.ParseIP(packet.SrcIP))

			a.logger.Warn("Security threat detected",
				zap.String("src_ip", packet.SrcIP),
				zap.String("method", httpReq.Method),
				zap.String("path", httpReq.Path),
				zap.String("type", string(detectResult.Type)),
				zap.String("pattern", detectResult.MatchedPattern),
				zap.Float64("confidence", detectResult.Confidence),
				zap.Bool("blocked", result.IsBlocked),
			)
		}
	} else {
		httpResp, err := a.httpParser.ParseResponse(packet.Payload)
		if err == nil && httpResp != nil {
			result.HTTPResponse = httpResp
		}
	}

	return result, nil
}

func (a *Analyzer) AlertChannel() <-chan *engine.BlockEvent {
	return a.alertChan
}

func (a *Analyzer) GetPolicies() []engine.DetectionPolicy {
	return a.policyEngine.GetPolicies()
}

func (a *Analyzer) SetPolicy(policy engine.DetectionPolicy) {
	a.policyEngine.SetPolicy(policy)
}

func (a *Analyzer) GetBlockedIPs() []*engine.BlockEvent {
	return a.policyEngine.GetBlockedIPs()
}

func (a *Analyzer) UnblockIP(ctx context.Context, ip net.IP) error {
	return a.policyEngine.UnblockIP(ctx, ip)
}

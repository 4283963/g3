package detector

import (
	"regexp"
	"strings"

	"github.com/g3/audit-analyzer/internal/config"
	"github.com/g3/audit-analyzer/pkg/models"
	"go.uber.org/zap"
)

type SensitiveDetector struct {
	cfg             *config.SensitiveConfig
	logger          *zap.Logger
	headerPatterns  []*regexp.Regexp
	bodyPatterns    []*regexp.Regexp
	dataTypePatterns map[string]*regexp.Regexp
}

func NewSensitiveDetector(cfg *config.SensitiveConfig, logger *zap.Logger) *SensitiveDetector {
	d := &SensitiveDetector{
		cfg:                cfg,
		logger:             logger,
		headerPatterns:     make([]*regexp.Regexp, 0),
		bodyPatterns:       make([]*regexp.Regexp, 0),
		dataTypePatterns:   make(map[string]*regexp.Regexp),
	}

	d.compilePatterns()
	return d
}

func (d *SensitiveDetector) compilePatterns() {
	for _, pattern := range d.cfg.Patterns {
		re, err := regexp.Compile(`(?i)` + pattern)
		if err != nil {
			d.logger.Warn("Failed to compile pattern", zap.String("pattern", pattern), zap.Error(err))
			continue
		}
		d.headerPatterns = append(d.headerPatterns, re)
		d.bodyPatterns = append(d.bodyPatterns, re)
	}

	d.dataTypePatterns["credit_card"] = regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`)
	d.dataTypePatterns["email"] = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b`)
	d.dataTypePatterns["phone"] = regexp.MustCompile(`\b(?:\+?86)?1[3-9]\d{9}\b`)
	d.dataTypePatterns["id_card"] = regexp.MustCompile(`\b[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
}

func (d *SensitiveDetector) Detect(packet *models.RawPacket, httpReq *models.HTTPRequest, httpResp *models.HTTPResponse, tls *models.TLSPacket) *models.SensitiveOperation {
	operation := &models.SensitiveOperation{
		Timestamp:     packet.Timestamp,
		SrcIP:         packet.SrcIP,
		DstIP:         packet.DstIP,
		SrcPort:       packet.SrcPort,
		DstPort:       packet.DstPort,
		Protocol:      packet.Protocol,
		OperationType: "normal",
		RiskLevel:     "low",
	}

	if httpReq != nil {
		operation.HTTPRequest = httpReq
		operation.UserAgent = httpReq.Headers["User-Agent"]
		operation.AuthToken = httpReq.Headers["Authorization"]

		if d.detectSensitiveInHeaders(httpReq.Headers, operation) {
			operation.OperationType = "sensitive_data_exposure"
		}

		if d.detectSensitiveInBody(httpReq.Body, operation) {
			operation.OperationType = "sensitive_data_exposure"
		}

		if strings.Contains(strings.ToLower(httpReq.URL), "delete") ||
		   strings.Contains(strings.ToLower(httpReq.URL), "remove") {
			operation.OperationType = "delete_operation"
			operation.RiskLevel = "high"
			operation.Description = "Potential data deletion operation detected"
		}

		if httpReq.Method == "POST" || httpReq.Method == "PUT" || httpReq.Method == "PATCH" {
			if d.containsSensitiveEndpoint(httpReq.URL) {
				operation.OperationType = "privileged_operation"
				operation.RiskLevel = "high"
				operation.Description = "Privileged write operation detected"
			}
		}
	}

	if httpResp != nil {
		operation.HTTPResponse = httpResp

		if httpResp.StatusCode >= 400 {
			operation.OperationType = "error_response"
			if httpResp.StatusCode >= 500 {
				operation.RiskLevel = "medium"
			}
		}

		if d.detectSensitiveInHeaders(httpResp.Headers, operation) {
			operation.OperationType = "sensitive_data_exposure"
		}

		if d.detectSensitiveInBody(httpResp.Body, operation) {
			operation.OperationType = "sensitive_data_exposure"
		}
	}

	if tls != nil {
		operation.TLSInfo = tls
		if tls.ServerName != "" {
			operation.Description = "TLS connection to: " + tls.ServerName
		}
	}

	if operation.OperationType == "normal" && operation.RiskLevel == "low" {
		return nil
	}

	return operation
}

func (d *SensitiveDetector) detectSensitiveInHeaders(headers map[string]string, op *models.SensitiveOperation) bool {
	found := false
	sensitiveData := make(map[string]interface{})

	for key, value := range headers {
		keyLower := strings.ToLower(key)
		for _, pattern := range d.headerPatterns {
			if pattern.MatchString(keyLower) {
				riskLevel := d.getRiskLevel(keyLower)
				if d.isHigherRisk(riskLevel, op.RiskLevel) {
					op.RiskLevel = riskLevel
				}
				sensitiveData["header_"+key] = "***MASKED***"
				found = true
			}
		}
	}

	if len(sensitiveData) > 0 {
		if op.SensitiveData == nil {
			op.SensitiveData = make(map[string]interface{})
		}
		for k, v := range sensitiveData {
			op.SensitiveData[k] = v
		}
	}

	return found
}

func (d *SensitiveDetector) detectSensitiveInBody(body string, op *models.SensitiveOperation) bool {
	if body == "" {
		return false
	}

	found := false
	sensitiveData := make(map[string]interface{})

	for _, pattern := range d.bodyPatterns {
		if pattern.MatchString(body) {
			riskLevel := d.getRiskLevel(pattern.String())
			if d.isHigherRisk(riskLevel, op.RiskLevel) {
				op.RiskLevel = riskLevel
			}
			sensitiveData["body_pattern_"+pattern.String()] = true
			found = true
		}
	}

	for dataType, pattern := range d.dataTypePatterns {
		if matches := pattern.FindAllString(body, -1); len(matches) > 0 {
			riskLevel := d.getRiskLevel(dataType)
			if d.isHigherRisk(riskLevel, op.RiskLevel) {
				op.RiskLevel = riskLevel
			}
			sensitiveData[dataType] = len(matches)
			found = true
		}
	}

	if len(sensitiveData) > 0 {
		if op.SensitiveData == nil {
			op.SensitiveData = make(map[string]interface{})
		}
		for k, v := range sensitiveData {
			op.SensitiveData[k] = v
		}
	}

	return found
}

func (d *SensitiveDetector) containsSensitiveEndpoint(url string) bool {
	sensitivePaths := []string{
		"/admin", "/api/admin", "/api/v1/admin",
		"/users", "/api/users",
		"/delete", "/remove",
		"/config", "/settings",
		"/api-key", "/token",
	}

	urlLower := strings.ToLower(url)
	for _, path := range sensitivePaths {
		if strings.Contains(urlLower, path) {
			return true
		}
	}
	return false
}

func (d *SensitiveDetector) getRiskLevel(key string) string {
	for pattern, level := range d.cfg.RiskLevels {
		if strings.Contains(strings.ToLower(key), pattern) {
			return level
		}
	}
	return "medium"
}

func (d *SensitiveDetector) isHigherRisk(new, current string) bool {
	riskOrder := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	return riskOrder[new] > riskOrder[current]
}

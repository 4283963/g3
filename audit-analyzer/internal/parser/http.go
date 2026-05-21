package parser

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"

	"github.com/g3/audit-analyzer/internal/config"
	"github.com/g3/audit-analyzer/pkg/models"
	"go.uber.org/zap"
)

type HTTPParser struct {
	cfg    *config.HTTPConfig
	logger *zap.Logger
}

func NewHTTPParser(cfg *config.HTTPConfig, logger *zap.Logger) *HTTPParser {
	return &HTTPParser{
		cfg:    cfg,
		logger: logger,
	}
}

func (p *HTTPParser) ParseRequest(payload []byte) (*models.HTTPRequest, []byte) {
	if len(payload) == 0 {
		return nil, nil
	}

	reader := bufio.NewReader(bytes.NewReader(payload))
	req, err := http.ReadRequest(reader)
	if err != nil {
		return nil, payload
	}

	var body []byte
	if req.Body != nil && req.ContentLength > 0 {
		bodySize := req.ContentLength
		if bodySize > int64(p.cfg.MaxBodySize) {
			bodySize = int64(p.cfg.MaxBodySize)
		}
		body = make([]byte, bodySize)
		n, _ := req.Body.Read(body)
		body = body[:n]
	}

	headers := make(map[string]string)
	for k, v := range req.Header {
		if len(v) > 0 {
			headers[k] = strings.Join(v, ", ")
		}
	}

	if encoding, ok := headers["Content-Encoding"]; ok {
		body = p.decodeBody(body, encoding)
	}

	remaining, _ := io.ReadAll(reader)

	return &models.HTTPRequest{
		Method:        req.Method,
		URL:           req.URL.String(),
		Proto:         req.Proto,
		Headers:       headers,
		Body:          string(body),
		ContentLength: req.ContentLength,
	}, remaining
}

func (p *HTTPParser) ParseResponse(payload []byte) (*models.HTTPResponse, []byte) {
	if len(payload) == 0 {
		return nil, nil
	}

	reader := bufio.NewReader(bytes.NewReader(payload))
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, payload
	}

	var body []byte
	if resp.Body != nil && resp.ContentLength > 0 {
		bodySize := resp.ContentLength
		if bodySize > int64(p.cfg.MaxBodySize) {
			bodySize = int64(p.cfg.MaxBodySize)
		}
		body = make([]byte, bodySize)
		n, _ := resp.Body.Read(body)
		body = body[:n]
	}

	headers := make(map[string]string)
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[k] = strings.Join(v, ", ")
		}
	}

	if encoding, ok := headers["Content-Encoding"]; ok {
		body = p.decodeBody(body, encoding)
	}

	remaining, _ := io.ReadAll(reader)

	return &models.HTTPResponse{
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Headers:       headers,
		Body:          string(body),
		ContentLength: resp.ContentLength,
	}, remaining
}

func (p *HTTPParser) decodeBody(body []byte, encoding string) []byte {
	switch strings.ToLower(encoding) {
	case "gzip":
		if !p.cfg.DecodeGzip {
			return body
		}
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer reader.Close()
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return body
		}
		return decoded
	case "deflate":
		if !p.cfg.DecodeDeflate {
			return body
		}
	}
	return body
}

func IsHTTPRequest(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}

	methods := []string{"GET ", "POST", "PUT ", "DELE", "HEAD", "OPTI", "PATC", "TRAC", "CONN"}
	prefix := string(payload[:4])
	for _, m := range methods {
		if prefix == m {
			return true
		}
	}
	return false
}

func IsHTTPResponse(payload []byte) bool {
	if len(payload) < 5 {
		return false
	}
	return strings.HasPrefix(string(payload[:5]), "HTTP/")
}

package models

import "time"

type RawPacket struct {
	Timestamp time.Time `json:"timestamp"`
	PID       uint32    `json:"pid"`
	UID       uint32    `json:"uid"`
	Comm      string    `json:"comm"`
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	SrcPort   uint16    `json:"src_port"`
	DstPort   uint16    `json:"dst_port"`
	Protocol  string    `json:"protocol"`
	Payload   []byte    `json:"payload"`
}

type HTTPRequest struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Proto       string            `json:"proto"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body,omitempty"`
	ContentLength int64           `json:"content_length"`
}

type HTTPResponse struct {
	StatusCode    int               `json:"status_code"`
	Status        string            `json:"status"`
	Proto         string            `json:"proto"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body,omitempty"`
	ContentLength int64             `json:"content_length"`
}

type TLSPacket struct {
	ContentType     uint8  `json:"content_type"`
	Version         uint16 `json:"version"`
	Length          uint16 `json:"length"`
	HandshakeType   uint8  `json:"handshake_type,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	Encrypted       bool   `json:"encrypted"`
	CipherSuite     string `json:"cipher_suite,omitempty"`
}

type SensitiveOperation struct {
	Timestamp      time.Time              `json:"timestamp"`
	SrcIP          string                 `json:"src_ip"`
	DstIP          string                 `json:"dst_ip"`
	SrcPort        uint16                 `json:"src_port"`
	DstPort        uint16                 `json:"dst_port"`
	Protocol       string                 `json:"protocol"`
	OperationType  string                 `json:"operation_type"`
	RiskLevel      string                 `json:"risk_level"`
	Description    string                 `json:"description"`
	HTTPRequest    *HTTPRequest           `json:"http_request,omitempty"`
	HTTPResponse   *HTTPResponse          `json:"http_response,omitempty"`
	TLSInfo        *TLSPacket             `json:"tls_info,omitempty"`
	SensitiveData  map[string]interface{} `json:"sensitive_data,omitempty"`
	UserAgent      string                 `json:"user_agent,omitempty"`
	AuthToken      string                 `json:"auth_token,omitempty"`
}

type AuditLog struct {
	ID          string              `json:"id"`
	Timestamp   time.Time           `json:"timestamp"`
	EventType   string              `json:"event_type"`
	SrcIP       string              `json:"src_ip"`
	DstIP       string              `json:"dst_ip"`
	SrcPort     uint16              `json:"src_port"`
	DstPort     uint16              `json:"dst_port"`
	ServiceName string              `json:"service_name,omitempty"`
	Protocol    string              `json:"protocol"`
	HTTP        *HTTPRequest        `json:"http,omitempty"`
	TLS         *TLSPacket          `json:"tls,omitempty"`
	Sensitive   *SensitiveOperation `json:"sensitive,omitempty"`
	RawPayload  string              `json:"raw_payload,omitempty"`
	ProcessInfo *ProcessInfo        `json:"process_info,omitempty"`
}

type ProcessInfo struct {
	PID  uint32 `json:"pid"`
	UID  uint32 `json:"uid"`
	Comm string `json:"comm"`
}

type DecryptionKey struct {
	ID        string    `json:"id"`
	Service   string    `json:"service"`
	KeyType   string    `json:"key_type"`
	KeyData   []byte    `json:"key_data"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

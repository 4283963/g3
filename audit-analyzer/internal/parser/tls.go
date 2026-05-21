package parser

import (
	"encoding/binary"
	"strings"

	"github.com/g3/audit-analyzer/pkg/models"
	"go.uber.org/zap"
)

const (
	TLSRecordTypeChangeCipherSpec = 20
	TLSRecordTypeAlert            = 21
	TLSRecordTypeHandshake        = 22
	TLSRecordTypeApplication      = 23

	TLSHandshakeTypeClientHello = 1
	TLSHandshakeTypeServerHello = 2
	TLSHandshakeTypeCertificate = 11

	TLSVersion10 = 0x0301
	TLSVersion11 = 0x0302
	TLSVersion12 = 0x0303
	TLSVersion13 = 0x0304
)

var cipherSuites = map[uint16]string{
	0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

type TLSParser struct {
	logger *zap.Logger
}

func NewTLSParser(logger *zap.Logger) *TLSParser {
	return &TLSParser{logger: logger}
}

func (p *TLSParser) Parse(payload []byte) *models.TLSPacket {
	if len(payload) < 5 {
		return nil
	}

	contentType := payload[0]
	version := binary.BigEndian.Uint16(payload[1:3])
	length := binary.BigEndian.Uint16(payload[3:5])

	if contentType < 20 || contentType > 23 {
		return nil
	}

	if version < TLSVersion10 || version > TLSVersion13 {
		return nil
	}

	if int(length) > len(payload)-5 {
		return nil
	}

	tls := &models.TLSPacket{
		ContentType: contentType,
		Version:     version,
		Length:      length,
		Encrypted:   false,
	}

	if contentType == TLSRecordTypeHandshake && len(payload) > 5 {
		handshakeType := payload[5]
		tls.HandshakeType = handshakeType

		if handshakeType == TLSHandshakeTypeClientHello {
			serverName := p.extractSNI(payload[6:])
			tls.ServerName = serverName
		}

		cipherSuite := p.extractCipherSuite(payload[6:])
		if cs, ok := cipherSuites[cipherSuite]; ok {
			tls.CipherSuite = cs
		}
	}

	if contentType == TLSRecordTypeApplication {
		tls.Encrypted = true
	}

	return tls
}

func (p *TLSParser) extractSNI(data []byte) string {
	if len(data) < 34 {
		return ""
	}

	sessionIDLen := int(data[32])
	offset := 33 + sessionIDLen

	if offset+2 > len(data) {
		return ""
	}

	cipherSuiteLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2 + cipherSuiteLen

	if offset+1 > len(data) {
		return ""
	}

	compressionLen := int(data[offset])
	offset += 1 + compressionLen

	if offset+2 > len(data) {
		return ""
	}

	extensionsLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2

	end := offset + extensionsLen
	if end > len(data) {
		end = len(data)
	}

	for offset+4 <= end {
		extType := binary.BigEndian.Uint16(data[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if extType == 0 && offset+extLen <= len(data) {
			return p.parseSNIExtension(data[offset : offset+extLen])
		}

		offset += extLen
	}

	return ""
}

func (p *TLSParser) parseSNIExtension(data []byte) string {
	if len(data) < 5 {
		return ""
	}

	offset := 2
	if offset+3 > len(data) {
		return ""
	}

	offset += 3
	nameLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2

	if offset+nameLen > len(data) {
		return ""
	}

	return string(data[offset : offset+nameLen])
}

func (p *TLSParser) extractCipherSuite(data []byte) uint16 {
	if len(data) < 34 {
		return 0
	}

	sessionIDLen := int(data[32])
	offset := 33 + sessionIDLen

	if offset+4 > len(data) {
		return 0
	}

	cipherSuiteLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	if cipherSuiteLen >= 2 {
		return binary.BigEndian.Uint16(data[offset+2 : offset+4])
	}

	return 0
}

func IsTLSClientHello(payload []byte) bool {
	if len(payload) < 6 {
		return false
	}
	return payload[0] == TLSRecordTypeHandshake &&
		payload[5] == TLSHandshakeTypeClientHello
}

func GetTLSVersionName(version uint16) string {
	switch version {
	case TLSVersion10:
		return "TLS 1.0"
	case TLSVersion11:
		return "TLS 1.1"
	case TLSVersion12:
		return "TLS 1.2"
	case TLSVersion13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

func GetContentTypeName(t uint8) string {
	switch t {
	case TLSRecordTypeChangeCipherSpec:
		return "ChangeCipherSpec"
	case TLSRecordTypeAlert:
		return "Alert"
	case TLSRecordTypeHandshake:
		return "Handshake"
	case TLSRecordTypeApplication:
		return "Application"
	default:
		return "Unknown"
	}
}

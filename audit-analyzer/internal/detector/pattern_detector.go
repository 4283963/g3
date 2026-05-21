package detector

import (
	"regexp"
	"strings"
)

type DetectionType string

const (
	DetectionSQLInjection DetectionType = "sql_injection"
	DetectionXSS          DetectionType = "xss"
	DetectionRCE          DetectionType = "rce"
	DetectionPathTraversal DetectionType = "path_traversal"
)

type DetectionResult struct {
	Detected     bool
	Type         DetectionType
	Description  string
	MatchedPattern string
	Confidence   float64
}

type Detector interface {
	Detect(payload string) *DetectionResult
}

type SQLInjectionDetector struct {
	patterns []*regexp.Regexp
}

func NewSQLInjectionDetector() *SQLInjectionDetector {
	patterns := []string{
		`(?i)(\b(union\s+select|select\s+.*\s+from\s+|insert\s+into\s+|delete\s+from\s+|update\s+.*\s+set\s+|drop\s+table|truncate\s+table|alter\s+table|create\s+table)\b)`,
		`(?i)(\b(or\s+1\s*=\s*1|and\s+1\s*=\s*1|or\s+true\b|and\s+true\b|or\s+false\b|and\s+false\b))`,
		`(?i)(--\s|\/\*|\*\/|#|;|')`,
		`(?i)(\bexec\s+\(|execute\s+\(|sp_|xp_|dbms_|sys\.)`,
		`(?i)(\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\(\s*\d+\s*,)`,
		`(?i)(%27|%22|%3B|%2D%2D|%2F%2A)`,
		`(?i)(\bload_file\s*\(|outfile\s+|into\s+outfile|into\s+dumpfile)`,
		`(?i)(\binformation_schema|mysql\.|pg_catalog|sysobjects\b)`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			compiled = append(compiled, re)
		}
	}

	return &SQLInjectionDetector{
		patterns: compiled,
	}
}

func (d *SQLInjectionDetector) Detect(payload string) *DetectionResult {
	if payload == "" {
		return &DetectionResult{Detected: false}
	}

	lowerPayload := strings.ToLower(payload)

	for i, re := range d.patterns {
		if match := re.FindString(lowerPayload); match != "" {
			confidence := 0.8
			if i >= 5 {
				confidence = 0.6
			}

			return &DetectionResult{
				Detected:        true,
				Type:            DetectionSQLInjection,
				Description:     "SQL injection pattern detected",
				MatchedPattern:  match,
				Confidence:      confidence,
			}
		}
	}

	return &DetectionResult{Detected: false}
}

type XSSDetector struct {
	patterns []*regexp.Regexp
}

func NewXSSDetector() *XSSDetector {
	patterns := []string{
		`(?i)(<script[^>]*>.*?</script>)`,
		`(?i)(javascript\s*:|vbscript\s*:|data\s*:text/html)`,
		`(?i)(on(load|click|mouseover|error|focus|blur|change|submit|reset|select|keyup|keydown|keypress|mousedown|mouseup|mousemove|mouseout|mouseenter|mouseleave|contextmenu)\s*=)`,
		`(?i)(<iframe[^>]*>)`,
		`(?i)(<img[^>]*\s+on\w+\s*=)`,
		`(?i)(eval\s*\(|setTimeout\s*\(|setInterval\s*\()`,
		`(?i)(%3Cscript|%3C/script|%22on\w+%3D)`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			compiled = append(compiled, re)
		}
	}

	return &XSSDetector{
		patterns: compiled,
	}
}

func (d *XSSDetector) Detect(payload string) *DetectionResult {
	if payload == "" {
		return &DetectionResult{Detected: false}
	}

	for i, re := range d.patterns {
		if match := re.FindString(payload); match != "" {
			confidence := 0.9
			if i >= 5 {
				confidence = 0.7
			}

			return &DetectionResult{
				Detected:        true,
				Type:            DetectionXSS,
				Description:     "XSS pattern detected",
				MatchedPattern:  match,
				Confidence:      confidence,
			}
		}
	}

	return &DetectionResult{Detected: false}
}

type RCEDetector struct {
	patterns []*regexp.Regexp
}

func NewRCEDetector() *RCEDetector {
	patterns := []string{
		`(?i)(\bsystem\s*\(|exec\s*\(|shell_exec\s*\(|passthru\s*\(|popen\s*\(|proc_open\s*\()`,
		`(?i)(\b(?:curl|wget|nc|netcat|bash|sh|ksh|zsh)\s+[|&;`])`,
		`(?i)(;\s*(?:ls|cat|rm|cp|mv|chmod|chown|whoami|id|uname)\b)`,
		`(?i)(\|\s*(?:ls|cat|rm|cp|mv|chmod|chown|whoami|id|uname)\b)`,
		`(?i)(` + "`" + `[^` + "`" + `]+` + "`" + `)`,
		`(?i)(\$\([^)]+\))`,
		`(?i)(python\s+-c\s+['"]|perl\s+-e\s+['"]|php\s+-r\s+['"])`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			compiled = append(compiled, re)
		}
	}

	return &RCEDetector{
		patterns: compiled,
	}
}

func (d *RCEDetector) Detect(payload string) *DetectionResult {
	if payload == "" {
		return &DetectionResult{Detected: false}
	}

	for i, re := range d.patterns {
		if match := re.FindString(payload); match != "" {
			confidence := 0.9
			if i >= 5 {
				confidence = 0.7
			}

			return &DetectionResult{
				Detected:        true,
				Type:            DetectionRCE,
				Description:     "Remote code execution pattern detected",
				MatchedPattern:  match,
				Confidence:      confidence,
			}
		}
	}

	return &DetectionResult{Detected: false}
}

type PathTraversalDetector struct {
	patterns []*regexp.Regexp
}

func NewPathTraversalDetector() *PathTraversalDetector {
	patterns := []string{
		`(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e%5c)`,
		`(?i)(etc\/passwd|etc\/shadow|win.ini|system32)`,
		`(?i)(\/proc\/self\/|\/proc\/[0-9]+\/)`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			compiled = append(compiled, re)
		}
	}

	return &PathTraversalDetector{
		patterns: compiled,
	}
}

func (d *PathTraversalDetector) Detect(payload string) *DetectionResult {
	if payload == "" {
		return &DetectionResult{Detected: false}
	}

	for i, re := range d.patterns {
		if match := re.FindString(payload); match != "" {
			confidence := 0.9
			if i >= 2 {
				confidence = 0.8
			}

			return &DetectionResult{
				Detected:        true,
				Type:            DetectionPathTraversal,
				Description:     "Path traversal pattern detected",
				MatchedPattern:  match,
				Confidence:      confidence,
			}
		}
	}

	return &DetectionResult{Detected: false}
}

type CompositeDetector struct {
	detectors []Detector
}

func NewCompositeDetector() *CompositeDetector {
	return &CompositeDetector{
		detectors: []Detector{
			NewSQLInjectionDetector(),
			NewXSSDetector(),
			NewRCEDetector(),
			NewPathTraversalDetector(),
		},
	}
}

func (c *CompositeDetector) Detect(payload string) *DetectionResult {
	if payload == "" {
		return &DetectionResult{Detected: false}
	}

	for _, d := range c.detectors {
		if result := d.Detect(payload); result.Detected {
			return result
		}
	}

	return &DetectionResult{Detected: false}
}

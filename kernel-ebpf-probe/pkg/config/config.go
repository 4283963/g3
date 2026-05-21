package config

type ProbeConfig struct {
	Interface        string   `mapstructure:"interface"`
	TargetPorts      []int    `mapstructure:"target_ports"`
	TargetCIDRs      []string `mapstructure:"target_cidrs"`
	LogLevel         string   `mapstructure:"log_level"`
	RingBufferSize   int      `mapstructure:"ring_buffer_size"`
	SampleRate       int      `mapstructure:"sample_rate"`
	MaxPayloadSize   int      `mapstructure:"max_payload_size"`
	BlockingEnabled  bool     `mapstructure:"blocking_enabled"`
}

func DefaultConfig() *ProbeConfig {
	return &ProbeConfig{
		Interface:       "eth0",
		TargetPorts:     []int{80, 443, 8080, 8443, 3000, 5000},
		TargetCIDRs:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		LogLevel:        "info",
		RingBufferSize:  64 * 1024 * 1024,
		SampleRate:      1,
		MaxPayloadSize:  4096,
		BlockingEnabled: false,
	}
}

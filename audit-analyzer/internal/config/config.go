package config

type AnalyzerConfig struct {
	LogLevel      string       `mapstructure:"log_level"`
	Input         InputConfig  `mapstructure:"input"`
	Output        OutputConfig `mapstructure:"output"`
	HTTP          HTTPConfig   `mapstructure:"http"`
	Sensitive     SensitiveConfig `mapstructure:"sensitive"`
	API           APIConfig    `mapstructure:"api"`
	Blocking      BlockingConfig `mapstructure:"blocking"`
}

type InputConfig struct {
	Type         string `mapstructure:"type"`
	RingBuffer   string `mapstructure:"ring_buffer"`
	KafkaBrokers string `mapstructure:"kafka_brokers"`
	KafkaTopic   string `mapstructure:"kafka_topic"`
	KafkaGroupID string `mapstructure:"kafka_group_id"`
}

type OutputConfig struct {
	StorageURL   string `mapstructure:"storage_url"`
	KafkaBrokers string `mapstructure:"kafka_brokers"`
	KafkaTopic   string `mapstructure:"kafka_topic"`
	BatchSize    int    `mapstructure:"batch_size"`
	FlushInterval int   `mapstructure:"flush_interval"`
}

type HTTPConfig struct {
	MaxBodySize   int    `mapstructure:"max_body_size"`
	DecodeGzip    bool   `mapstructure:"decode_gzip"`
	DecodeDeflate bool   `mapstructure:"decode_deflate"`
}

type SensitiveConfig struct {
	Patterns   []string `mapstructure:"patterns"`
	DataTypes  []string `mapstructure:"data_types"`
	RiskLevels map[string]string `mapstructure:"risk_levels"`
}

type APIConfig struct {
	Host string `mapstructure:"host"`
	Port int    `mapstructure:"port"`
}

type BlockingConfig struct {
	Enabled      bool   `mapstructure:"enabled"`
	ProbeAPIURL  string `mapstructure:"probe_api_url"`
	DefaultBlockDuration string `mapstructure:"default_block_duration"`
}

func DefaultConfig() *AnalyzerConfig {
	return &AnalyzerConfig{
		LogLevel: "info",
		Input: InputConfig{
			Type:       "ringbuf",
			RingBuffer: "/sys/fs/bpf/g3_events",
		},
		Output: OutputConfig{
			StorageURL:   "http://localhost:8080",
			KafkaBrokers: "localhost:9092",
			KafkaTopic:   "g3-audit-logs",
			BatchSize:    100,
			FlushInterval: 5,
		},
		HTTP: HTTPConfig{
			MaxBodySize:   1024 * 1024,
			DecodeGzip:    true,
			DecodeDeflate: true,
		},
		Sensitive: SensitiveConfig{
			Patterns: []string{
				`password`,
				`token`,
				`secret`,
				`api[_-]?key`,
				`authorization`,
			},
			DataTypes: []string{
				"credit_card",
				"email",
				"phone",
				"id_card",
			},
			RiskLevels: map[string]string{
				"credit_card": "high",
				"password":    "high",
				"token":       "medium",
				"email":       "low",
			},
		},
		API: APIConfig{
			Host: "0.0.0.0",
			Port: 9090,
		},
		Blocking: BlockingConfig{
			Enabled:              false,
			ProbeAPIURL:          "http://localhost:9090",
			DefaultBlockDuration: "24h",
		},
	}
}

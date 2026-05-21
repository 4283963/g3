package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/g3/audit-analyzer/internal/analyzer"
	"github.com/g3/audit-analyzer/internal/block"
	"github.com/g3/audit-analyzer/internal/config"
	"github.com/g3/audit-analyzer/internal/detector"
	"github.com/g3/audit-analyzer/internal/engine"
	"github.com/g3/audit-analyzer/internal/exporter"
	"github.com/g3/audit-analyzer/internal/parser"
	"github.com/g3/audit-analyzer/internal/reader"
	"github.com/g3/audit-analyzer/pkg/models"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	cfgFile string
	cfg     *config.AnalyzerConfig
	logger  *zap.Logger
)

var rootCmd = &cobra.Command{
	Use:   "g3-analyzer",
	Short: "G3 traffic audit analyzer",
	Long:  "Analyze captured network traffic for security audit",
	Run:   runAnalyzer,
}

func init() {
	cobra.OnInitialize(initConfig, initLogger)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	rootCmd.PersistentFlags().String("log-level", "info", "log level")
	viper.BindPFlag("log_level", rootCmd.PersistentFlags().Lookup("log-level"))
}

func initConfig() {
	cfg = config.DefaultConfig()

	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("analyzer")
		viper.SetConfigType("yaml")
		viper.AddConfigPath("/etc/g3/")
		viper.AddConfigPath(".")
	}

	viper.AutomaticEnv()
	viper.SetEnvPrefix("G3_ANALYZER")

	if err := viper.ReadInConfig(); err == nil {
		viper.Unmarshal(cfg)
	}
}

func initLogger() {
	level, err := zapcore.ParseLevel(cfg.LogLevel)
	if err != nil {
		level = zapcore.InfoLevel
	}

	zapCfg := zap.NewProductionConfig()
	zapCfg.Level = zap.NewAtomicLevelAt(level)
	zapCfg.EncoderConfig.TimeKey = "timestamp"
	zapCfg.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder

	logger, _ = zapCfg.Build()
	defer logger.Sync()
}

type blockClientAdapter struct {
	client *block.Client
}

func (a *blockClientAdapter) BlockIP(ctx context.Context, ip net.IP, reason string, duration time.Duration) error {
	return a.client.BlockIP(ctx, ip, reason, duration)
}

func (a *blockClientAdapter) UnblockIP(ctx context.Context, ip net.IP) error {
	return a.client.UnblockIP(ctx, ip)
}

func runAnalyzer(cmd *cobra.Command, args []string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var blockManager engine.BlockManager
	var secAnalyzer *analyzer.Analyzer

	if cfg.Blocking.Enabled {
		blockClient := block.NewClient(cfg.Blocking.ProbeAPIURL)
		blockManager = &blockClientAdapter{client: blockClient}
		logger.Info("Blocking enabled",
			zap.String("probe_api_url", cfg.Blocking.ProbeAPIURL),
		)
	}

	secAnalyzer = analyzer.NewAnalyzer(logger, blockManager)

	httpParser := parser.NewHTTPParser(&cfg.HTTP, logger)
	tlsParser := parser.NewTLSParser(logger)
	sensitiveDetector := detector.NewSensitiveDetector(&cfg.Sensitive, logger)

	var exp exporter.Exporter
	if cfg.Output.KafkaBrokers != "" {
		kafkaExp := exporter.NewKafkaExporter(&cfg.Output, logger)
		storageExp := exporter.NewStorageExporter(&cfg.Output, logger)
		exp = exporter.NewMultiExporter(logger, kafkaExp, storageExp)
	} else {
		exp = exporter.NewStorageExporter(&cfg.Output, logger)
	}
	defer exp.Close()

	packetReader := reader.NewRingBufferReader(cfg.Input.RingBuffer, logger)
	if err := packetReader.Start(ctx); err != nil {
		logger.Fatal("Failed to start packet reader", zap.Error(err))
	}
	defer packetReader.Stop()

	go startAPIServer(ctx, secAnalyzer, blockManager)

	go processPackets(ctx, packetReader.Output(), httpParser, tlsParser, sensitiveDetector, exp, secAnalyzer)

	go processAlerts(ctx, secAnalyzer.AlertChannel())

	logger.Info("G3 audit analyzer started",
		zap.Bool("blocking_enabled", cfg.Blocking.Enabled),
	)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	logger.Info("Shutting down analyzer...")
}

func processPackets(
	ctx context.Context,
	input <-chan *models.RawPacket,
	httpParser *parser.HTTPParser,
	tlsParser *parser.TLSParser,
	detector *detector.SensitiveDetector,
	exp exporter.Exporter,
	secAnalyzer *analyzer.Analyzer,
) {
	packetCount := 0
	blockedCount := 0
	threatCount := 0

	for packet := range input {
		packetCount++

		if secAnalyzer != nil {
			result, err := secAnalyzer.Process(ctx, packet)
			if err != nil {
				logger.Error("Security analysis error", zap.Error(err))
			}
			if result != nil && result.IsBlocked {
				blockedCount++
				logger.Warn("Request blocked",
					zap.String("src_ip", packet.SrcIP),
					zap.String("path", result.HTTPRequest.Path),
				)
			}
			if result != nil && result.DetectionResult != nil && result.DetectionResult.Detected {
				threatCount++
			}
		}

		auditLog := &models.AuditLog{
			ID:        uuid.New().String(),
			Timestamp: packet.Timestamp,
			SrcIP:     packet.SrcIP,
			DstIP:     packet.DstIP,
			SrcPort:   packet.SrcPort,
			DstPort:   packet.DstPort,
			Protocol:  packet.Protocol,
			ProcessInfo: &models.ProcessInfo{
				PID:  packet.PID,
				UID:  packet.UID,
				Comm: packet.Comm,
			},
		}

		if len(packet.Payload) > 0 {
			if parser.IsHTTPRequest(packet.Payload) {
				auditLog.EventType = "http_request"
				req, remaining := httpParser.ParseRequest(packet.Payload)
				if req != nil {
					auditLog.HTTP = req
					_ = remaining
				}
			} else if parser.IsHTTPResponse(packet.Payload) {
				auditLog.EventType = "http_response"
				resp, remaining := httpParser.ParseResponse(packet.Payload)
				if resp != nil {
					_ = resp
					_ = remaining
				}
			}

			if tls := tlsParser.Parse(packet.Payload); tls != nil {
				auditLog.EventType = "tls"
				auditLog.TLS = tls
			}

			sensitive := detector.Detect(packet, auditLog.HTTP, nil, auditLog.TLS)
			if sensitive != nil {
				auditLog.Sensitive = sensitive
				auditLog.EventType = "sensitive_operation"
			}

			if len(packet.Payload) <= 1024 {
				auditLog.RawPayload = string(packet.Payload)
			}
		}

		if err := exp.Export(ctx, auditLog); err != nil {
			logger.Error("Failed to export audit log", zap.Error(err))
		}

		if packetCount%10000 == 0 {
			logger.Info("Processed packets",
				zap.Int("count", packetCount),
				zap.Int("threats_detected", threatCount),
				zap.Int("blocked", blockedCount),
			)
		}
	}
}

func processAlerts(ctx context.Context, alerts <-chan *engine.BlockEvent) {
	for alert := range alerts {
		logger.Warn("Security alert",
			zap.String("ip", alert.IP.String()),
			zap.String("type", string(alert.Type)),
			zap.String("reason", alert.Reason),
			zap.String("pattern", alert.MatchedPattern),
			zap.Float64("confidence", alert.Confidence),
			zap.Duration("duration", alert.Duration),
		)
	}
}

func startAPIServer(ctx context.Context, secAnalyzer *analyzer.Analyzer, blockManager engine.BlockManager) {
	r := gin.Default()

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	r.GET("/metrics", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"processed": 0,
			"exported":  0,
		})
	})

	if secAnalyzer != nil {
		r.GET("/api/v1/policies", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"policies": secAnalyzer.GetPolicies(),
			})
		})

		r.POST("/api/v1/policies", func(c *gin.Context) {
			var policy engine.DetectionPolicy
			if err := c.ShouldBindJSON(&policy); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			secAnalyzer.SetPolicy(policy)
			c.JSON(http.StatusOK, gin.H{"status": "ok"})
		})

		r.GET("/api/v1/blocked-ips", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"blocked_ips": secAnalyzer.GetBlockedIPs(),
				"count":       len(secAnalyzer.GetBlockedIPs()),
			})
		})

		r.DELETE("/api/v1/blocked-ips/:ip", func(c *gin.Context) {
			ipStr := c.Param("ip")
			ip := net.ParseIP(ipStr)
			if ip == nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid IP address"})
				return
			}
			if err := secAnalyzer.UnblockIP(ctx, ip); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"status": "unblocked", "ip": ipStr})
		})

		r.POST("/api/v1/blocked-ips", func(c *gin.Context) {
			var req struct {
				IP       string `json:"ip"`
				Reason   string `json:"reason"`
				Duration string `json:"duration"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			ip := net.ParseIP(req.IP)
			if ip == nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid IP address"})
				return
			}

			duration, _ := time.ParseDuration(req.Duration)
			if duration == 0 {
				duration = 24 * time.Hour
			}

			if blockManager != nil {
				if err := blockManager.BlockIP(ctx, ip, req.Reason, duration); err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
					return
				}
			}
			c.JSON(http.StatusOK, gin.H{"status": "blocked", "ip": req.IP, "duration": duration.String()})
		})
	}

	addr := fmt.Sprintf("%s:%d", cfg.API.Host, cfg.API.Port)
	logger.Info("API server started", zap.String("addr", addr))

	srv := &http.Server{
		Addr:    addr,
		Handler: r,
	}

	go func() {
		<-ctx.Done()
		srv.Shutdown(ctx)
	}()

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("API server failed", zap.Error(err))
	}
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

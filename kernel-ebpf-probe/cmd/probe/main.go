package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/g3/kernel-ebpf-probe/pkg/api"
	"github.com/g3/kernel-ebpf-probe/pkg/config"
	"github.com/g3/kernel-ebpf-probe/pkg/ebpf"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	cfgFile string
	cfg     *config.ProbeConfig
	logger  *zap.Logger
)

var rootCmd = &cobra.Command{
	Use:   "g3-probe",
	Short: "G3 eBPF traffic probe",
	Long:  "Kernel eBPF probe for capturing microservice traffic",
	Run:   runProbe,
}

func init() {
	cobra.OnInitialize(initConfig, initLogger)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	rootCmd.PersistentFlags().String("interface", "", "network interface to monitor")
	rootCmd.PersistentFlags().IntSlice("ports", []int{}, "target ports to monitor")
	rootCmd.PersistentFlags().StringSlice("cidrs", []string{}, "target CIDRs to monitor")
	rootCmd.PersistentFlags().String("log-level", "info", "log level")
	rootCmd.PersistentFlags().String("api-addr", "127.0.0.1:9090", "management API address")

	viper.BindPFlag("interface", rootCmd.PersistentFlags().Lookup("interface"))
	viper.BindPFlag("target_ports", rootCmd.PersistentFlags().Lookup("ports"))
	viper.BindPFlag("target_cidrs", rootCmd.PersistentFlags().Lookup("cidrs"))
	viper.BindPFlag("log_level", rootCmd.PersistentFlags().Lookup("log-level"))
	viper.BindPFlag("api_addr", rootCmd.PersistentFlags().Lookup("api-addr"))
}

func initConfig() {
	cfg = config.DefaultConfig()

	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("probe")
		viper.SetConfigType("yaml")
		viper.AddConfigPath("/etc/g3/")
		viper.AddConfigPath(".")
	}

	viper.AutomaticEnv()
	viper.SetEnvPrefix("G3_PROBE")

	if err := viper.ReadInConfig(); err == nil {
		viper.Unmarshal(cfg)
	}
}

func initLogger() {
	level, err := zapcore.ParseLevel(cfg.LogLevel)
	if err != nil {
		level = zapcore.InfoLevel
	}

	config := zap.NewProductionConfig()
	config.Level = zap.NewAtomicLevelAt(level)
	config.EncoderConfig.TimeKey = "timestamp"
	config.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder

	logger, _ = config.Build()
	defer logger.Sync()
}

func runProbe(cmd *cobra.Command, args []string) {
	logger.Info("Starting G3 eBPF probe",
		zap.String("interface", cfg.Interface),
		zap.Ints("ports", cfg.TargetPorts),
		zap.Strings("cidrs", cfg.TargetCIDRs),
		zap.Bool("blocking_enabled", cfg.BlockingEnabled),
	)

	probe := ebpf.NewProbe(cfg, logger)

	if err := probe.Load(); err != nil {
		logger.Fatal("Failed to load eBPF program", zap.Error(err))
	}

	if err := probe.Attach(); err != nil {
		logger.Fatal("Failed to attach eBPF hooks", zap.Error(err))
	}

	eventCount := 0
	handler := func(event *ebpf.PacketEvent) {
		eventCount++
		if eventCount%10000 == 0 {
			logger.Info("Captured events", zap.Int("count", eventCount))
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	if err := probe.Start(handler); err != nil {
		logger.Fatal("Failed to start probe", zap.Error(err))
	}

	apiAddr := viper.GetString("api_addr")
	apiServer := api.NewServer(probe, logger, apiAddr)
	go func() {
		if err := apiServer.Start(); err != nil && err != http.ErrServerClosed {
			logger.Error("Management API server error", zap.Error(err))
		}
	}()

	<-sigChan
	logger.Info("Shutting down probe...")
	apiServer.Stop()
	probe.Stop()

	logger.Info("Probe stopped", zap.Int("total_events", eventCount))
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

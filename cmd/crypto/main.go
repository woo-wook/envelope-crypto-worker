package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dutchlog-worker/api"
	"dutchlog-worker/internal/crypto"
	"dutchlog-worker/internal/crypto/config"
	"dutchlog-worker/internal/crypto/server"
	"dutchlog-worker/internal/kms"
	"dutchlog-worker/internal/observability"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	// slog 로거 설정 (Text 형식)
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		slog.Error("설정 로드 실패", "error", err)
		os.Exit(1)
	}
	slog.Info("설정 로드 완료")

	// OpenTelemetry 초기화
	telemetry, err := observability.InitTelemetry(ctx, observability.TelemetryConfig{
		ServiceName:          cfg.OtelServiceName,
		OtlpEndpoint:         cfg.OtelExporterOtlpEndpoint,
		TracesSampler:        cfg.OtelTracesSampler,
		TracesSamplerArg:     cfg.OtelTracesSamplerArg,
		EnableRuntimeMetrics: true,
	}, logger.With("component", "telemetry"))
	if err != nil {
		slog.Error("OpenTelemetry 초기화 실패", "error", err)
		os.Exit(1)
	}
	slog.Info("OpenTelemetry 초기화 완료")

	// 메트릭 초기화
	metrics, err := crypto.NewMetrics()
	if err != nil {
		slog.Error("Metrics 초기화 실패", "error", err)
		os.Exit(1)
	}
	slog.Info("Metrics 초기화 완료")

	// gRPC 리스너 생성
	lis, err := net.Listen("tcp", fmt.Sprintf(":%s", cfg.Port))
	if err != nil {
		slog.Error("TCP 리스너 생성 실패", "port", cfg.Port, "error", err)
		os.Exit(1)
	}

	// gRPC 서버 생성 (OpenTelemetry interceptor 포함)
	s := grpc.NewServer(
		grpc.StatsHandler(otelgrpc.NewServerHandler()),
	)

	// 실제 GCP KMS 클라이언트 초기화
	kmsClient, err := kms.NewGCPKMSClient(ctx, cfg.GCPProjectID, cfg.GCPLocationID, cfg.GCPKeyRing, cfg.GCPCryptoKey)
	if err != nil {
		slog.Error("GCP KMS 클라이언트 생성 실패", "error", err)
		os.Exit(1)
	}

	// KMS 클라이언트에 메트릭 리코더 설정
	kms.SetMetricsRecorder(metrics)

	// Manager 초기화 (로거 및 메트릭 주입)
	decryptionCache, _ := lru.New[string, crypto.DEK](5000)
	cryptoManager := crypto.NewManager(kmsClient, decryptionCache, cfg.DEKExpiryMinutes, logger.With("component", "manager"), metrics)
	slog.Info("Crypto Manager 초기화 완료")

	// GRPCHandler 등록 (로거, 메트릭 및 HMAC 키 주입)
	grpcHandler := server.NewGRPCHandler(cryptoManager, logger.With("component", "grpc_handler"), metrics, []byte(cfg.HMACSecretKey))
	api.RegisterCryptoServiceServer(s, grpcHandler)
	slog.Info("gRPC 서비스 핸들러 등록 완료")

	// Health Check 서비스 등록
	grpc_health_v1.RegisterHealthServer(s, grpcHandler)
	slog.Info("Health Check 서비스 등록 완료")

	// Metrics HTTP 서버 시작
	metricsServer := &http.Server{
		Addr:    fmt.Sprintf(":%s", cfg.MetricsPort),
		Handler: promhttp.Handler(),
	}

	go func() {
		slog.Info("Metrics HTTP 서버 시작", "port", cfg.MetricsPort)
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Metrics HTTP 서버 실행 실패", "error", err)
		}
	}()

	// gRPC 서버 시작
	go func() {
		slog.Info("gRPC 서버 시작", "port", cfg.Port)
		if err := s.Serve(lis); err != nil {
			slog.Error("gRPC 서버 실행 실패", "error", err)
			os.Exit(1)
		}
	}()

	// 시그널 채널 설정
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	<-quit
	slog.Info("SIGINT/SIGTERM 신호를 수신했습니다. 서버를 종료합니다...")

	// Graceful shutdown
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	// Metrics HTTP 서버 종료
	if err := metricsServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("Metrics HTTP 서버 종료 실패", "error", err)
	} else {
		slog.Info("Metrics HTTP 서버 종료 완료")
	}

	// gRPC 서버 종료
	s.GracefulStop()
	slog.Info("gRPC 서버 종료 완료")

	// OpenTelemetry 종료
	if err := telemetry.Shutdown(shutdownCtx); err != nil {
		slog.Error("OpenTelemetry shutdown 실패", "error", err)
	} else {
		slog.Info("OpenTelemetry shutdown 완료")
	}

	slog.Info("서버가 정상적으로 종료되었습니다.")
}

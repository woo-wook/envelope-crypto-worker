package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"dutchlog-worker/api"
	"dutchlog-worker/internal/crypto"
	"dutchlog-worker/internal/crypto/config"
	"dutchlog-worker/internal/crypto/server"
	"dutchlog-worker/internal/kms"

	lru "github.com/hashicorp/golang-lru/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	// slog 로거 설정 (JSON 형식)
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		slog.Error("설정 로드 실패", "error", err)
		os.Exit(1)
	}
	slog.Info("설정 로드 완료")

	lis, err := net.Listen("tcp", fmt.Sprintf(":%s", cfg.Port))
	if err != nil {
		slog.Error("TCP 리스너 생성 실패", "port", cfg.Port, "error", err)
		os.Exit(1)
	}

	s := grpc.NewServer()

	// 실제 GCP KMS 클라이언트 초기화
	kmsClient, err := kms.NewGCPKMSClient(ctx, cfg.GCPProjectID, cfg.GCPLocationID, cfg.GCPKeyRing, cfg.GCPCryptoKey)
	if err != nil {
		slog.Error("GCP KMS 클라이언트 생성 실패", "error", err)
		os.Exit(1)
	}

	// Manager 초기화 (로거 주입)
	decryptionCache, _ := lru.New[string, crypto.DEK](5000)
	cryptoManager := crypto.NewManager(kmsClient, decryptionCache, cfg.DEKExpiryMinutes, logger.With("component", "manager"))
	slog.Info("Crypto Manager 초기화 완료")

	// GRPCHandler 등록 (로거 주입)
	grpcHandler := server.NewGRPCHandler(cryptoManager, logger.With("component", "grpc_handler"))
	api.RegisterCryptoServiceServer(s, grpcHandler)
	slog.Info("gRPC 서비스 핸들러 등록 완료")

	// Health Check 서비스 등록
	grpc_health_v1.RegisterHealthServer(s, grpcHandler)
	slog.Info("Health Check 서비스 등록 완료")

	slog.Info("gRPC 서버 시작", "port", cfg.Port)

	// 시그널 채널 설정
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		if err := s.Serve(lis); err != nil {
			slog.Error("gRPC 서버 실행 실패", "error", err)
			os.Exit(1)
		}
	}()

	<-quit
	slog.Info("SIGINT/SIGTERM 신호를 수신했습니다. 서버를 종료합니다...")

	s.GracefulStop()
	slog.Info("서버가 정상적으로 종료되었습니다.")
}

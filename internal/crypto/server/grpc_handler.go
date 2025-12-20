package server

import (
	"context"
	"encoding/base64"
	"log/slog" // slog 임포트
	"time"

	"dutchlog-worker/api"             // 자동 생성된 protobuf 코드
	"dutchlog-worker/internal/crypto" // CryptoManager 인터페이스
	"dutchlog-worker/pkg/util"        // Tokenize 함수

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// CryptoManager 는 암호화 작업을 처리하는 인터페이스입니다.
type CryptoManager interface {
	GetEncryptionKey(ctx context.Context) (crypto.DEK, []byte, error)
	GetDecryptionKey(ctx context.Context, wrappedKey []byte) (crypto.DEK, error)
}

// MetricsRecorder 메트릭 기록을 위한 인터페이스
type MetricsRecorder interface {
	RecordEncrypt(ctx context.Context, success bool, duration time.Duration)
	RecordDecrypt(ctx context.Context, success bool, duration time.Duration)
}

// GRPCHandler 는 CryptoServiceServer 인터페이스를 구현합니다.
type GRPCHandler struct {
	api.UnimplementedCryptoServiceServer // 다시 추가
	cryptoManager                        CryptoManager
	logger                               *slog.Logger // 로깅을 위한 필드 추가
	metrics                              MetricsRecorder
	hmacKey                              []byte // HMAC 해싱을 위한 비밀 키
}

// NewGRPCHandler 는 새로운 GRPCHandler 인스턴스를 생성합니다.
func NewGRPCHandler(cm CryptoManager, logger *slog.Logger, metrics MetricsRecorder, hmacKey []byte) *GRPCHandler {
	return &GRPCHandler{
		cryptoManager: cm,
		logger:        logger,
		metrics:       metrics,
		hmacKey:       hmacKey,
	}
}

// Encrypt 는 gRPC Encrypt 요청을 처리합니다.
func (h *GRPCHandler) Encrypt(ctx context.Context, req *api.EncryptRequest) (*api.EncryptResponse, error) {
	start := time.Now()
	var success bool
	defer func() {
		if h.metrics != nil {
			h.metrics.RecordEncrypt(ctx, success, time.Since(start))
		}
	}()

	h.logger.Info("Encrypt 요청 수신", "plaintext_len", len(req.GetPlaintext()))

	if req.GetPlaintext() == "" {
		h.logger.Warn("Encrypt 요청: 평문이 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "평문이 비어 있을 수 없습니다")
	}

	plainDEK, wrappedDEK, err := h.cryptoManager.GetEncryptionKey(ctx)
	if err != nil {
		h.logger.Error("암호화 키를 가져오는 데 실패했습니다", "error", err, "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "암호화 키를 가져오는 데 실패했습니다: %v", err)
	}
	h.logger.Debug("암호화 키 획득 완료", "plainDEK_len", len(plainDEK), "wrappedDEK_len", len(wrappedDEK))

	ciphertext, err := crypto.Encrypt(plainDEK, []byte(req.GetPlaintext()))
	if err != nil {
		h.logger.Error("평문을 암호화하는 데 실패했습니다", "error", err, "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "평문을 암호화하는 데 실패했습니다: %v", err)
	}
	h.logger.Debug("평문 암호화 완료", "ciphertext_len", len(ciphertext))

	ciphertextToken := util.Tokenize("v1", wrappedDEK, ciphertext)
	h.logger.Info("Encrypt 요청 성공", "ciphertext_token_len", len(ciphertextToken))

	success = true
	return &api.EncryptResponse{
		CiphertextToken: ciphertextToken,
	}, nil
}

// Decrypt 는 gRPC Decrypt 요청을 처리합니다.
func (h *GRPCHandler) Decrypt(ctx context.Context, req *api.DecryptRequest) (*api.DecryptResponse, error) {
	start := time.Now()
	var success bool
	defer func() {
		if h.metrics != nil {
			h.metrics.RecordDecrypt(ctx, success, time.Since(start))
		}
	}()

	h.logger.Info("Decrypt 요청 수신", "ciphertext_token_len", len(req.GetCiphertextToken()))

	if req.GetCiphertextToken() == "" {
		h.logger.Warn("Decrypt 요청: 암호문 토큰이 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "암호문 토큰이 비어 있을 수 없습니다")
	}

	version, wrappedKey, ciphertext, err := util.ParseToken(req.GetCiphertextToken())
	if err != nil {
		h.logger.Warn("Decrypt 요청: 암호문 토큰 파싱 실패", "error", err, "token", req.GetCiphertextToken(), "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "암호문 토큰을 파싱하는 데 실패했습니다: %v", err)
	}
	// PRD에서는 v1만 지원. 이외의 버전은 에러 처리.
	if version != "v1" {
		h.logger.Warn("Decrypt 요청: 지원되지 않는 암호문 토큰 버전", "version", version, "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "지원되지 않는 암호문 토큰 버전: %s", version)
	}
	h.logger.Debug("암호문 토큰 파싱 완료", "version", version, "wrappedKey_len", len(wrappedKey), "ciphertext_len", len(ciphertext))

	plainDEK, err := h.cryptoManager.GetDecryptionKey(ctx, wrappedKey)
	if err != nil {
		h.logger.Error("복호화 키를 가져오는 데 실패했습니다", "error", err, "wrappedKey_len", len(wrappedKey), "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "복호화 키를 가져오는 데 실패했습니다: %v", err)
	}
	h.logger.Debug("복호화 키 획득 완료", "plainDEK_len", len(plainDEK))

	plaintext, err := crypto.Decrypt(plainDEK, ciphertext)
	if err != nil {
		h.logger.Error("암호문을 복호화하는 데 실패했습니다", "error", err, "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "암호문을 복호화하는 데 실패했습니다: %v", err)
	}
	h.logger.Info("Decrypt 요청 성공", "plaintext_len", len(plaintext))

	success = true
	return &api.DecryptResponse{
		Plaintext: string(plaintext),
	}, nil
}

// HashData 는 gRPC HashData 요청을 처리합니다.
func (h *GRPCHandler) HashData(ctx context.Context, req *api.HashDataRequest) (*api.HashResponse, error) {
	h.logger.Info("HashData 요청 수신", "data_len", len(req.GetData()))

	if req.GetData() == "" {
		h.logger.Warn("HashData 요청: 데이터가 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "데이터가 비어 있을 수 없습니다")
	}

	hash, err := crypto.HashHMAC(h.hmacKey, []byte(req.GetData()))
	if err != nil {
		h.logger.Error("데이터를 해시하는 데 실패했습니다", "error", err, "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "데이터를 해시하는 데 실패했습니다: %v", err)
	}

	hashToken := "v1." + base64.URLEncoding.EncodeToString(hash)
	h.logger.Info("HashData 요청 성공", "hash_token_len", len(hashToken))

	return &api.HashResponse{
		HashToken: hashToken,
	}, nil
}

// HashPassword 는 gRPC HashPassword 요청을 처리합니다.
func (h *GRPCHandler) HashPassword(ctx context.Context, req *api.HashPasswordRequest) (*api.HashResponse, error) {
	h.logger.Info("HashPassword 요청 수신")

	if req.GetPassword() == "" {
		h.logger.Warn("HashPassword 요청: 패스워드가 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "패스워드가 비어 있을 수 없습니다")
	}

	hash, err := crypto.HashPassword([]byte(req.GetPassword()))
	if err != nil {
		h.logger.Error("패스워드를 해시하는 데 실패했습니다", "error", err, "code", codes.Internal)
		return nil, status.Errorf(codes.Internal, "패스워드를 해시하는 데 실패했습니다: %v", err)
	}

	hashToken := "p1." + base64.URLEncoding.EncodeToString(hash)
	h.logger.Info("HashPassword 요청 성공")

	return &api.HashResponse{
		HashToken: hashToken,
	}, nil
}

// ComparePassword 는 HashPassword로 생성된 토큰과 입력 패스워드를 비교합니다.
func (h *GRPCHandler) ComparePassword(ctx context.Context, req *api.ComparePasswordRequest) (*api.ComparePasswordResponse, error) {
	h.logger.Info("ComparePassword 요청 수신")

	if req.GetHashToken() == "" {
		h.logger.Warn("ComparePassword 요청: hash_token이 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "hash_token이 비어 있을 수 없습니다")
	}
	if req.GetPassword() == "" {
		h.logger.Warn("ComparePassword 요청: password가 비어 있습니다", "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "password가 비어 있을 수 없습니다")
	}

	match, err := crypto.ComparePassword(req.GetHashToken(), []byte(req.GetPassword()))
	if err != nil {
		h.logger.Warn("ComparePassword 요청: 토큰 검증 실패", "error", err, "code", codes.InvalidArgument)
		return nil, status.Errorf(codes.InvalidArgument, "hash_token이 유효하지 않습니다: %v", err)
	}

	return &api.ComparePasswordResponse{Match: match}, nil
}

// Check implements grpc_health_v1.HealthServer
func (h *GRPCHandler) Check(ctx context.Context, req *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	h.logger.Debug("Health Check 요청 수신", "service", req.GetService())
	return &grpc_health_v1.HealthCheckResponse{
		Status: grpc_health_v1.HealthCheckResponse_SERVING,
	}, nil
}

// Watch implements grpc_health_v1.HealthServer (for streaming health checks)
func (h *GRPCHandler) Watch(req *grpc_health_v1.HealthCheckRequest, ws grpc_health_v1.Health_WatchServer) error {
	h.logger.Info("Health Watch 요청 수신", "service", req.GetService())
	return status.Errorf(codes.Unimplemented, "시청은 구현되지 않았습니다")
}

// List implements grpc_health_v1.HealthServer
func (h *GRPCHandler) List(ctx context.Context, req *grpc_health_v1.HealthListRequest) (*grpc_health_v1.HealthListResponse, error) {
	h.logger.Info("Health List 요청 수신")
	return nil, status.Errorf(codes.Unimplemented, "목록은 구현되지 않았습니다")
}

// GRPCHandler가 api.CryptoServiceServer 인터페이스를 구현하는지 확인합니다.
var _ api.CryptoServiceServer = (*GRPCHandler)(nil)

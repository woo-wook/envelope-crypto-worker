package server

import (
	"context"
	"dutchlog-worker/internal/crypto"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"dutchlog-worker/api"
	lru "github.com/hashicorp/golang-lru/v2"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

const bufSize = 1024 * 1024

var lis *bufconn.Listener

func init() {
	lis = bufconn.Listen(bufSize)
}

// MockKMSClientForIntegration는 통합 테스트를 위한 MockKMSClient입니다.
// Encrypt된 DEK를 저장하고 Decrypt할 수 있도록 합니다.
type MockKMSClientForIntegration struct {
	mu            sync.Mutex
	encryptedKeys map[string]crypto.DEK // WrappedKey(string) -> PlainDEK
	keyCounter    int
}

// Encrypt는 평문 DEK를 래핑하고 저장합니다.
func (m *MockKMSClientForIntegration) Encrypt(ctx context.Context, plaintextDEK []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.keyCounter++
	wrappedKey := []byte(fmt.Sprintf("mock-wrapped-key-%d", m.keyCounter))
	// DEK의 복사본을 저장 (원본이 wipe되어도 안전)
	dekCopy := make(crypto.DEK, len(plaintextDEK))
	copy(dekCopy, plaintextDEK)
	m.encryptedKeys[string(wrappedKey)] = dekCopy
	return wrappedKey, nil
}

// Decrypt는 래핑된 키로부터 평문 DEK를 복호화합니다.
func (m *MockKMSClientForIntegration) Decrypt(ctx context.Context, wrappedKey []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if plainDEK, ok := m.encryptedKeys[string(wrappedKey)]; ok {
		return plainDEK, nil
	}
	return nil, fmt.Errorf("알 수 없는 래핑된 키: %s", string(wrappedKey))
}

func TestEndToEndEncryptionDecryption(t *testing.T) {
	// 준비
	mockKMS := &MockKMSClientForIntegration{
		encryptedKeys: make(map[string]crypto.DEK),
	}

	// 실제 crypto.Manager를 생성하지만 KMSClient는 Mock을 사용
	cache, _ := lru.New[string, crypto.DEK](100)             // LRU 캐시 초기화
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	cryptoManager := crypto.NewManager(mockKMS, cache, 60, logger, nil)

	// GRPCHandler 생성
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	grpcHandler := NewGRPCHandler(cryptoManager, logger, nil, testHMACKey) // slog.Default() 대신 logger 사용

	// In-memory gRPC 서버 설정 및 시작
	s := grpc.NewServer()
	api.RegisterCryptoServiceServer(s, grpcHandler)
	go func() {
		if err := s.Serve(lis); err != nil && err != grpc.ErrServerStopped {
			t.Errorf("서버 시작 실패: %v", err)
		}
	}()
	defer s.Stop() // 테스트 종료 시 서버 중지

	// gRPC 클라이언트 연결
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := grpc.DialContext(ctx, "bufnet", grpc.WithContextDialer(func(ctx context.Context, s string) (net.Conn, error) {
		return lis.Dial()
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("클라이언트 연결 실패: %v", err)
	}
	defer conn.Close()

	client := api.NewCryptoServiceClient(conn)

	plaintext := "원본 평문 데이터입니다. 안전하게 암호화 및 복호화되어야 합니다."

	// 실행 1: Encrypt RPC 호출
	encryptReq := &api.EncryptRequest{Plaintext: plaintext}
	encryptRes, err := client.Encrypt(ctx, encryptReq)
	if err != nil {
		t.Fatalf("Encrypt RPC 호출 실패: %v", err)
	}
	if encryptRes.CiphertextToken == "" {
		t.Fatal("Encrypt RPC가 빈 암호문 토큰을 반환했습니다.")
	}
	t.Logf("암호문 토큰: %s", encryptRes.CiphertextToken)

	// 실행 2: Decrypt RPC 호출
	decryptReq := &api.DecryptRequest{CiphertextToken: encryptRes.CiphertextToken}
	decryptRes, err := client.Decrypt(ctx, decryptReq)
	if err != nil {
		t.Fatalf("Decrypt RPC 호출 실패: %v", err)
	}
	if decryptRes.Plaintext != plaintext {
		t.Errorf("복호화된 평문이 원본과 일치하지 않습니다.\n예상: %s\n실제: %s", plaintext, decryptRes.Plaintext)
	}
	t.Logf("복호화된 평문: %s", decryptRes.Plaintext)
}

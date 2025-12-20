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

func newTestHandler(t *testing.T) *GRPCHandler {
	t.Helper()
	mockKMS := &MockKMSClientForIntegration{encryptedKeys: make(map[string]crypto.DEK)}
	cache, _ := lru.New[string, crypto.DEK](100)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cryptoManager := crypto.NewManager(mockKMS, cache, 60, logger, nil)
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")

	return NewGRPCHandler(cryptoManager, logger, nil, testHMACKey)
}

func newTestClient(t *testing.T, handler *GRPCHandler) (api.CryptoServiceClient, func()) {
	t.Helper()
	lis := bufconn.Listen(bufSize)
	s := grpc.NewServer()
	api.RegisterCryptoServiceServer(s, handler)
	go func() {
		if err := s.Serve(lis); err != nil && err != grpc.ErrServerStopped {
			t.Errorf("서버 시작 실패: %v", err)
		}
	}()

	dialer := func(context.Context, string) (net.Conn, error) {
		return lis.Dial()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := grpc.DialContext(ctx, "bufnet", grpc.WithContextDialer(dialer), grpc.WithTransportCredentials(insecure.NewCredentials()))
	cancel()
	if err != nil {
		t.Fatalf("클라이언트 연결 실패: %v", err)
	}

	cleanup := func() {
		conn.Close()
		s.Stop()
		lis.Close()
	}

	return api.NewCryptoServiceClient(conn), cleanup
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
	grpcHandler := newTestHandler(t)
	client, cleanup := newTestClient(t, grpcHandler)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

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

func TestHashPasswordAndComparePassword_EndToEnd(t *testing.T) {
	grpcHandler := newTestHandler(t)
	client, cleanup := newTestClient(t, grpcHandler)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	password := "super-secret"
	hashRes, err := client.HashPassword(ctx, &api.HashPasswordRequest{Password: password})
	if err != nil {
		t.Fatalf("HashPassword RPC 호출 실패: %v", err)
	}
	if hashRes.HashToken == "" {
		t.Fatal("HashPassword RPC가 빈 토큰을 반환했습니다")
	}

	compareReq := &api.ComparePasswordRequest{HashToken: hashRes.HashToken, Password: password}
	compareRes, err := client.ComparePassword(ctx, compareReq)
	if err != nil {
		t.Fatalf("ComparePassword RPC 호출 실패: %v", err)
	}
	if !compareRes.Match {
		t.Fatalf("동일한 패스워드에 대해 Match=true가 반환되어야 하지만 false를 받았습니다")
	}

	mismatchReq := &api.ComparePasswordRequest{HashToken: hashRes.HashToken, Password: "another"}
	mismatchRes, err := client.ComparePassword(ctx, mismatchReq)
	if err != nil {
		t.Fatalf("비일치 패스워드에서 오류가 발생하지 않아야 합니다: %v", err)
	}
	if mismatchRes.Match {
		t.Fatalf("비일치 패스워드는 Match=false가 되어야 하지만 true를 받았습니다")
	}
}

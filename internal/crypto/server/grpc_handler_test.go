package server

import (
	"bytes"
	"context"
	"dutchlog-worker/internal/crypto"
	"encoding/base64"
	"fmt"
	"io" // io 임포트 추가
	"log/slog"
	"strings"
	"testing"

	"dutchlog-worker/api"
	"dutchlog-worker/pkg/util"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// MockCryptoManager는 server.CryptoManager 인터페이스를 구현합니다.
type MockCryptoManager struct {
	GetEncryptionKeyFunc func(ctx context.Context) (crypto.DEK, []byte, error)
	GetDecryptionKeyFunc func(ctx context.Context, wrappedKey []byte) (crypto.DEK, error)
}

// GetEncryptionKey는 GetEncryptionKeyFunc를 호출합니다.
func (m *MockCryptoManager) GetEncryptionKey(ctx context.Context) (crypto.DEK, []byte, error) {
	if m.GetEncryptionKeyFunc != nil {
		return m.GetEncryptionKeyFunc(ctx)
	}
	return nil, nil, fmt.Errorf("GetEncryptionKeyFunc이 설정되지 않았습니다")
}

// GetDecryptionKey는 GetDecryptionKeyFunc를 호출합니다.
func (m *MockCryptoManager) GetDecryptionKey(ctx context.Context, wrappedKey []byte) (crypto.DEK, error) {
	if m.GetDecryptionKeyFunc != nil {
		return m.GetDecryptionKeyFunc(ctx, wrappedKey)
	}
	return nil, fmt.Errorf("GetDecryptionKeyFunc이 설정되지 않았습니다")
}

func TestEncryptRPC_Success(t *testing.T) {
	// 준비
	mockPlainDEK := make(crypto.DEK, 32) // AES-256 키에 맞춰 32바이트 길이로 생성
	for i := 0; i < 32; i++ {
		mockPlainDEK[i] = byte(i)
	}
	mockWrappedDEK := []byte("test-wrapped-dek-for-encrypt")
	plaintext := "sensitive data"

	mockCryptoManager := &MockCryptoManager{
		GetEncryptionKeyFunc: func(ctx context.Context) (crypto.DEK, []byte, error) {
			return mockPlainDEK, mockWrappedDEK, nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")

	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)
	req := &api.EncryptRequest{Plaintext: plaintext}

	// 실행
	res, err := handler.Encrypt(context.Background(), req)

	// 확인
	if err != nil {
		t.Fatalf("Encrypt RPC가 예상치 않게 오류를 반환했습니다: %v", err)
	}
	if res == nil {
		t.Fatal("Encrypt RPC 결과가 nil입니다.")
	}
	if !strings.HasPrefix(res.CiphertextToken, "v1.") {
		t.Errorf("암호문 토큰 형식이 올바르지 않습니다. 'v1.'로 시작해야 하지만, '%s'로 시작합니다.", res.CiphertextToken)
	}

	// 토큰을 파싱하여 내용이 올바른지 대략적으로 확인 (정확한 내용은 ParseToken 테스트에서 검증)
	version, wrappedKey, ciphertext, parseErr := util.ParseToken(res.CiphertextToken)
	if parseErr != nil {
		t.Fatalf("생성된 토큰을 파싱하는 데 실패했습니다: %v", parseErr)
	}
	if version != "v1" {
		t.Errorf("토큰 버전이 'v1'이 아닙니다: %s", version)
	}
	if !bytes.Equal(wrappedKey, mockWrappedDEK) {
		t.Errorf("토큰의 래핑된 키가 예상과 다릅니다. 예상: %v, 실제: %v", mockWrappedDEK, wrappedKey)
	}
	// 암호화된 평문을 복호화하여 원본과 일치하는지 확인
	decryptedPlaintext, decryptErr := crypto.Decrypt(mockPlainDEK, ciphertext)
	if decryptErr != nil {
		t.Fatalf("암호문 복호화 실패: %v", decryptErr)
	}
	if !bytes.Equal([]byte(plaintext), decryptedPlaintext) {
		t.Errorf("복호화된 평문이 원본과 일치하지 않습니다. 예상: %s, 실제: %s", plaintext, decryptedPlaintext)
	}
}

func TestDecryptRPC_Success(t *testing.T) {
	// 준비
	mockPlainDEK := make(crypto.DEK, 32)
	for i := 0; i < 32; i++ {
		mockPlainDEK[i] = byte(i + 1) // Unique key
	}
	mockWrappedDEK := []byte("test-wrapped-dek-for-decrypt")
	plaintext := "another sensitive message"

	// 암호화된 토큰을 만들기 위해 먼저 암호화
	ciphertextData, err := crypto.Encrypt(mockPlainDEK, []byte(plaintext))
	if err != nil {
		t.Fatalf("테스트 준비 중 암호화 실패: %v", err)
	}
	ciphertextToken := util.Tokenize("v1", mockWrappedDEK, ciphertextData)

	mockCryptoManager := &MockCryptoManager{
		GetDecryptionKeyFunc: func(ctx context.Context, wrappedKey []byte) (crypto.DEK, error) {
			if !bytes.Equal(wrappedKey, mockWrappedDEK) {
				return nil, fmt.Errorf("예상치 못한 래핑된 키")
			}
			return mockPlainDEK, nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")

	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)
	req := &api.DecryptRequest{CiphertextToken: ciphertextToken}

	// 실행
	res, err := handler.Decrypt(context.Background(), req)

	// 확인
	if err != nil {
		t.Fatalf("Decrypt RPC가 예상치 않게 오류를 반환했습니다: %v", err)
	}
	if res == nil {
		t.Fatal("Decrypt RPC 결과가 nil입니다.")
	}
	if res.Plaintext != plaintext {
		t.Errorf("복호화된 평문이 원본과 일치하지 않습니다. 예상: %s, 실제: %s", plaintext, res.Plaintext)
	}
}

func TestDecryptRPC_MalformedTokenReturnsError(t *testing.T) {
	testCases := []struct {
		name          string
		token         string
		expectedCode  codes.Code
		expectedError string
	}{
		{
			name:          "빈 토큰",
			token:         "",
			expectedCode:  codes.InvalidArgument,
			expectedError: "암호문 토큰이 비어 있을 수 없습니다",
		},
		{
			name:          "잘못된 토큰 형식 (너무 적은 부분)",
			token:         "v1.key",
			expectedCode:  codes.InvalidArgument,
			expectedError: "암호문 토큰을 파싱하는 데 실패했습니다: 잘못된 토큰 형식",
		},
		{
			name:          "잘못된 토큰 형식 (너무 많은 부분)",
			token:         "v1.key.data.extra",
			expectedCode:  codes.InvalidArgument,
			expectedError: "암호문 토큰을 파싱하는 데 실패했습니다: 잘못된 토큰 형식",
		},
		{
			name:          "지원되지 않는 버전",
			token:         "v2.somekey.somedata",
			expectedCode:  codes.InvalidArgument,
			expectedError: "암호문 토큰을 파싱하는 데 실패했습니다: 지원되지 않는 토큰 버전: v2",
		},
		{
			name:          "잘못된 Base64 래핑 키",
			token:         "v1.%.data",
			expectedCode:  codes.InvalidArgument,
			expectedError: "Base64에서 래핑된 키를 디코딩하는 데 실패했습니다",
		},
	}

	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &api.DecryptRequest{CiphertextToken: tc.token}
			_, err := handler.Decrypt(context.Background(), req)

			if err == nil {
				t.Fatalf("토큰 '%s'에 대해 오류가 예상되었지만, 발생하지 않았습니다", tc.token)
			}

			s, ok := status.FromError(err)
			if !ok {
				t.Fatalf("오류가 gRPC 상태 오류가 아닙니다: %v", err)
			}

			if s.Code() != tc.expectedCode {
				t.Errorf("예상 gRPC 오류 코드 %v, 실제 %v", tc.expectedCode, s.Code())
			}
			if !strings.Contains(s.Message(), tc.expectedError) {
				t.Errorf("예상 오류 메시지에 '%s'가 포함되어야 하지만, '%s'를 받았습니다", tc.expectedError, s.Message())
			}
		})
	}
}

func TestComparePasswordRPC_Success(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	password := "grape-juice"
	hashBytes, err := crypto.HashPassword([]byte(password))
	if err != nil {
		t.Fatalf("HashPassword 실패: %v", err)
	}
	token := "p1." + base64.URLEncoding.EncodeToString(hashBytes)

	handler := NewGRPCHandler(&MockCryptoManager{}, logger, nil, testHMACKey)
	req := &api.ComparePasswordRequest{HashToken: token, Password: password}

	res, err := handler.ComparePassword(context.Background(), req)
	if err != nil {
		t.Fatalf("ComparePassword RPC가 오류를 반환했습니다: %v", err)
	}
	if res == nil {
		t.Fatal("ComparePassword 응답이 nil입니다")
	}
	if !res.Match {
		t.Errorf("일치하는 패스워드에 대해 true가 반환되어야 하지만 false를 받았습니다")
	}
}

func TestComparePasswordRPC_Mismatch(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewGRPCHandler(&MockCryptoManager{}, logger, nil, []byte("this-is-a-test-secret-key-with-32-bytes-or-more"))
	password := "correct-password"
	hashBytes, err := crypto.HashPassword([]byte(password))
	if err != nil {
		t.Fatalf("HashPassword 실패: %v", err)
	}
	token := "p1." + base64.URLEncoding.EncodeToString(hashBytes)

	res, err := handler.ComparePassword(context.Background(), &api.ComparePasswordRequest{
		HashToken: token,
		Password:  "wrong-password",
	})
	if err != nil {
		t.Fatalf("비일치 패스워드에서 오류가 발생하지 않아야 합니다: %v", err)
	}
	if res.Match {
		t.Errorf("비일치 패스워드는 Match=false를 반환해야 하지만 true를 받았습니다")
	}
}

func TestComparePasswordRPC_ValidationErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewGRPCHandler(&MockCryptoManager{}, logger, nil, []byte("this-is-a-test-secret-key-with-32-bytes-or-more"))

	hashBytes, err := crypto.HashPassword([]byte("base-password"))
	if err != nil {
		t.Fatalf("HashPassword 실패: %v", err)
	}
	validPayload := base64.URLEncoding.EncodeToString(hashBytes)

	testCases := []struct {
		name string
		req  *api.ComparePasswordRequest
	}{
		{name: "빈 토큰", req: &api.ComparePasswordRequest{HashToken: "", Password: "pw"}},
		{name: "빈 패스워드", req: &api.ComparePasswordRequest{HashToken: "p1." + validPayload, Password: ""}},
		{name: "지원되지 않는 prefix", req: &api.ComparePasswordRequest{HashToken: "p2." + validPayload, Password: "pw"}},
		{name: "payload 없음", req: &api.ComparePasswordRequest{HashToken: "p1.", Password: "pw"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := handler.ComparePassword(context.Background(), tc.req)
			if err == nil {
				t.Fatalf("%s 케이스에서 오류가 발생해야 합니다", tc.name)
			}
			st, ok := status.FromError(err)
			if !ok {
				t.Fatalf("gRPC 상태 오류가 아닙니다: %v", err)
			}
			if st.Code() != codes.InvalidArgument {
				t.Fatalf("InvalidArgument 코드가 예상되었지만 %s를 받았습니다", st.Code())
			}
		})
	}
}

func TestHashDataRPC_Success(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	testData := "test data for hashing"
	req := &api.HashDataRequest{Data: testData}

	// 실행
	res, err := handler.HashData(context.Background(), req)

	// 확인
	if err != nil {
		t.Fatalf("HashData RPC가 예상치 않게 오류를 반환했습니다: %v", err)
	}
	if res == nil {
		t.Fatal("HashData RPC 결과가 nil입니다.")
	}

	// 토큰 형식 확인: v1.{Base64}
	if !strings.HasPrefix(res.HashToken, "v1.") {
		t.Errorf("해시 토큰은 'v1.'으로 시작해야 하지만, '%s'를 받았습니다", res.HashToken)
	}

	// Base64 디코딩 가능 확인
	parts := strings.Split(res.HashToken, ".")
	if len(parts) != 2 {
		t.Fatalf("해시 토큰 형식이 잘못되었습니다: %s", res.HashToken)
	}
	hashBytes, err := base64.URLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Errorf("Base64 디코딩 실패: %v", err)
	}
	if len(hashBytes) != 32 {
		t.Errorf("HMAC-SHA256 해시는 32바이트여야 하지만, %d바이트를 받았습니다", len(hashBytes))
	}
}

func TestHashDataRPC_EmptyDataReturnsError(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	req := &api.HashDataRequest{Data: ""}

	// 실행
	_, err := handler.HashData(context.Background(), req)

	// 확인
	if err == nil {
		t.Fatal("빈 데이터는 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("오류가 gRPC 상태 오류가 아닙니다")
	}
	if st.Code() != codes.InvalidArgument {
		t.Errorf("예상 코드: %v, 실제 코드: %v", codes.InvalidArgument, st.Code())
	}
}

func TestHashDataRPC_Idempotency(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	testData := "consistent data"
	req := &api.HashDataRequest{Data: testData}

	// 실행
	res1, err1 := handler.HashData(context.Background(), req)
	res2, err2 := handler.HashData(context.Background(), req)

	// 확인
	if err1 != nil || err2 != nil {
		t.Fatalf("HashData RPC가 오류를 반환했습니다: err1=%v, err2=%v", err1, err2)
	}
	if res1.HashToken != res2.HashToken {
		t.Errorf("동일한 데이터는 동일한 해시를 생성해야 합니다. hash1=%s, hash2=%s", res1.HashToken, res2.HashToken)
	}
}

func TestHashPasswordRPC_Success(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	testPassword := "test-password-123"
	req := &api.HashPasswordRequest{Password: testPassword}

	// 실행
	res, err := handler.HashPassword(context.Background(), req)

	// 확인
	if err != nil {
		t.Fatalf("HashPassword RPC가 예상치 않게 오류를 반환했습니다: %v", err)
	}
	if res == nil {
		t.Fatal("HashPassword RPC 결과가 nil입니다.")
	}

	// 토큰 형식 확인: p1.{Base64}
	if !strings.HasPrefix(res.HashToken, "p1.") {
		t.Errorf("패스워드 해시 토큰은 'p1.'으로 시작해야 하지만, '%s'를 받았습니다", res.HashToken)
	}

	// Base64 디코딩 가능 확인
	parts := strings.Split(res.HashToken, ".")
	if len(parts) != 2 {
		t.Fatalf("해시 토큰 형식이 잘못되었습니다: %s", res.HashToken)
	}
	_, err = base64.URLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Errorf("Base64 디코딩 실패: %v", err)
	}
}

func TestHashPasswordRPC_EmptyPasswordReturnsError(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	req := &api.HashPasswordRequest{Password: ""}

	// 실행
	_, err := handler.HashPassword(context.Background(), req)

	// 확인
	if err == nil {
		t.Fatal("빈 패스워드는 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("오류가 gRPC 상태 오류가 아닙니다")
	}
	if st.Code() != codes.InvalidArgument {
		t.Errorf("예상 코드: %v, 실제 코드: %v", codes.InvalidArgument, st.Code())
	}
}

func TestHashPasswordRPC_NonDeterministic(t *testing.T) {
	// 준비
	mockCryptoManager := &MockCryptoManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	testHMACKey := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	handler := NewGRPCHandler(mockCryptoManager, logger, nil, testHMACKey)

	testPassword := "same-password"
	req := &api.HashPasswordRequest{Password: testPassword}

	// 실행
	res1, err1 := handler.HashPassword(context.Background(), req)
	res2, err2 := handler.HashPassword(context.Background(), req)

	// 확인
	if err1 != nil || err2 != nil {
		t.Fatalf("HashPassword RPC가 오류를 반환했습니다: err1=%v, err2=%v", err1, err2)
	}
	if res1.HashToken == res2.HashToken {
		t.Errorf("bcrypt는 동일한 패스워드에 대해 다른 해시를 생성해야 합니다")
	}
}

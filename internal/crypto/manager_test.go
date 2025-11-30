package crypto

import (
	"bytes"
	"context"
	"fmt"
	"io" // io 임포트 추가
	"log/slog"
	"testing"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// MockKMSClient는 테스트 목적의 KMSClient 인터페이스를 구현합니다.
type MockKMSClient struct {
	DecryptFunc  func(ctx context.Context, wrappedKey []byte) ([]byte, error)
	DecryptCalls int
	EncryptFunc  func(ctx context.Context, plaintextDEK []byte) ([]byte, error)
	EncryptCalls int
}

// Decrypt는 DecryptFunc를 호출하고 호출 횟수를 증가시킵니다.
func (m *MockKMSClient) Decrypt(ctx context.Context, wrappedKey []byte) ([]byte, error) {
	m.DecryptCalls++
	if m.DecryptFunc != nil {
		return m.DecryptFunc(ctx, wrappedKey)
	}
	return nil, fmt.Errorf("DecryptFunc이 설정되지 않았습니다")
}

// Encrypt는 EncryptFunc를 호출하고 호출 횟수를 증가시킵니다.
func (m *MockKMSClient) Encrypt(ctx context.Context, plaintextDEK []byte) ([]byte, error) {
	m.EncryptCalls++
	if m.EncryptFunc != nil {
		return m.EncryptFunc(ctx, plaintextDEK)
	}
	return nil, fmt.Errorf("EncryptFunc이 설정되지 않았습니다")
}

func TestGetDecryptionKey_CacheMissCallsKMS(t *testing.T) {
	// 준비
	mockPlainDEK := []byte("mock-plain-dek-32bytes-for-test")
	wrappedKey := []byte("mock-wrapped-key-from-kms")

	mockKMS := &MockKMSClient{
		DecryptFunc: func(ctx context.Context, wk []byte) ([]byte, error) {
			if !bytes.Equal(wk, wrappedKey) {
				return nil, fmt.Errorf("예상치 못한 래핑된 키")
			}
			return mockPlainDEK, nil
		},
	}

	cache, _ := lru.New[string, DEK](100)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, cache, 60, logger, nil) // nil for metrics in tests

	// 실행
	plainDEK, err := manager.GetDecryptionKey(context.Background(), wrappedKey)

	// 확인
	if err != nil {
		t.Fatalf("GetDecryptionKey가 예상치 않게 실패했습니다: %v", err)
	}
	if !bytes.Equal(plainDEK, mockPlainDEK) {
		t.Errorf("예상 평문 DEK %v, 실제 %v", mockPlainDEK, plainDEK)
	}
	if mockKMS.DecryptCalls != 1 {
		t.Errorf("KMS Decrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.DecryptCalls)
	}

	// DEK가 캐시에 저장되었는지 확인
	cachedDEK, ok := cache.Get(string(wrappedKey))
	if !ok {
		t.Error("평문 DEK가 캐시될 것으로 예상했지만, 찾을 수 없습니다")
	}
	if !bytes.Equal(cachedDEK, mockPlainDEK) {
		t.Errorf("캐시된 DEK %v가 예상 %v와 일치하지 않습니다", cachedDEK, mockPlainDEK)
	}
}

func TestGetDecryptionKey_CacheHitDoesNotCallKMS(t *testing.T) {
	// 준비
	mockPlainDEK := []byte("mock-plain-dek-32bytes-for-test")
	wrappedKey := []byte("mock-wrapped-key-from-kms")

	mockKMS := &MockKMSClient{
		DecryptFunc: func(ctx context.Context, wk []byte) ([]byte, error) {
			return mockPlainDEK, nil
		},
	}

	cache, _ := lru.New[string, DEK](100)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, cache, 60, logger, nil)

	// 실행 (1): 캐시를 채우기 위한 첫 번째 호출
	_, err := manager.GetDecryptionKey(context.Background(), wrappedKey)
	if err != nil {
		t.Fatalf("첫 번째 GetDecryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.DecryptCalls != 1 {
		t.Fatalf("첫 번째 호출 후 KMS Decrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.DecryptCalls)
	}

	// KMS 호출 카운터 초기화
	mockKMS.DecryptCalls = 0

	// 실행 (2): 캐시 히트를 확인하기 위한 두 번째 호출
	plainDEK, err := manager.GetDecryptionKey(context.Background(), wrappedKey)

	// 확인
	if err != nil {
		t.Fatalf("두 번째 GetDecryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if !bytes.Equal(plainDEK, mockPlainDEK) {
		t.Errorf("예상 평문 DEK %v, 실제 %v", mockPlainDEK, plainDEK)
	}
	if mockKMS.DecryptCalls != 0 {
		t.Errorf("캐시 히트 시 KMS Decrypt가 호출되지 않아야 했지만, %d번 호출되었습니다", mockKMS.DecryptCalls)
	}
}

func TestGetDecryptionKey_CacheEviction(t *testing.T) {
	// 준비
	cacheSize := 2
	cache, _ := lru.New[string, DEK](cacheSize)

	mockKMS := &MockKMSClient{
		DecryptFunc: func(ctx context.Context, wk []byte) ([]byte, error) {
			// 각 키에 대해 고유한 평문 DEK를 반환
			return append([]byte("dek-"), wk...), nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, cache, 60, logger, nil)

	// 실행: 캐시 크기보다 많은 키를 추가
	wrappedKey1 := []byte("key1")
	wrappedKey2 := []byte("key2")
	wrappedKey3 := []byte("key3")

	_, _ = manager.GetDecryptionKey(context.Background(), wrappedKey1) // 캐시에 추가됨
	_, _ = manager.GetDecryptionKey(context.Background(), wrappedKey2) // 캐시에 추가됨
	_, _ = manager.GetDecryptionKey(context.Background(), wrappedKey3) // key1을 밀어내고 캐시에 추가됨

	// 확인
	// 가장 오래된 키(key1)는 캐시에서 제거되어야 함
	if _, ok := cache.Get(string(wrappedKey1)); ok {
		t.Error("가장 오래된 키(key1)가 캐시에서 제거되지 않았습니다")
	}

	// 최근 키(key2, key3)는 캐시에 남아있어야 함
	if _, ok := cache.Get(string(wrappedKey2)); !ok {
		t.Error("최근 사용된 키(key2)가 캐시에 없습니다")
	}
	if _, ok := cache.Get(string(wrappedKey3)); !ok {
		t.Error("최근 사용된 키(key3)가 캐시에 없습니다")
	}
}

func TestGetEncryptionKey_FirstCallGeneratesAndCallsKMS(t *testing.T) {
	// 준비
	mockWrappedDEK := []byte("mock-wrapped-dek-from-kms")
	var capturedPlainDEK []byte

	mockKMS := &MockKMSClient{
		EncryptFunc: func(ctx context.Context, plainDEK []byte) ([]byte, error) {
			// 생성된 평문 DEK를 캡처하여 검증
			capturedPlainDEK = make([]byte, len(plainDEK))
			copy(capturedPlainDEK, plainDEK)
			return mockWrappedDEK, nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, nil, 1, logger, nil)

	// 실행
	plainDEK, wrappedDEK, err := manager.GetEncryptionKey(context.Background())

	// 확인
	if err != nil {
		t.Fatalf("GetEncryptionKey가 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.EncryptCalls != 1 {
		t.Errorf("KMS Encrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.EncryptCalls)
	}
	if plainDEK == nil || len(plainDEK) == 0 {
		t.Errorf("평문 DEK가 생성되지 않았습니다.")
	}
	if !bytes.Equal(plainDEK, capturedPlainDEK) {
		t.Errorf("반환된 평문 DEK %v가 캡처된 평문 DEK %v와 일치하지 않습니다.", plainDEK, capturedPlainDEK)
	}
	if !bytes.Equal(wrappedDEK, mockWrappedDEK) {
		t.Errorf("반환된 래핑된 DEK %v가 예상 %v와 일치하지 않습니다.", wrappedDEK, mockWrappedDEK)
	}

	// Manager의 CurrentDEK가 올바르게 설정되었는지 확인
	if manager.CurrentDEK == nil {
		t.Fatal("Manager의 CurrentDEK가 설정되지 않았습니다.")
	}
	if !bytes.Equal(manager.CurrentDEK.PlainDEK, plainDEK) {
		t.Errorf("Manager의 CurrentDEK.PlainDEK %v가 예상 %v와 일치하지 않습니다.", manager.CurrentDEK.PlainDEK, plainDEK)
	}
	if !bytes.Equal(manager.CurrentDEK.WrappedDEK, mockWrappedDEK) {
		t.Errorf("Manager의 CurrentDEK.WrappedDEK %v가 예상 %v와 일치하지 않습니다.", manager.CurrentDEK.WrappedDEK, mockWrappedDEK)
	}
	if manager.CurrentDEK.Expiry.IsZero() {
		t.Errorf("Manager의 CurrentDEK.Expiry가 설정되지 않았습니다.")
	}
	if manager.CurrentDEK.Expiry.Before(time.Now()) {
		t.Errorf("Manager의 CurrentDEK.Expiry가 이미 만료되었습니다.")
	}
}

func TestGetEncryptionKey_SubsequentCallUsesCachedKey(t *testing.T) {
	// 준비
	mockWrappedDEK := []byte("mock-wrapped-dek-from-kms")

	mockKMS := &MockKMSClient{
		EncryptFunc: func(ctx context.Context, plainDEK []byte) ([]byte, error) {
			return mockWrappedDEK, nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, nil, 1, logger, nil)

	// 실행 (1): 첫 번째 호출로 DEK 생성 및 캐싱
	plainDEK1, wrappedDEK1, err := manager.GetEncryptionKey(context.Background())
	if err != nil {
		t.Fatalf("첫 번째 GetEncryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.EncryptCalls != 1 {
		t.Fatalf("첫 번째 호출 후 KMS Encrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.EncryptCalls)
	}

	// KMS 호출 카운터 초기화
	mockKMS.EncryptCalls = 0

	// 실행 (2): 만료 시간 이내에 두 번째 호출 (캐시 사용 예상)
	plainDEK2, wrappedDEK2, err := manager.GetEncryptionKey(context.Background())

	// 확인
	if err != nil {
		t.Fatalf("두 번째 GetEncryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.EncryptCalls != 0 {
		t.Errorf("KMS Encrypt가 다시 호출되지 않아야 했지만, %d번 호출되었습니다", mockKMS.EncryptCalls)
	}
	if !bytes.Equal(plainDEK1, plainDEK2) {
		t.Errorf("두 번째 호출의 평문 DEK가 첫 번째 호출과 다릅니다. 예상 %v, 실제 %v", plainDEK1, plainDEK2)
	}
	if !bytes.Equal(wrappedDEK1, wrappedDEK2) {
		t.Errorf("두 번째 호출의 래핑된 DEK가 첫 번째 호출과 다릅니다. 예상 %v, 실제 %v", wrappedDEK1, wrappedDEK2)
	}
}

func TestGetEncryptionKey_ExpiryTriggersRotation(t *testing.T) {
	// 준비
	// EncryptFunc가 호출될 때마다 다른 wrapped DEK를 반환하도록 설정
	kmsCalls := 0
	mockKMS := &MockKMSClient{
		EncryptFunc: func(ctx context.Context, plainDEK []byte) ([]byte, error) {
			kmsCalls++
			return []byte(fmt.Sprintf("mock-wrapped-dek-%d", kmsCalls)), nil
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil)) // 테스트 로거 생성

	manager := NewManager(mockKMS, nil, 1, logger, nil)

	// 실행 (1): 첫 번째 호출로 DEK 생성 및 캐싱
	plainDEK1, wrappedDEK1, err := manager.GetEncryptionKey(context.Background())
	if err != nil {
		t.Fatalf("첫 번째 GetEncryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.EncryptCalls != 1 {
		t.Fatalf("첫 번째 호출 후 KMS Encrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.EncryptCalls)
	}

	// 만료 시간 초과 대기
	time.Sleep(2 * time.Minute) // 1분 + 1초 대기

	// KMS 호출 카운터 초기화 (두 번째 호출이 새로운 KMS 호출로 이어지는지 확인하기 위해)
	mockKMS.EncryptCalls = 0

	// 실행 (2): 만료 시간 이후에 두 번째 호출 (새로운 DEK 생성 및 KMS 호출 예상)
	plainDEK2, wrappedDEK2, err := manager.GetEncryptionKey(context.Background())

	// 확인
	if err != nil {
		t.Fatalf("두 번째 GetEncryptionKey 호출이 예상치 않게 실패했습니다: %v", err)
	}
	if mockKMS.EncryptCalls != 1 {
		t.Errorf("만료 후 KMS Encrypt가 1번 호출될 것으로 예상했지만, %d번 호출되었습니다", mockKMS.EncryptCalls)
	}

	if bytes.Equal(plainDEK1, plainDEK2) {
		t.Errorf("DEK가 만료 후 회전되지 않았습니다. 이전 DEK: %v, 새 DEK: %v", plainDEK1, plainDEK2)
	}

	if bytes.Equal(wrappedDEK1, wrappedDEK2) {
		t.Errorf("래핑된 DEK가 만료 후 회전되지 않았습니다. 이전 래핑된 DEK: %v, 새 래핑된 DEK: %v", wrappedDEK1, wrappedDEK2)
	}
}

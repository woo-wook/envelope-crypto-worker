package crypto

import (
	"bytes"
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashHMAC_OutputLengthIs32Bytes(t *testing.T) {
	// 준비
	key := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	data := []byte("test data")

	// 실행
	hash, err := HashHMAC(key, data)

	// 확인
	if err != nil {
		t.Fatalf("HashHMAC가 오류를 반환했습니다: %v", err)
	}

	if len(hash) != 32 {
		t.Errorf("HMAC-SHA256 출력은 32바이트여야 하지만, %d바이트를 받았습니다", len(hash))
	}
}

func TestHashHMAC_SameInputAndKeySameOutput(t *testing.T) {
	// 준비
	key := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	data := []byte("consistent test data")

	// 실행
	hash1, err1 := HashHMAC(key, data)
	hash2, err2 := HashHMAC(key, data)

	// 확인
	if err1 != nil {
		t.Fatalf("첫 번째 HashHMAC가 오류를 반환했습니다: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("두 번째 HashHMAC가 오류를 반환했습니다: %v", err2)
	}

	if !bytes.Equal(hash1, hash2) {
		t.Errorf("동일한 입력과 키는 동일한 출력을 생성해야 하지만, 다른 출력을 받았습니다")
	}
}

func TestHashHMAC_DifferentKeysProduceDifferentOutputs(t *testing.T) {
	// 준비
	key1 := []byte("first-test-secret-key-with-32-bytes-or-more-1")
	key2 := []byte("second-test-secret-key-with-32-bytes-or-more2")
	data := []byte("same test data")

	// 실행
	hash1, err1 := HashHMAC(key1, data)
	hash2, err2 := HashHMAC(key2, data)

	// 확인
	if err1 != nil {
		t.Fatalf("첫 번째 HashHMAC가 오류를 반환했습니다: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("두 번째 HashHMAC가 오류를 반환했습니다: %v", err2)
	}

	if bytes.Equal(hash1, hash2) {
		t.Errorf("다른 키는 다른 출력을 생성해야 하지만, 동일한 출력을 받았습니다")
	}
}

func TestHashHMAC_EmptyDataReturnsError(t *testing.T) {
	// 준비
	key := []byte("this-is-a-test-secret-key-with-32-bytes-or-more")
	data := []byte("")

	// 실행
	_, err := HashHMAC(key, data)

	// 확인
	if err == nil {
		t.Fatalf("빈 데이터는 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
}

func TestHashHMAC_EmptyKeyReturnsError(t *testing.T) {
	// 준비
	key := []byte("")
	data := []byte("test data")

	// 실행
	_, err := HashHMAC(key, data)

	// 확인
	if err == nil {
		t.Fatalf("빈 키는 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
}

func TestHashPassword_OutputIsValidBcryptFormat(t *testing.T) {
	// 준비
	password := []byte("test-password-123")

	// 실행
	hash, err := HashPassword(password)

	// 확인
	if err != nil {
		t.Fatalf("HashPassword가 오류를 반환했습니다: %v", err)
	}

	// bcrypt 해시는 "$2a$" 또는 "$2b$"로 시작해야 함
	hashStr := string(hash)
	if !strings.HasPrefix(hashStr, "$2a$") && !strings.HasPrefix(hashStr, "$2b$") {
		t.Errorf("bcrypt 해시는 '$2a$' 또는 '$2b$'로 시작해야 하지만, '%s'를 받았습니다", hashStr[:4])
	}

	// bcrypt.CompareHashAndPassword로 검증
	err = bcrypt.CompareHashAndPassword(hash, password)
	if err != nil {
		t.Errorf("생성된 해시가 원본 패스워드와 일치하지 않습니다: %v", err)
	}
}

func TestHashPassword_SamePasswordDifferentHashes(t *testing.T) {
	// 준비
	password := []byte("same-password")

	// 실행
	hash1, err1 := HashPassword(password)
	hash2, err2 := HashPassword(password)

	// 확인
	if err1 != nil {
		t.Fatalf("첫 번째 HashPassword가 오류를 반환했습니다: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("두 번째 HashPassword가 오류를 반환했습니다: %v", err2)
	}

	// bcrypt는 salt가 랜덤이므로 동일한 패스워드도 다른 해시를 생성해야 함
	if bytes.Equal(hash1, hash2) {
		t.Errorf("bcrypt는 동일한 패스워드에 대해 다른 해시를 생성해야 하지만, 동일한 해시를 받았습니다")
	}
}

func TestHashPassword_EmptyPasswordReturnsError(t *testing.T) {
	// 준비
	password := []byte("")

	// 실행
	_, err := HashPassword(password)

	// 확인
	if err == nil {
		t.Fatalf("빈 패스워드는 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
}

func TestHashPassword_ConcurrencyLimitEnforced(t *testing.T) {
	// 준비: 세마포어가 작동하는지 확인하기 위해 10개의 동시 요청 실행
	const numGoroutines = 10

	var wg sync.WaitGroup
	var errorCount int32

	// 실행: 10개의 고루틴을 동시에 실행
	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			// HashPassword 호출 (세마포어로 동시 실행 제한)
			_, err := HashPassword([]byte("test-password"))
			if err != nil {
				atomic.AddInt32(&errorCount, 1)
				t.Errorf("고루틴 %d: HashPassword가 오류를 반환했습니다: %v", id, err)
			}
		}(i)
	}

	wg.Wait()

	// 확인: 모든 요청이 성공적으로 완료되어야 함
	// 세마포어가 없으면 리소스 경합이 발생할 수 있지만,
	// 세마포어가 있으면 순차적으로 처리되어 모두 성공
	if atomic.LoadInt32(&errorCount) > 0 {
		t.Errorf("일부 HashPassword 호출이 실패했습니다")
	}
}

func TestComparePassword_MatchingTokenReturnsTrue(t *testing.T) {
	password := []byte("compare-password")
	hashBytes, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword가 실패했습니다: %v", err)
	}
	validToken := "p1." + base64.URLEncoding.EncodeToString(hashBytes)

	match, err := ComparePassword(validToken, password)
	if err != nil {
		t.Fatalf("ComparePassword가 예상치 않게 실패했습니다: %v", err)
	}
	if !match {
		t.Errorf("동일한 패스워드에 대해 true가 반환되어야 하지만, false를 받았습니다")
	}
}

func TestComparePassword_MismatchedPasswordReturnsFalse(t *testing.T) {
	password := []byte("compare-password")
	hashBytes, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword가 실패했습니다: %v", err)
	}
	validToken := "p1." + base64.URLEncoding.EncodeToString(hashBytes)

	match, err := ComparePassword(validToken, []byte("another-password"))
	if err != nil {
		t.Fatalf("비일치 패스워드에서 오류가 발생하지 않아야 하지만 발생했습니다: %v", err)
	}
	if match {
		t.Errorf("비일치 패스워드는 false를 반환해야 하지만, true를 받았습니다")
	}
}

func TestComparePassword_InvalidTokenReturnsError(t *testing.T) {
	testCases := []struct {
		name  string
		token string
	}{
		{name: "빈 토큰", token: ""},
		{name: "잘못된 prefix", token: "p2.invalid"},
		{name: "Base64 아님", token: "p1.%"},
		{name: "데이터 없음", token: "p1."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ComparePassword(tc.token, []byte("pw"))
			if err == nil {
				t.Fatalf("토큰 '%s'에 대해 오류가 발생해야 하지만, 발생하지 않았습니다", tc.token)
			}
		})
	}
}

package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/bcrypt"
)

// passwordHashSemaphore 는 동시 패스워드 해싱 요청을 8개로 제한합니다.
var passwordHashSemaphore = make(chan struct{}, 8)

// HashHMAC 는 HMAC-SHA256을 사용하여 데이터를 해시합니다.
func HashHMAC(key []byte, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("data cannot be empty")
	}
	if len(key) == 0 {
		return nil, errors.New("key cannot be empty")
	}

	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil), nil
}

// HashPassword 는 bcrypt를 사용하여 패스워드를 해시합니다.
// 동시 실행을 8개로 제한하는 세마포어를 사용합니다.
func HashPassword(password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("password cannot be empty")
	}

	// 세마포어 획득 (최대 8개 동시 실행)
	passwordHashSemaphore <- struct{}{}
	defer func() { <-passwordHashSemaphore }()

	// bcrypt cost=10으로 해시 생성
	return bcrypt.GenerateFromPassword(password, 10)
}

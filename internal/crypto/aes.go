package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// Encrypt 는 주어진 키를 사용하여 평문에 AES-256-GCM 암호화를 수행합니다.
// 암호문 (nonce + 암호화된 데이터 + 태그) 또는 오류를 반환합니다.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("새로운 AES 암호기를 생성할 수 없습니다: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("새로운 GCM 암호기를 생성할 수 없습니다: %w", err)
	}

	nonce := make([]byte, aesGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("nonce를 생성할 수 없습니다: %w", err)
	}

	ciphertext := aesGCM.Seal(nil, nonce, plaintext, nil)

	// 나중에 쉽게 복호화할 수 있도록 nonce를 암호문 앞에 추가
	return append(nonce, ciphertext...), nil
}

// Decrypt 는 주어진 키를 사용하여 암호문에 AES-256-GCM 복호화를 수행합니다.
// 암호문은 nonce를 접두사로 포함할 것으로 예상됩니다.
// 원본 평문 또는 오류를 반환합니다.
func Decrypt(key, ciphertext []byte) ([]byte, error) {
	defer zeroBytes(key) // 사용 후 메모리에서 키를 안전하게 지웁니다.

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("새로운 AES 암호기를 생성할 수 없습니다: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("새로운 GCM 암호기를 생성할 수 없습니다: %w", err)
	}

	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("암호문이 너무 짧아 nonce를 포함할 수 없습니다")
	}

	nonce, encryptedMessage := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plaintext, err := aesGCM.Open(nil, nonce, encryptedMessage, nil)
	if err != nil {
		return nil, fmt.Errorf("데이터를 복호화할 수 없습니다: %w", err)
	}

	return plaintext, nil
}

// zeroBytes는 민감한 데이터를 메모리에서 안전하게 지우기 위해 바이트 슬라이스를 0으로 덮어씁니다.
func zeroBytes(s []byte) {
	for i := range s {
		s[i] = 0
	}
}

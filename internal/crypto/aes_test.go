package crypto

import (
	"bytes"
	"testing"
)

func TestEncrypt_OutputIsDifferentFromInput(t *testing.T) {
	// 준비
	key := make([]byte, 32) // AES-256 키
	for i := 0; i < 32; i++ {
		key[i] = byte(i)
	}
	plaintext := []byte("hello world")

	// 실행
	ciphertext, err := Encrypt(key, plaintext)

	// 확인
	if err != nil {
		t.Fatalf("Encrypt가 오류를 반환했습니다: %v", err)
	}

	if bytes.Equal(plaintext, ciphertext) {
		t.Errorf("Encrypt 결과가 입력과 동일합니다. 이는 발생해서는 안 됩니다.")
	}

	if len(ciphertext) == 0 {
		t.Errorf("Encrypt가 빈 암호문을 반환했습니다.")
	}
}

func TestDecrypt_Success(t *testing.T) {
	// 준비
	key := make([]byte, 32) // AES-256 키
	for i := 0; i < 32; i++ {
		key[i] = byte(i)
	}
	plaintext := []byte("secret message")

	// 실행 - 먼저 암호화
	ciphertext, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt가 오류를 반환했습니다: %v", err)
	}

	// 실행 - 복호화
	decryptedText, err := Decrypt(key, ciphertext)

	// 확인
	if err != nil {
		t.Fatalf("Decrypt가 오류를 반환했습니다: %v", err)
	}

	if !bytes.Equal(plaintext, decryptedText) {
		t.Errorf("복호화된 텍스트 '%s'가 원본 평문 '%s'와 일치하지 않습니다", decryptedText, plaintext)
	}
}

func TestDecrypt_IncorrectKeyReturnsError(t *testing.T) {
	// 준비
	correctKey := make([]byte, 32)
	for i := 0; i < 32; i++ {
		correctKey[i] = byte(i)
	}
	incorrectKey := make([]byte, 32)
	for i := 0; i < 32; i++ {
		incorrectKey[i] = byte(31 - i) // 다른 키
	}
	plaintext := []byte("another secret message")

	// 실행 - 올바른 키로 암호화
	ciphertext, err := Encrypt(correctKey, plaintext)
	if err != nil {
		t.Fatalf("Encrypt가 오류를 반환했습니다: %v", err)
	}

	// 실행 - 잘못된 키로 복호화
	decryptedText, err := Decrypt(incorrectKey, ciphertext)

	// 확인
	if err == nil {
		t.Errorf("잘못된 키로 복호화 시 오류가 발생해야 했지만, 발생하지 않았습니다.")
	}

	if bytes.Equal(plaintext, decryptedText) {
		t.Errorf("잘못된 키로 복호화된 텍스트가 원본 평문과 일치합니다. 이는 발생해서는 안 됩니다.")
	}
}

func TestDecrypt_TamperedCiphertextReturnsError(t *testing.T) {
	// 준비
	key := make([]byte, 32)
	for i := 0; i < 32; i++ {
		key[i] = byte(i)
	}
	plaintext := []byte("an untampered message")

	// 실행 - 암호화
	ciphertext, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt가 오류를 반환했습니다: %v", err)
	}

	// 암호문을 변조 (마지막 바이트의 비트 변경)
	ciphertext[len(ciphertext)-1] ^= 0x01

	// 실행 - 변조된 데이터 복호화
	_, err = Decrypt(key, ciphertext)

	// 확인
	if err == nil {
		t.Errorf("변조된 암호문으로 복호화 시 오류가 발생해야 했지만, 발생하지 않았습니다.")
	}
}

func TestZeroBytes_WipesKey(t *testing.T) {
	// 준비
	key := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	expected := []byte{0x00, 0x00, 0x00, 0x00, 0x00}

	// 실행
	zeroBytes(key)

	// 확인
	if !bytes.Equal(key, expected) {
		t.Errorf("키가 지워지지 않았습니다. 예상 %v, 실제 %v", expected, key)
	}
}

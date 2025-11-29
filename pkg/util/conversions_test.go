package util

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestTokenize_CorrectFormat(t *testing.T) {
	// 준비
	version := "v1"
	key := []byte("some_wrapped_key_bytes")
	data := []byte("some_cipher_text_bytes")

	encodedKey := base64.URLEncoding.EncodeToString(key)
	encodedData := base64.URLEncoding.EncodeToString(data)
	expectedToken := version + "." + encodedKey + "." + encodedData

	// 실행
	actualToken := Tokenize(version, key, data)

	// 확인
	if actualToken != expectedToken {
		t.Errorf("Tokenize가 올바르지 않은 형식을 생성했습니다.\n예상: %s\n실제:   %s", expectedToken, actualToken)
	}
}

func TestParseToken_Success(t *testing.T) {
	// 준비
	expectedVersion := "v1"
	expectedWrappedKey := []byte("test-wrapped-key")
	expectedCiphertext := []byte("test-ciphertext-data")

	token := Tokenize(expectedVersion, expectedWrappedKey, expectedCiphertext)

	// 실행
	actualVersion, actualWrappedKey, actualCiphertext, err := ParseToken(token)

	// 확인
	if err != nil {
		t.Fatalf("ParseToken이 예상치 못한 오류를 반환했습니다: %v", err)
	}
	if actualVersion != expectedVersion {
		t.Errorf("예상 버전 %s, 실제 %s", expectedVersion, actualVersion)
	}
	if !bytes.Equal(actualWrappedKey, expectedWrappedKey) {
		t.Errorf("예상 래핑된 키 %v, 실제 %v", expectedWrappedKey, actualWrappedKey)
	}
	if !bytes.Equal(actualCiphertext, expectedCiphertext) {
		t.Errorf("예상 암호문 %v, 실제 %v", expectedCiphertext, actualCiphertext)
	}
}

func TestParseToken_InvalidVersionReturnsError(t *testing.T) {
	// 준비
	invalidVersion := "v2"
	wrappedKey := []byte("some_wrapped_key")
	ciphertext := []byte("some_encrypted_data")

	// 수동으로 유효하지 않은 토큰 생성
	encodedKey := base64.URLEncoding.EncodeToString(wrappedKey)
	encodedData := base64.URLEncoding.EncodeToString(ciphertext)
	invalidToken := invalidVersion + "." + encodedKey + "." + encodedData

	// 실행
	_, _, _, err := ParseToken(invalidToken)

	// 확인
	if err == nil {
		t.Errorf("유효하지 않은 버전의 ParseToken이 오류를 반환해야 했지만, 반환하지 않았습니다")
	}
	expectedErrorSubstring := "지원되지 않는 토큰 버전"
	if err != nil && !strings.Contains(err.Error(), expectedErrorSubstring) {
		t.Errorf("토큰 '%s'에 대한 예상 오류 메시지에 '%s'가 포함되어야 하지만, '%s'를 받았습니다", invalidToken, expectedErrorSubstring, err.Error())
	}
}

func TestParseToken_MalformedTokenReturnsError(t *testing.T) {
	testCases := []struct {
		name          string
		token         string
		expectedError string
	}{
		{
			name:          "너무 적은 부분",
			token:         "v1.key",
			expectedError: "잘못된 토큰 형식",
		},
		{
			name:          "너무 많은 부분",
			token:         "v1.key.data.extra",
			expectedError: "잘못된 토큰 형식",
		},
		{
			name:          "유효하지 않은 Base64 키",
			token:         "v1.%.data",
			expectedError: "Base64에서 래핑된 키를 디코딩하는 데 실패했습니다",
		},
		{
			name:          "유효하지 않은 Base64 데이터",
			token:         "v1.S2V5.%",
			expectedError: "Base64에서 암호문을 디코딩하는 데 실패했습니다",
		},
		{
			name:          "빈 토큰",
			token:         "",
			expectedError: "잘못된 토큰 형식",
		},
		{
			name:          "빈 키",
			token:         "v1..data",
			expectedError: "형식이 잘못된 토큰: 래핑된 키 부분이 비어 있습니다",
		},
		{
			name:          "빈 데이터",
			token:         "v1.S2V5.",
			expectedError: "형식이 잘못된 토큰: 암호문 부분이 비어 있습니다",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := ParseToken(tc.token)

			if err == nil {
				t.Errorf("토큰 '%s'에 대한 오류가 예상되었지만, 발생하지 않았습니다", tc.token)
			}
			if err != nil && !strings.Contains(err.Error(), tc.expectedError) {
				t.Errorf("토큰 '%s'에 대한 예상 오류 메시지에 '%s'가 포함되어야 하지만, '%s'를 받았습니다", tc.token, tc.expectedError, err.Error())
			}
		})
	}
}

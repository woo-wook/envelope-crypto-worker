package util

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Tokenize 는 버전, 래핑된 키 및 암호문을 단일 토큰 문자열로 결합합니다.
// 형식: {버전}.{Base64_키}.{Base64_데이터}
func Tokenize(version string, wrappedKey, ciphertext []byte) string {
	encodedKey := base64.URLEncoding.EncodeToString(wrappedKey)
	encodedData := base64.URLEncoding.EncodeToString(ciphertext)
	return strings.Join([]string{version, encodedKey, encodedData}, ".")
}

// ParseToken 은 토큰 문자열에서 버전, 래핑된 키 및 암호문을 추출합니다.
// 형식: {버전}.{Base64_키}.{Base64_데이터}를 예상합니다.
func ParseToken(token string) (string, []byte, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", nil, nil, fmt.Errorf("잘못된 토큰 형식: 3개의 부분을 예상했지만, %d개를 받았습니다", len(parts))
	}

	version := parts[0]
	if version != "v1" {
		return "", nil, nil, fmt.Errorf("지원되지 않는 토큰 버전: %s", version)
	}
	encodedKey := parts[1]
	if encodedKey == "" {
		return "", nil, nil, fmt.Errorf("형식이 잘못된 토큰: 래핑된 키 부분이 비어 있습니다")
	}

	encodedData := parts[2]
	if encodedData == "" {
		return "", nil, nil, fmt.Errorf("형식이 잘못된 토큰: 암호문 부분이 비어 있습니다")
	}

	wrappedKey, err := base64.URLEncoding.DecodeString(encodedKey)
	if err != nil {
		return "", nil, nil, fmt.Errorf("Base64에서 래핑된 키를 디코딩하는 데 실패했습니다: %w", err)
	}

	ciphertext, err := base64.URLEncoding.DecodeString(encodedData)
	if err != nil {
		return "", nil, nil, fmt.Errorf("Base64에서 암호문을 디코딩하는 데 실패했습니다: %w", err)
	}

	return version, wrappedKey, ciphertext, nil
}

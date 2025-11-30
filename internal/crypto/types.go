package crypto

import (
	"context"
	"time"
)

// KMSClient 는 키 관리 서비스와의 상호 작용을 위한 인터페이스를 정의합니다.
type KMSClient interface {
	// Decrypt 는 래핑된 키(암호문)를 받아 키 관리 서비스로부터
	// 평문 DEK(평문)를 반환합니다.
	Decrypt(ctx context.Context, wrappedKey []byte) ([]byte, error)
	// Encrypt 는 평문 DEK를 받아 키 관리 서비스로부터
	// 래핑된 키(암호문)를 반환합니다.
	Encrypt(ctx context.Context, plaintextDEK []byte) ([]byte, error)
}

// DEK 는 데이터 암호화에 사용되는 대칭 키를 나타냅니다.
type DEK []byte

// CurrentDEK 는 현재 사용 중인 DEK와 그 래핑된 형태, 그리고 만료 시간을 담고 있습니다.
type CurrentDEK struct {
	PlainDEK   DEK
	WrappedDEK []byte
	Expiry     time.Time
}

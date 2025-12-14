package config

import (
	"testing"
)

func TestLoadConfig_Success(t *testing.T) {
	// 준비: 테스트를 위한 환경 변수 설정
	t.Setenv("GCP_PROJECT_ID", "test-project")
	t.Setenv("GCP_LOCATION_ID", "test-location")
	t.Setenv("GCP_KEY_RING", "test-key-ring")
	t.Setenv("GCP_CRYPTO_KEY", "test-crypto-key")
	t.Setenv("HMAC_SECRET_KEY", "this-is-a-test-secret-key-with-32-bytes-or-more")
	t.Setenv("PORT", "8080")
	t.Setenv("DEK_EXPIRY_MINUTES", "30")

	// 실행: 설정 로드
	cfg, err := Load()

	// 확인: 오류 및 올바른 값 확인
	if err != nil {
		t.Fatalf("오류가 발생하지 않아야 했지만, 발생했습니다: %v", err)
	}

	if cfg.GCPProjectID != "test-project" {
		t.Errorf("GCPProjectID는 'test-project'여야 하지만, '%s'를 받았습니다", cfg.GCPProjectID)
	}
	if cfg.GCPLocationID != "test-location" {
		t.Errorf("GCPLocationID는 'test-location'이어야 하지만, '%s'를 받았습니다", cfg.GCPLocationID)
	}
	if cfg.GCPKeyRing != "test-key-ring" {
		t.Errorf("GCPKeyRing은 'test-key-ring'이어야 하지만, '%s'를 받았습니다", cfg.GCPKeyRing)
	}
	if cfg.GCPCryptoKey != "test-crypto-key" {
		t.Errorf("GCPCryptoKey는 'test-crypto-key'여야 하지만, '%s'를 받았습니다", cfg.GCPCryptoKey)
	}
	if cfg.Port != "8080" {
		t.Errorf("Port는 '8080'이어야 하지만, '%s'를 받았습니다", cfg.Port)
	}
	if cfg.DEKExpiryMinutes != 30 {
		t.Errorf("DEKExpiryMinutes는 30이어야 하지만, '%d'를 받았습니다", cfg.DEKExpiryMinutes)
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	// 준비: 필수 환경 변수만 설정
	t.Setenv("GCP_PROJECT_ID", "test-project")
	t.Setenv("GCP_LOCATION_ID", "test-location")
	t.Setenv("GCP_KEY_RING", "test-key-ring")
	t.Setenv("GCP_CRYPTO_KEY", "test-crypto-key")
	t.Setenv("HMAC_SECRET_KEY", "this-is-a-test-secret-key-with-32-bytes-or-more")

	// 실행: 설정 로드
	cfg, err := Load()

	// 확인: 오류 및 기본값 확인
	if err != nil {
		t.Fatalf("오류가 발생하지 않아야 했지만, 발생했습니다: %v", err)
	}

	if cfg.Port != "50051" {
		t.Errorf("기본 Port는 '50051'이어야 하지만, '%s'를 받았습니다", cfg.Port)
	}

	if cfg.DEKExpiryMinutes != 60 {
		t.Errorf("기본 DEKExpiryMinutes는 60이어야 하지만, '%d'를 받았습니다", cfg.DEKExpiryMinutes)
	}
}

func TestLoadConfig_HMACSecretKeyRequired(t *testing.T) {
	// 준비: HMAC_SECRET_KEY를 제외한 모든 필수 환경 변수 설정
	t.Setenv("GCP_PROJECT_ID", "test-project")
	t.Setenv("GCP_LOCATION_ID", "test-location")
	t.Setenv("GCP_KEY_RING", "test-key-ring")
	t.Setenv("GCP_CRYPTO_KEY", "test-crypto-key")

	// 실행: 설정 로드
	_, err := Load()

	// 확인: HMAC_SECRET_KEY가 없으므로 오류가 발생해야 함
	if err == nil {
		t.Fatalf("HMAC_SECRET_KEY가 없으므로 오류가 발생해야 했지만, 발생하지 않았습니다")
	}
}

func TestLoadConfig_HMACSecretKeyMinLength(t *testing.T) {
	// 준비: 모든 필수 환경 변수 설정, 하지만 HMAC_SECRET_KEY가 32바이트 미만
	t.Setenv("GCP_PROJECT_ID", "test-project")
	t.Setenv("GCP_LOCATION_ID", "test-location")
	t.Setenv("GCP_KEY_RING", "test-key-ring")
	t.Setenv("GCP_CRYPTO_KEY", "test-crypto-key")
	t.Setenv("HMAC_SECRET_KEY", "short-key") // 9바이트만

	// 실행: 설정 로드
	_, err := Load()

	// 확인: HMAC_SECRET_KEY가 32바이트 미만이므로 오류가 발생해야 함
	if err == nil {
		t.Fatalf("HMAC_SECRET_KEY가 32바이트 미만이므로 오류가 발생해야 했지만, 발생하지 않았습니다")
	}
}

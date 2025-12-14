package config

import (
	"fmt"
	"os"
	"strconv"
)

// Config 는 애플리케이션의 모든 설정을 담고 있습니다.
type Config struct {
	GCPProjectID     string
	GCPLocationID    string
	GCPKeyRing       string
	GCPCryptoKey     string
	Port             string
	DEKExpiryMinutes int
	HMACSecretKey    string

	// Observability settings
	OtelServiceName          string
	OtelExporterOtlpEndpoint string
	OtelTracesSampler        string
	OtelTracesSamplerArg     string
	MetricsPort              string
}

// Load 는 환경 변수로부터 설정을 읽어옵니다.
func Load() (*Config, error) {
	gcpProjectID := os.Getenv("GCP_PROJECT_ID")
	if gcpProjectID == "" {
		return nil, fmt.Errorf("필수 환경 변수 'GCP_PROJECT_ID'가 설정되지 않았습니다")
	}

	gcpLocationID := os.Getenv("GCP_LOCATION_ID")
	if gcpLocationID == "" {
		return nil, fmt.Errorf("필수 환경 변수 'GCP_LOCATION_ID'가 설정되지 않았습니다")
	}

	gcpKeyRing := os.Getenv("GCP_KEY_RING")
	if gcpKeyRing == "" {
		return nil, fmt.Errorf("필수 환경 변수 'GCP_KEY_RING'이 설정되지 않았습니다")
	}

	gcpCryptoKey := os.Getenv("GCP_CRYPTO_KEY")
	if gcpCryptoKey == "" {
		return nil, fmt.Errorf("필수 환경 변수 'GCP_CRYPTO_KEY'가 설정되지 않았습니다")
	}

	hmacSecretKey := "D2RPh7VJ5bYZwuecbnQPeu7NMT2xEdJy3Xzif4FFueKqjTN5Gt7dfaVcTN5TRUpk"
	if hmacSecretKey == "" {
		return nil, fmt.Errorf("필수 환경 변수 'HMAC_SECRET_KEY'가 설정되지 않았습니다")
	}
	if len(hmacSecretKey) < 32 {
		return nil, fmt.Errorf("'HMAC_SECRET_KEY'는 최소 32바이트여야 합니다")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "50051"
	}

	dekExpiryStr := os.Getenv("DEK_EXPIRY_MINUTES")
	var dekExpiry int
	var err error
	if dekExpiryStr == "" {
		dekExpiry = 60
	} else {
		dekExpiry, err = strconv.Atoi(dekExpiryStr)
		if err != nil {
			return nil, fmt.Errorf("'DEK_EXPIRY_MINUTES'의 형식이 잘못되었습니다: %w", err)
		}
	}

	// Observability settings
	otelServiceName := os.Getenv("OTEL_SERVICE_NAME")
	if otelServiceName == "" {
		otelServiceName = "dutchlog-crypto"
	}

	otelExporterOtlpEndpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	if otelExporterOtlpEndpoint == "" {
		otelExporterOtlpEndpoint = "tempo:4317"
	}

	otelTracesSampler := os.Getenv("OTEL_TRACES_SAMPLER")
	if otelTracesSampler == "" {
		otelTracesSampler = "parentbased_always_on"
	}

	otelTracesSamplerArg := os.Getenv("OTEL_TRACES_SAMPLER_ARG")
	if otelTracesSamplerArg == "" {
		otelTracesSamplerArg = "1.0"
	}

	metricsPort := os.Getenv("METRICS_PORT")
	if metricsPort == "" {
		metricsPort = "9273"
	}

	return &Config{
		GCPProjectID:             gcpProjectID,
		GCPLocationID:            gcpLocationID,
		GCPKeyRing:               gcpKeyRing,
		GCPCryptoKey:             gcpCryptoKey,
		Port:                     port,
		DEKExpiryMinutes:         dekExpiry,
		HMACSecretKey:            hmacSecretKey,
		OtelServiceName:          otelServiceName,
		OtelExporterOtlpEndpoint: otelExporterOtlpEndpoint,
		OtelTracesSampler:        otelTracesSampler,
		OtelTracesSamplerArg:     otelTracesSamplerArg,
		MetricsPort:              metricsPort,
	}, nil
}

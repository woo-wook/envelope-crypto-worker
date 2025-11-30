package kms

import (
	"context"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// GCPKMSClient Google Cloud KMS와 상호 작용하는 클라이언트입니다.
type GCPKMSClient struct {
	client  *kms.KeyManagementClient
	keyName string
	tracer  trace.Tracer
}

// MetricsRecorder KMS 메트릭 기록을 위한 인터페이스
type MetricsRecorder interface {
	RecordKMSCall(ctx context.Context, operation string, success bool)
}

var metricsRecorder MetricsRecorder

// SetMetricsRecorder 메트릭 리코더를 설정합니다.
func SetMetricsRecorder(recorder MetricsRecorder) {
	metricsRecorder = recorder
}

// NewGCPKMSClient 는 새로운 GCPKMSClient를 생성합니다.
// keyName은 "projects/.../locations/.../keyRings/.../cryptoKeys/..." 형식이어야 합니다.
func NewGCPKMSClient(ctx context.Context, projectID, locationID, keyRing, cryptoKey string) (*GCPKMSClient, error) {
	kmsClient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("KMS 클라이언트 생성 실패: %w", err)
	}

	keyName := fmt.Sprintf("projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s",
		projectID, locationID, keyRing, cryptoKey)

	return &GCPKMSClient{
		client:  kmsClient,
		keyName: keyName,
		tracer:  otel.Tracer("dutchlog-worker/kms"),
	}, nil
}

// Encrypt 는 GCP KMS를 사용하여 평문 DEK를 암호화(래핑)합니다.
func (c *GCPKMSClient) Encrypt(ctx context.Context, plaintextDEK []byte) ([]byte, error) {
	ctx, span := c.tracer.Start(ctx, "GCPKMSClient.Encrypt",
		trace.WithAttributes(
			attribute.String("kms.key_name", c.keyName),
			attribute.Int("plaintext.length", len(plaintextDEK)),
		),
	)
	defer span.End()

	req := &kmspb.EncryptRequest{
		Name:      c.keyName,
		Plaintext: plaintextDEK,
	}

	res, err := c.client.Encrypt(ctx, req)
	success := err == nil
	if metricsRecorder != nil {
		metricsRecorder.RecordKMSCall(ctx, "encrypt", success)
	}

	if err != nil {
		span.RecordError(err)
		return nil, fmt.Errorf("GCP KMS 암호화 실패: %w", err)
	}

	span.SetAttributes(attribute.Int("ciphertext.length", len(res.Ciphertext)))
	return res.Ciphertext, nil
}

// Decrypt 는 GCP KMS를 사용하여 래핑된 키를 복호화합니다.
func (c *GCPKMSClient) Decrypt(ctx context.Context, wrappedKey []byte) ([]byte, error) {
	ctx, span := c.tracer.Start(ctx, "GCPKMSClient.Decrypt",
		trace.WithAttributes(
			attribute.String("kms.key_name", c.keyName),
			attribute.Int("ciphertext.length", len(wrappedKey)),
		),
	)
	defer span.End()

	req := &kmspb.DecryptRequest{
		Name:       c.keyName,
		Ciphertext: wrappedKey,
	}

	res, err := c.client.Decrypt(ctx, req)
	success := err == nil
	if metricsRecorder != nil {
		metricsRecorder.RecordKMSCall(ctx, "decrypt", success)
	}

	if err != nil {
		span.RecordError(err)
		return nil, fmt.Errorf("GCP KMS 복호화 실패: %w", err)
	}

	span.SetAttributes(attribute.Int("plaintext.length", len(res.Plaintext)))
	return res.Plaintext, nil
}

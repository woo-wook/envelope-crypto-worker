package kms

import (
	"context"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
)

// GCPKMSClient Google Cloud KMS와 상호 작용하는 클라이언트입니다.
type GCPKMSClient struct {
	client  *kms.KeyManagementClient
	keyName string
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
	}, nil
}

// Encrypt 는 GCP KMS를 사용하여 평문 DEK를 암호화(래핑)합니다.
func (c *GCPKMSClient) Encrypt(plaintextDEK []byte) ([]byte, error) {
	req := &kmspb.EncryptRequest{
		Name:      c.keyName,
		Plaintext: plaintextDEK,
	}

	res, err := c.client.Encrypt(context.Background(), req)
	if err != nil {
		return nil, fmt.Errorf("GCP KMS 암호화 실패: %w", err)
	}

	return res.Ciphertext, nil
}

// Decrypt 는 GCP KMS를 사용하여 래핑된 키를 복호화합니다.
func (c *GCPKMSClient) Decrypt(wrappedKey []byte) ([]byte, error) {
	req := &kmspb.DecryptRequest{
		Name:       c.keyName,
		Ciphertext: wrappedKey,
	}

	res, err := c.client.Decrypt(context.Background(), req)
	if err != nil {
		return nil, fmt.Errorf("GCP KMS 복호화 실패: %w", err)
	}

	return res.Plaintext, nil
}

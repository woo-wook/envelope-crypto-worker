package crypto

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	meterName = "dutchlog-worker/crypto"
)

// Metrics 비즈니스 메트릭을 관리하는 구조체
type Metrics struct {
	// Counters
	encryptTotal     metric.Int64Counter
	decryptTotal     metric.Int64Counter
	dekRotationTotal metric.Int64Counter
	cacheHitTotal    metric.Int64Counter
	cacheMissTotal   metric.Int64Counter
	kmsCallsTotal    metric.Int64Counter

	// Histograms
	encryptDuration metric.Float64Histogram
	decryptDuration metric.Float64Histogram
}

// NewMetrics 비즈니스 메트릭을 초기화합니다.
func NewMetrics() (*Metrics, error) {
	meter := otel.Meter(meterName)

	// Encrypt counter
	encryptTotal, err := meter.Int64Counter(
		"crypto.encrypt.total",
		metric.WithDescription("Total number of encryption operations"),
		metric.WithUnit("{operation}"),
	)
	if err != nil {
		return nil, fmt.Errorf("encryptTotal counter 생성 실패: %w", err)
	}

	// Decrypt counter
	decryptTotal, err := meter.Int64Counter(
		"crypto.decrypt.total",
		metric.WithDescription("Total number of decryption operations"),
		metric.WithUnit("{operation}"),
	)
	if err != nil {
		return nil, fmt.Errorf("decryptTotal counter 생성 실패: %w", err)
	}

	// DEK rotation counter
	dekRotationTotal, err := meter.Int64Counter(
		"crypto.dek.rotation.total",
		metric.WithDescription("Total number of DEK rotations"),
		metric.WithUnit("{rotation}"),
	)
	if err != nil {
		return nil, fmt.Errorf("dekRotationTotal counter 생성 실패: %w", err)
	}

	// Cache hit counter
	cacheHitTotal, err := meter.Int64Counter(
		"crypto.cache.hit.total",
		metric.WithDescription("Total number of cache hits"),
		metric.WithUnit("{hit}"),
	)
	if err != nil {
		return nil, fmt.Errorf("cacheHitTotal counter 생성 실패: %w", err)
	}

	// Cache miss counter
	cacheMissTotal, err := meter.Int64Counter(
		"crypto.cache.miss.total",
		metric.WithDescription("Total number of cache misses"),
		metric.WithUnit("{miss}"),
	)
	if err != nil {
		return nil, fmt.Errorf("cacheMissTotal counter 생성 실패: %w", err)
	}

	// KMS calls counter
	kmsCallsTotal, err := meter.Int64Counter(
		"crypto.kms.calls.total",
		metric.WithDescription("Total number of KMS API calls"),
		metric.WithUnit("{call}"),
	)
	if err != nil {
		return nil, fmt.Errorf("kmsCallsTotal counter 생성 실패: %w", err)
	}

	// Encrypt duration histogram
	encryptDuration, err := meter.Float64Histogram(
		"crypto.encrypt.duration",
		metric.WithDescription("Duration of encryption operations"),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("encryptDuration histogram 생성 실패: %w", err)
	}

	// Decrypt duration histogram
	decryptDuration, err := meter.Float64Histogram(
		"crypto.decrypt.duration",
		metric.WithDescription("Duration of decryption operations"),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("decryptDuration histogram 생성 실패: %w", err)
	}

	return &Metrics{
		encryptTotal:     encryptTotal,
		decryptTotal:     decryptTotal,
		dekRotationTotal: dekRotationTotal,
		cacheHitTotal:    cacheHitTotal,
		cacheMissTotal:   cacheMissTotal,
		kmsCallsTotal:    kmsCallsTotal,
		encryptDuration:  encryptDuration,
		decryptDuration:  decryptDuration,
	}, nil
}

// RecordEncrypt 암호화 작업을 기록합니다.
func (m *Metrics) RecordEncrypt(ctx context.Context, success bool, duration time.Duration) {
	attrs := []attribute.KeyValue{
		attribute.String("status", statusString(success)),
	}
	m.encryptTotal.Add(ctx, 1, metric.WithAttributes(attrs...))
	m.encryptDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attrs...))
}

// RecordDecrypt 복호화 작업을 기록합니다.
func (m *Metrics) RecordDecrypt(ctx context.Context, success bool, duration time.Duration) {
	attrs := []attribute.KeyValue{
		attribute.String("status", statusString(success)),
	}
	m.decryptTotal.Add(ctx, 1, metric.WithAttributes(attrs...))
	m.decryptDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attrs...))
}

// RecordDEKRotation DEK 로테이션을 기록합니다.
func (m *Metrics) RecordDEKRotation(ctx context.Context) {
	m.dekRotationTotal.Add(ctx, 1)
}

// RecordCacheHit 캐시 히트를 기록합니다.
func (m *Metrics) RecordCacheHit(ctx context.Context) {
	m.cacheHitTotal.Add(ctx, 1)
}

// RecordCacheMiss 캐시 미스를 기록합니다.
func (m *Metrics) RecordCacheMiss(ctx context.Context) {
	m.cacheMissTotal.Add(ctx, 1)
}

// RecordKMSCall KMS API 호출을 기록합니다.
func (m *Metrics) RecordKMSCall(ctx context.Context, operation string, success bool) {
	attrs := []attribute.KeyValue{
		attribute.String("operation", operation),
		attribute.String("status", statusString(success)),
	}
	m.kmsCallsTotal.Add(ctx, 1, metric.WithAttributes(attrs...))
}

// statusString bool 값을 "success" 또는 "error" 문자열로 변환합니다.
func statusString(success bool) string {
	if success {
		return "success"
	}
	return "error"
}

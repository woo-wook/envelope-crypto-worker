package crypto

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
)

// MetricsRecorder 메트릭 기록을 위한 인터페이스
type MetricsRecorder interface {
	RecordDEKRotation(ctx context.Context)
	RecordCacheHit(ctx context.Context)
	RecordCacheMiss(ctx context.Context)
}

// Manager 는 DEK 로테이션 및 캐싱을 포함한 키 관리를 처리합니다.
type Manager struct {
	KMSClient        KMSClient
	DecryptionCache  *lru.Cache[string, DEK]
	Mu               sync.RWMutex
	CurrentDEK       *CurrentDEK
	DekExpiryMinutes int
	logger           *slog.Logger
	metrics          MetricsRecorder
	tracer           trace.Tracer
}

// NewManager 는 새로운 Manager 인스턴스를 생성합니다.
func NewManager(kmsClient KMSClient, decryptionCache *lru.Cache[string, DEK], dekExpiryMinutes int, logger *slog.Logger, metrics MetricsRecorder) *Manager {
	return &Manager{
		KMSClient:        kmsClient,
		DecryptionCache:  decryptionCache,
		Mu:               sync.RWMutex{},
		DekExpiryMinutes: dekExpiryMinutes,
		logger:           logger,
		metrics:          metrics,
		tracer:           otel.Tracer("dutchlog-worker/crypto/manager"),
	}
}

// GetDecryptionKey 는 복호화를 위한 평문 DEK를 검색합니다.
func (m *Manager) GetDecryptionKey(ctx context.Context, wrappedKey []byte) (DEK, error) {
	ctx, span := m.tracer.Start(ctx, "Manager.GetDecryptionKey")
	defer span.End()

	// 1. [Cache Hit] 읽기 잠금으로 먼저 확인 (Fast Path)
	m.Mu.RLock()
	if cachedDEK, ok := m.DecryptionCache.Get(string(wrappedKey)); ok {
		m.Mu.RUnlock()
		m.logger.Debug("복호화 키 캐시 히트")
		if m.metrics != nil {
			m.metrics.RecordCacheHit(ctx)
		}
		return m.copyDEK(cachedDEK), nil
	}
	m.Mu.RUnlock()

	// 2. [Cache Miss] 쓰기 잠금 획득 후 KMS 호출 (Slow Path)
	m.Mu.Lock()
	defer m.Mu.Unlock()

	// 이중 확인 (Lock을 기다리는 동안 다른 고루틴이 채웠을 수 있음)
	if cachedDEK, ok := m.DecryptionCache.Get(string(wrappedKey)); ok {
		if m.metrics != nil {
			m.metrics.RecordCacheHit(ctx)
		}
		return m.copyDEK(cachedDEK), nil
	}

	// Cache miss 기록
	if m.metrics != nil {
		m.metrics.RecordCacheMiss(ctx)
	}

	m.logger.Info("KMS 복호화 호출", "wrappedKey_len", len(wrappedKey))
	plainDEK, err := m.KMSClient.Decrypt(ctx, wrappedKey)
	if err != nil {
		m.logger.Error("KMS 복호화 실패", "error", err)
		return nil, fmt.Errorf("KMS decrypt failed: %w", err)
	}

	// KMS에서 받은 원본 DEK
	decryptedDEK := DEK(plainDEK)

	// [핵심] 캐시에 저장할 때는 '캐시 전용 복사본'을 만들어 저장하는 것이 가장 안전함
	cacheEntry := make(DEK, len(decryptedDEK))
	copy(cacheEntry, decryptedDEK)

	m.DecryptionCache.Add(string(wrappedKey), cacheEntry)
	m.logger.Info("복호화 키 캐시 등록 완료")

	// [핵심] 반환할 때도 '반환 전용 복사본'을 리턴
	return m.copyDEK(cacheEntry), nil
}

// GetEncryptionKey 는 현재 유효한 암호화 DEK를 가져옵니다.
func (m *Manager) GetEncryptionKey(ctx context.Context) (DEK, []byte, error) {
	ctx, span := m.tracer.Start(ctx, "Manager.GetEncryptionKey")
	defer span.End()

	m.Mu.Lock()
	defer m.Mu.Unlock()

	// 1. 기존 키 재사용 (유효기간 체크)
	if m.CurrentDEK != nil && time.Now().Before(m.CurrentDEK.Expiry) {
		m.logger.Debug("기존 암호화 DEK 재사용")
		// [핵심] 저장된 원본을 보호하기 위해 복사본 반환
		return m.copyDEK(m.CurrentDEK.PlainDEK), m.CurrentDEK.WrappedDEK, nil
	}

	m.logger.Info("새로운 암호화 DEK 생성 및 로테이션 시작")

	// 2. 새 키 생성
	plainDEK := make(DEK, 32)
	if _, err := io.ReadFull(rand.Reader, plainDEK); err != nil {
		return nil, nil, fmt.Errorf("failed to generate random DEK: %w", err)
	}

	// 3. KMS 래핑
	wrappedDEK, err := m.KMSClient.Encrypt(ctx, plainDEK)
	if err != nil {
		zeroBytes(plainDEK)
		return nil, nil, fmt.Errorf("failed to wrap DEK via KMS: %w", err)
	}

	// 4. CurrentDEK 업데이트
	// [핵심] CurrentDEK에 저장할 '보관용 복사본' 생성
	storedPlainDEK := make(DEK, len(plainDEK))
	copy(storedPlainDEK, plainDEK)

	m.CurrentDEK = &CurrentDEK{
		PlainDEK:   storedPlainDEK,
		WrappedDEK: wrappedDEK,
		Expiry:     time.Now().Add(time.Duration(m.DekExpiryMinutes) * time.Minute),
	}

	// 임시 변수 plainDEK는 소거 (storedPlainDEK가 있으므로)
	zeroBytes(plainDEK)

	// DEK rotation 메트릭 기록
	if m.metrics != nil {
		m.metrics.RecordDEKRotation(ctx)
	}

	m.logger.Info("DEK 로테이션 완료", "expiry", m.CurrentDEK.Expiry)

	// [핵심] 반환할 때는 '반환용 복사본'을 리턴 (CurrentDEK 보호)
	return m.copyDEK(storedPlainDEK), wrappedDEK, nil
}

// copyDEK는 DEK의 Deep Copy(깊은 복사)를 수행합니다.
func (m *Manager) copyDEK(src DEK) DEK {
	if len(src) == 0 {
		return nil
	}
	clone := make(DEK, len(src))
	copy(clone, src)
	return clone
}

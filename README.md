# envelope-crypto-worker

MSA 환경에서 각 서비스가 암호화/복호화를 직접 구현하는 건 꽤 번거롭죠. 키 관리, 알고리즘 선택, 보안 취약점 대응까지 신경 써야 할 게 한두 가지가 아닙니다. 이 프로젝트는 그런 고민을 한 곳에서 해결하기 위해 만든 **암호화 전담 서비스**입니다.

Go로 작성한 gRPC 서버로, 암호화/복호화/해싱 기능을 API로 제공합니다. GCP KMS를 기반으로 한 봉투 암호화 방식을 사용하고 있어서, 각 마이크로서비스는 이 사이드카만 호출하면 안전한 암호화를 바로 사용할 수 있습니다.

---

## 어떤 문제를 풀고 싶었나

MSA에서 암호화를 제대로 하려면 다음 문제들을 직면하게 됩니다.

- **키를 어디서 관리하지?** — 서비스마다 키를 들고 있으면 로테이션이 악몽이 됩니다.
- **로테이션할 때 기존 데이터는?** — 키를 바꾸면 이전에 암호화된 데이터를 못 읽게 됩니다.
- **성능은?** — KMS를 암호화할 때마다 호출하면 레이턴시가 무시할 수 없게 됩니다.

이 프로젝트는 **봉투 암호화(Envelope Encryption)** 패턴으로 이 문제들을 해결했습니다.

---

## 핵심 설계: 봉투 암호화 + 로컬 DEK 캐싱

```
[원본 데이터] → AES-256-GCM 암호화 (DEK 사용)
                    ↑
              [DEK: 로컬에서 생성한 32바이트 랜덤 키]
                    ↓
              GCP KMS로 DEK를 래핑 (암호화)
                    ↓
[출력 토큰]: v1.{WrappedKey_Base64}.{Ciphertext_Base64}
```

**키 로테이션 문제**는 이렇게 해결했습니다. DEK가 만료되면 새 DEK를 생성해서 새 데이터를 암호화하지만, 기존 토큰에는 해당 토큰을 암호화할 때 쓴 WrappedKey가 같이 들어있습니다. 복호화 시에 그 WrappedKey만 KMS로 풀면 되니까 이전 데이터를 언제든지 읽을 수 있습니다.

**성능 문제**는 LRU 캐시로 해결했습니다. 한 번 KMS로 풀어낸 DEK는 LRU 캐시(5,000개)에 올려두고, 같은 WrappedKey가 다시 오면 KMS 호출 없이 캐시에서 바로 가져옵니다.

---

## 제공하는 API

gRPC로 다음 5가지 기능을 제공합니다.

| RPC | 설명 |
|-----|------|
| `Encrypt` | 평문 → AES-256-GCM 암호화 후 v1 토큰 반환 |
| `Decrypt` | v1 토큰 → 복호화 후 평문 반환 |
| `HashData` | HMAC-SHA256 해싱 (서명 검증, 데이터 무결성 확인 등에 활용) |
| `HashPassword` | bcrypt(cost=10) 패스워드 해싱 |
| `ComparePassword` | bcrypt 해시 토큰과 패스워드 비교 |

토큰 형식은 버전 정보를 포함하는 포맷을 사용합니다.

- **암호화 토큰**: `v1.{WrappedKey_Base64}.{Ciphertext_Base64}`
- **해시 토큰**: `v1.{HMAC_Base64}`
- **패스워드 해시 토큰**: `p1.{bcrypt_Base64}`

---

## 보안 고려사항

단순히 "동작한다" 수준을 넘어서 키 재료(Key Material)를 안전하게 다루는 데 신경을 많이 썼습니다.

**메모리에서 키 소거**: DEK를 사용하고 나면 `zeroBytes()`로 메모리를 0으로 덮어씁니다. GC가 수거하기 전까지 메모리 덤프에 키가 남는 걸 방지합니다.

**DEK 복사본 3계층 분리**: Manager가 DEK를 반환할 때 항상 Deep Copy를 만들어서 넘깁니다.
1. `CurrentDEK`에 저장된 원본 (뮤텍스로 보호)
2. LRU 캐시에 올라간 캐시용 복사본
3. 호출자에게 넘기는 반환용 복사본

---

## 기술 스택

| 영역 | 기술                                    |
|------|---------------------------------------|
| 언어 | Go 1.25                               |
| 통신 프로토콜 | gRPC (Protocol Buffers)               |
| 암호화 | AES-256-GCM, GCP KMS (봉투 암호화)         |
| 해싱 | HMAC-SHA256, bcrypt                   |
| 캐싱 | hashicorp/golang-lru v2 (LRU, 5,000개) |
| 분산 추적 | OpenTelemetry → Tempo (OTLP gRPC)     |
| 메트릭 | OpenTelemetry → Prometheus (port 9273) |
| 로깅 | Go 표준 `slog` (Text 형식)                |
| 컨테이너 | Docker/Podman 멀티스테이지 빌드 (ARM64)       |

---

## 프로젝트 구조

```
dutchlog-worker/
├── api/                          # gRPC Protobuf 정의 및 생성 코드
│   └── crypto.proto
├── cmd/crypto/                   # 애플리케이션 진입점
│   ├── main.go                   # DI, Graceful Shutdown, 서버 라이프사이클
│   ├── Dockerfile
│   └── deploy.sh
├── internal/
│   ├── crypto/                   # 핵심 암호화 로직
│   │   ├── manager.go            # DEK 로테이션 및 LRU 캐싱
│   │   ├── aes.go                # AES-256-GCM 암호화/복호화
│   │   ├── hash.go               # HMAC-SHA256, bcrypt 해싱
│   │   ├── metrics.go            # Prometheus 커스텀 메트릭
│   │   ├── types.go              # 핵심 타입 정의
│   │   ├── config/
│   │   │   └── config.go         # 환경 변수 설정
│   │   └── server/
│   │       └── grpc_handler.go   # gRPC 서비스 핸들러
│   ├── kms/
│   │   └── gcp.go                # GCP KMS 클라이언트
│   └── observability/
│       └── telemetry.go          # OpenTelemetry 초기화
├── pkg/util/
│   └── conversions.go            # 토큰 포맷 유틸리티
└── examples/client/              # 사용 예시 클라이언트
```

---

## 관찰 가능성 (Observability)

프로덕션에서 쓸 수 있도록 분산 추적과 메트릭을 처음부터 붙였습니다.

**분산 추적** (Tempo로 전송)
```
gRPC 요청 (자동 스팬, otelgrpc)
└─ Manager.GetEncryptionKey / GetDecryptionKey (수동 스팬)
   └─ GCPKMSClient.Encrypt / Decrypt (수동 스팬 + 속성)
```

**비즈니스 메트릭** (Prometheus, port 9273)
- `crypto_encrypt_total`, `crypto_decrypt_total` — 작업 횟수 (성공/실패)
- `crypto_encrypt_duration`, `crypto_decrypt_duration` — 작업 레이턴시
- `crypto_dek_rotation_total` — DEK 로테이션 횟수
- `crypto_cache_hit_total`, `crypto_cache_miss_total` — 캐시 효율
- `crypto_kms_calls_total{operation, status}` — KMS API 호출 횟수

---

## 설정 (환경 변수)

```bash
# 필수
GCP_PROJECT_ID=your-project-id
GCP_LOCATION_ID=asia-northeast3
GCP_KEY_RING=your-key-ring
GCP_CRYPTO_KEY=your-crypto-key
HMAC_SECRET_KEY=your-secret-key-min-32-bytes

# 선택 (기본값)
PORT=50051
DEK_EXPIRY_MINUTES=60
METRICS_PORT=9273

# 관찰 가능성
OTEL_SERVICE_NAME=dutchlog-crypto
OTEL_EXPORTER_OTLP_ENDPOINT=tempo:4317   # 스키마(http://) 제외
OTEL_TRACES_SAMPLER=parentbased_always_on
OTEL_TRACES_SAMPLER_ARG=1.0
```

---

## 실행하기

```bash
# 테스트 전체 실행
go test -v ./...

# 특정 패키지만
go test -v ./internal/crypto
go test -v ./internal/crypto/server

# 빌드
cd cmd/crypto
go build -o crypto-sidecar main.go

# 컨테이너 빌드 & 푸시 (GHCR)
cd cmd/crypto
./deploy.sh
```

---

## 개발 방식

TDD 사이클을 따랐습니다. 실패하는 테스트를 먼저 작성하고, 통과하는 최소한의 코드를 구현한 다음, 리팩터링하는 순서로 진행했습니다. 구조적인 변경(리팩터링)과 동작 변경(기능 추가)은 커밋을 분리해서 히스토리를 명확하게 유지하려고 했습니다.

---

## 포트 정리

| 포트 | 역할 |
|------|------|
| `50051` | gRPC API 및 헬스체크 |
| `9273` | Prometheus 메트릭 (`/metrics`) |
# --------------------------------------------------
# 1. Build Stage
# --------------------------------------------------
FROM golang:1.25-alpine AS builder

# 필수 패키지 설치 (git은 private repo 사용 시 필요할 수 있음)
RUN apk add --no-cache git curl

WORKDIR /app

# [Layer Caching] 의존성 파일만 먼저 복사하여 다운로드 (소스 변경 시에도 캐시 유지)
COPY go.mod go.sum ./
RUN go mod download

# 소스 코드 전체 복사 및 빌드
COPY . .
# CGO_ENABLED=0: 정적 링크 바이너리 생성 (alpine/scratch 호환성 위함)
RUN CGO_ENABLED=0 GOOS=linux go build -o /bin/server ./cmd/crypto/main.go

# grpc_health_probe 다운로드 (런타임 이미지로 넘겨주기 위함)
RUN GRPC_HEALTH_PROBE_VERSION=v0.4.19 && \
    curl -Lo /bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-amd64 && \
    chmod +x /bin/grpc_health_probe

# --------------------------------------------------
# 2. Runtime Stage
# --------------------------------------------------
FROM alpine:latest

# 보안을 위해 Root가 아닌 사용자 추가
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# HTTPS 통신을 위한 인증서 및 타임존 데이터 설치
RUN apk --no-cache add ca-certificates tzdata

WORKDIR /app

# 빌드 스테이지에서 실행 파일과 헬스 체크 도구 가져오기
COPY --from=builder /bin/server /app/server
COPY --from=builder /bin/grpc_health_probe /bin/grpc_health_probe

# 권한 설정 (Non-root 유저 소유로 변경)
RUN chown -R appuser:appgroup /app

# 보안 유저로 전환
USER appuser

# gRPC 포트 노출
EXPOSE 50051

# Prometheus metrics 포트 노출
EXPOSE 9273

# 헬스 체크 설정 (5초 주기, 1초 타임아웃)
HEALTHCHECK --interval=5s --timeout=1s \
  CMD ["/bin/grpc_health_probe", "-addr=:50051"]

# 실행
ENTRYPOINT ["/app/server"]
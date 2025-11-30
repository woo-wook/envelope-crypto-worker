package observability

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

// TelemetryConfig OpenTelemetry 초기화에 필요한 설정
type TelemetryConfig struct {
	ServiceName          string
	OtlpEndpoint         string
	TracesSampler        string
	TracesSamplerArg     string
	EnableRuntimeMetrics bool
}

// Telemetry OpenTelemetry provider들을 관리하는 구조체
type Telemetry struct {
	TracerProvider *sdktrace.TracerProvider
	MeterProvider  *sdkmetric.MeterProvider
	logger         *slog.Logger
}

// InitTelemetry TracerProvider와 MeterProvider를 초기화합니다.
func InitTelemetry(ctx context.Context, cfg TelemetryConfig, logger *slog.Logger) (*Telemetry, error) {
	// Resource 생성 (서비스 정보) - SchemaURL 충돌 방지를 위해 Default()와 merge하지 않음
	res, err := resource.New(
		ctx,
		resource.WithAttributes(
			semconv.ServiceNameKey.String(cfg.ServiceName),
		),
		resource.WithFromEnv(), // OTEL_RESOURCE_ATTRIBUTES 환경 변수 지원
		resource.WithProcess(), // 프로세스 정보 (PID 등)
		resource.WithOS(),      // OS 정보
		resource.WithHost(),    // 호스트 정보
	)
	if err != nil {
		return nil, fmt.Errorf("resource 생성 실패: %w", err)
	}

	// Trace Provider 초기화
	tracerProvider, err := initTracerProvider(ctx, res, cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("TracerProvider 초기화 실패: %w", err)
	}

	// Meter Provider 초기화
	meterProvider, err := initMeterProvider(res, cfg, logger)
	if err != nil {
		// TracerProvider 정리
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tracerProvider.Shutdown(shutdownCtx)
		return nil, fmt.Errorf("MeterProvider 초기화 실패: %w", err)
	}

	// Global providers 설정
	otel.SetTracerProvider(tracerProvider)
	otel.SetMeterProvider(meterProvider)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	logger.Info("OpenTelemetry 초기화 완료", "service", cfg.ServiceName, "otlp_endpoint", cfg.OtlpEndpoint)

	return &Telemetry{
		TracerProvider: tracerProvider,
		MeterProvider:  meterProvider,
		logger:         logger,
	}, nil
}

// initTracerProvider OTLP gRPC exporter를 사용하는 TracerProvider를 생성합니다.
func initTracerProvider(ctx context.Context, res *resource.Resource, cfg TelemetryConfig, logger *slog.Logger) (*sdktrace.TracerProvider, error) {
	// OTLP gRPC exporter 생성
	exporter, err := otlptracegrpc.New(
		ctx,
		otlptracegrpc.WithEndpoint(cfg.OtlpEndpoint),
		otlptracegrpc.WithInsecure(), // TLS 미사용 (내부 네트워크)
	)
	if err != nil {
		return nil, fmt.Errorf("OTLP trace exporter 생성 실패: %w", err)
	}

	// Sampler 설정
	sampler, err := parseSampler(cfg.TracesSampler, cfg.TracesSamplerArg)
	if err != nil {
		return nil, fmt.Errorf("sampler 파싱 실패: %w", err)
	}

	logger.Info("Trace exporter 생성 완료", "endpoint", cfg.OtlpEndpoint, "sampler", cfg.TracesSampler)

	// TracerProvider 생성
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithBatcher(exporter),
		sdktrace.WithSampler(sampler),
	)

	return tp, nil
}

// initMeterProvider Prometheus exporter를 사용하는 MeterProvider를 생성합니다.
func initMeterProvider(res *resource.Resource, cfg TelemetryConfig, logger *slog.Logger) (*sdkmetric.MeterProvider, error) {
	// Prometheus exporter 생성
	exporter, err := prometheus.New()
	if err != nil {
		return nil, fmt.Errorf("Prometheus exporter 생성 실패: %w", err)
	}

	logger.Info("Prometheus exporter 생성 완료")

	// MeterProvider 생성
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(exporter),
	)

	// Go runtime metrics 활성화
	if cfg.EnableRuntimeMetrics {
		if err := runtime.Start(runtime.WithMinimumReadMemStatsInterval(time.Second)); err != nil {
			logger.Warn("Runtime metrics 시작 실패", "error", err)
		} else {
			logger.Info("Go runtime metrics 활성화")
		}
	}

	return mp, nil
}

// parseSampler 샘플링 설정을 파싱하여 Sampler를 반환합니다.
func parseSampler(samplerType, samplerArg string) (sdktrace.Sampler, error) {
	switch samplerType {
	case "always_on":
		return sdktrace.AlwaysSample(), nil
	case "always_off":
		return sdktrace.NeverSample(), nil
	case "traceidratio":
		ratio, err := strconv.ParseFloat(samplerArg, 64)
		if err != nil {
			return nil, fmt.Errorf("traceidratio sampler arg 파싱 실패: %w", err)
		}
		return sdktrace.TraceIDRatioBased(ratio), nil
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample()), nil
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample()), nil
	case "parentbased_traceidratio":
		ratio, err := strconv.ParseFloat(samplerArg, 64)
		if err != nil {
			return nil, fmt.Errorf("parentbased_traceidratio sampler arg 파싱 실패: %w", err)
		}
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio)), nil
	default:
		return nil, fmt.Errorf("지원하지 않는 sampler 타입: %s", samplerType)
	}
}

// Shutdown TracerProvider와 MeterProvider를 정상 종료합니다.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var err error

	if t.TracerProvider != nil {
		if shutdownErr := t.TracerProvider.Shutdown(ctx); shutdownErr != nil {
			err = fmt.Errorf("TracerProvider shutdown 실패: %w", shutdownErr)
			t.logger.Error("TracerProvider shutdown 실패", "error", shutdownErr)
		} else {
			t.logger.Info("TracerProvider shutdown 완료")
		}
	}

	if t.MeterProvider != nil {
		if shutdownErr := t.MeterProvider.Shutdown(ctx); shutdownErr != nil {
			if err != nil {
				err = fmt.Errorf("%w; MeterProvider shutdown 실패: %w", err, shutdownErr)
			} else {
				err = fmt.Errorf("MeterProvider shutdown 실패: %w", shutdownErr)
			}
			t.logger.Error("MeterProvider shutdown 실패", "error", shutdownErr)
		} else {
			t.logger.Info("MeterProvider shutdown 완료")
		}
	}

	return err
}

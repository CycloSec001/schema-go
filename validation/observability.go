package validation

import (
	"context"
	"sync"
	"time"

	"github.com/CycloSec001/schema-go/v2/schema"
)

type RunMetric struct {
	Boundary         schema.ValidationBoundary
	Profile          schema.ValidationProfile
	Status           schema.ValidationResultStatus
	ValidatorVersion string
	Duration         time.Duration
}

type LayerMetric struct {
	Profile  schema.ValidationProfile
	Layer    schema.ValidationLayer
	Status   schema.LayerStatus
	Duration time.Duration
}

type IssueMetric struct {
	Profile  schema.ValidationProfile
	Layer    schema.ValidationLayer
	Code     schema.IssueCode
	Severity schema.ValidationIssueSeverity
}

// Metrics receives bounded-cardinality validation observations. Tenant IDs,
// event IDs, paths, messages, and raw taxonomy values are intentionally absent.
type Metrics interface {
	ObserveRun(RunMetric)
	ObserveLayer(LayerMetric)
	ObserveIssue(IssueMetric)
}

type noopMetrics struct{}

func (noopMetrics) ObserveRun(RunMetric)     {}
func (noopMetrics) ObserveLayer(LayerMetric) {}
func (noopMetrics) ObserveIssue(IssueMetric) {}

type MetricsSnapshot struct {
	Runs   map[string]uint64
	Layers map[string]uint64
	Issues map[string]uint64
}

// MemoryMetrics is a concurrency-safe reference sink for tests and lightweight
// processes. Production adapters can bridge Metrics to their telemetry backend.
type MemoryMetrics struct {
	mu     sync.Mutex
	runs   map[string]uint64
	layers map[string]uint64
	issues map[string]uint64
}

func NewMemoryMetrics() *MemoryMetrics {
	return &MemoryMetrics{runs: map[string]uint64{}, layers: map[string]uint64{}, issues: map[string]uint64{}}
}

func (metrics *MemoryMetrics) ObserveRun(value RunMetric) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.runs[string(value.Boundary)+"|"+string(value.Profile)+"|"+string(value.Status)+"|"+value.ValidatorVersion]++
}

func (metrics *MemoryMetrics) ObserveLayer(value LayerMetric) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.layers[string(value.Profile)+"|"+string(value.Layer)+"|"+string(value.Status)]++
}

func (metrics *MemoryMetrics) ObserveIssue(value IssueMetric) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.issues[string(value.Profile)+"|"+string(value.Layer)+"|"+string(value.Code)+"|"+string(value.Severity)]++
}

func (metrics *MemoryMetrics) Snapshot() MetricsSnapshot {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	return MetricsSnapshot{Runs: copyCounts(metrics.runs), Layers: copyCounts(metrics.layers), Issues: copyCounts(metrics.issues)}
}

func copyCounts(source map[string]uint64) map[string]uint64 {
	result := make(map[string]uint64, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

type TraceAttributes struct {
	Boundary          schema.ValidationBoundary
	Profile           schema.ValidationProfile
	ValidatorVersion  string
	SchemaName        string
	SchemaVersion     schema.SemanticVersion
	SchemaFingerprint schema.SHA256Digest
}

type TraceSpan interface {
	AddIssue(schema.ValidationLayer, schema.IssueCode, schema.ValidationIssueSeverity)
	End(schema.ValidationResultStatus)
}

type Tracer interface {
	Start(context.Context, TraceAttributes) (context.Context, TraceSpan)
}

type noopTracer struct{}
type noopSpan struct{}

func (noopTracer) Start(ctx context.Context, _ TraceAttributes) (context.Context, TraceSpan) {
	return ctx, noopSpan{}
}
func (noopSpan) AddIssue(schema.ValidationLayer, schema.IssueCode, schema.ValidationIssueSeverity) {}
func (noopSpan) End(schema.ValidationResultStatus)                                                 {}

func Summary(result schema.ValidationResult) schema.ValidationSummary {
	return schema.ValidationSummary{
		Status: result.Status, Profile: result.Profile, Boundary: result.Boundary,
		ErrorCount: len(result.Errors), WarningCount: len(result.Warnings),
		Duration: result.Duration, IssueLimitReached: result.IssueLimitReached,
	}
}

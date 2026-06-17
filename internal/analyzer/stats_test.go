package analyzer

import (
	"testing"
	"time"
)

// ──────────────────────────────────────────────
// 百分位计算测试
// ──────────────────────────────────────────────

func TestPercentile_Normal(t *testing.T) {
	sorted := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if p := percentile(sorted, 50); p != 5.0 {
		t.Errorf("P50: expected 5, got %.2f", p)
	}
	if p := percentile(sorted, 95); p != 10.0 {
		t.Errorf("P95: expected 10, got %.2f", p)
	}
	if p := percentile(sorted, 99); p != 10.0 {
		t.Errorf("P99: expected 10, got %.2f", p)
	}
	if p := percentile(sorted, 0); p != 1.0 {
		t.Errorf("P0: expected 1, got %.2f", p)
	}
	if p := percentile(sorted, 100); p != 10.0 {
		t.Errorf("P100: expected 10, got %.2f", p)
	}
}

func TestPercentile_Empty(t *testing.T) {
	if p := percentile(nil, 50); p != 0 {
		t.Errorf("expected 0 for empty input, got %.2f", p)
	}
}

func TestPercentile_SingleElement(t *testing.T) {
	sorted := []float64{42.5}
	if p := percentile(sorted, 50); p != 42.5 {
		t.Errorf("P50: expected 42.5, got %.2f", p)
	}
	if p := percentile(sorted, 99); p != 42.5 {
		t.Errorf("P99: expected 42.5, got %.2f", p)
	}
}

func TestPercentile_TwoElements(t *testing.T) {
	sorted := []float64{1, 100}
	if p := percentile(sorted, 50); p != 1.0 {
		t.Errorf("P50: expected 1, got %.2f", p)
	}
	if p := percentile(sorted, 75); p != 100.0 {
		t.Errorf("P75: expected 100, got %.2f", p)
	}
}

// ──────────────────────────────────────────────
// 直方图测试
// ──────────────────────────────────────────────

func TestHistogram(t *testing.T) {
	sorted := []float64{0.5, 1.0, 2.5, 5.0, 15.0, 50.0, 200.0}
	hist := buildHistogram(sorted)

	bucket := func(name string) int {
		for _, b := range hist {
			if b.Range == name {
				return b.Count
			}
		}
		return -1
	}

	if bucket("0-1ms") != 1 {
		t.Errorf("0-1ms: expected 1, got %d", bucket("0-1ms"))
	}
	if bucket("1-2ms") != 1 {
		t.Errorf("1-2ms: expected 1, got %d", bucket("1-2ms"))
	}
	if bucket("2-5ms") != 1 {
		t.Errorf("2-5ms: expected 1, got %d", bucket("2-5ms"))
	}
	if bucket("5-10ms") != 1 {
		t.Errorf("5-10ms: expected 1, got %d", bucket("5-10ms"))
	}
	if bucket("10-20ms") != 1 {
		t.Errorf("10-20ms: expected 1, got %d", bucket("10-20ms"))
	}
	if bucket("50-100ms") != 1 {
		t.Errorf("50-100ms: expected 1, got %d", bucket("50-100ms"))
	}
	if bucket("100ms+") != 1 {
		t.Errorf("100ms+: expected 1, got %d", bucket("100ms+"))
	}
}

func TestHistogram_ExactBoundary(t *testing.T) {
	// 边界值：1ms, 2ms, 5ms 应归入上一档
	sorted := []float64{0, 1, 2, 5, 10, 20, 50, 100}
	hist := buildHistogram(sorted)

	bucket := func(name string) int {
		for _, b := range hist {
			if b.Range == name {
				return b.Count
			}
		}
		return -1
	}

	// 0 在 [0,1) → 0-1ms
	// 1 在 [1,2) → 1-2ms
	// 2 在 [2,5) → 2-5ms
	// 5 在 [5,10) → 5-10ms
	// 10 在 [10,20) → 10-20ms
	// 20 在 [20,50) → 20-50ms
	// 50 在 [50,100) → 50-100ms
	// 100 在 [100, MaxFloat) → 100ms+
	if bucket("0-1ms") != 1 {
		t.Errorf("0-1ms: expected 1, got %d", bucket("0-1ms"))
	}
	if bucket("1-2ms") != 1 {
		t.Errorf("1-2ms: expected 1, got %d", bucket("1-2ms"))
	}
	if bucket("2-5ms") != 1 {
		t.Errorf("2-5ms: expected 1, got %d", bucket("2-5ms"))
	}
	if bucket("5-10ms") != 1 {
		t.Errorf("5-10ms: expected 1, got %d", bucket("5-10ms"))
	}
	if bucket("10-20ms") != 1 {
		t.Errorf("10-20ms: expected 1, got %d", bucket("10-20ms"))
	}
	if bucket("20-50ms") != 1 {
		t.Errorf("20-50ms: expected 1, got %d", bucket("20-50ms"))
	}
	if bucket("50-100ms") != 1 {
		t.Errorf("50-100ms: expected 1, got %d", bucket("50-100ms"))
	}
	if bucket("100ms+") != 1 {
		t.Errorf("100ms+: expected 1, got %d", bucket("100ms+"))
	}
}

// ──────────────────────────────────────────────
// 统计计算基础测试
// ──────────────────────────────────────────────

func TestComputeStats_Empty(t *testing.T) {
	stats := ComputeStats(nil, 10)
	if stats.TotalTx != 0 {
		t.Errorf("expected 0 for empty stats, got %d", stats.TotalTx)
	}
	stats = ComputeStats([]*Transaction{}, 10)
	if stats.TotalTx != 0 {
		t.Errorf("expected 0 for empty slice, got %d", stats.TotalTx)
	}
}

func TestComputeStats_Single(t *testing.T) {
	txns := []*Transaction{
		{
			ID: 1, StartTime: ts(0), EndTime: ts(10), LatencyMs: 10.0,
			Mode: TxnAutocommit, ClientIP: "10.0.1.1",
			Statements: []Statement{
				{SQL: "SELECT 1", SendTime: ts(0), ResponseTime: ts(10)},
			},
		},
	}
	stats := ComputeStats(txns, 10)
	if stats.TotalTx != 1 {
		t.Errorf("TotalTx: expected 1, got %d", stats.TotalTx)
	}
	if stats.AvgLatencyMs != 10.0 {
		t.Errorf("AvgLatencyMs: expected 10.0, got %.2f", stats.AvgLatencyMs)
	}
	if stats.MinLatencyMs != 10.0 {
		t.Errorf("MinLatencyMs: expected 10.0, got %.2f", stats.MinLatencyMs)
	}
	if stats.MaxLatencyMs != 10.0 {
		t.Errorf("MaxLatencyMs: expected 10.0, got %.2f", stats.MaxLatencyMs)
	}
	if stats.SlowCount != 0 {
		t.Errorf("SlowCount: expected 0 (10ms not > 10ms), got %d", stats.SlowCount)
	}
}

func TestComputeStats_Multiple(t *testing.T) {
	txns := []*Transaction{
		{ID: 1, StartTime: ts(0), EndTime: ts(1), LatencyMs: 1.0},
		{ID: 2, StartTime: ts(0), EndTime: ts(5), LatencyMs: 5.0},
		{ID: 3, StartTime: ts(0), EndTime: ts(10), LatencyMs: 10.0},
		{ID: 4, StartTime: ts(0), EndTime: ts(20), LatencyMs: 20.0},
		{ID: 5, StartTime: ts(0), EndTime: ts(50), LatencyMs: 50.0},
	}
	stats := ComputeStats(txns, 10)
	if stats.TotalTx != 5 {
		t.Errorf("TotalTx: expected 5, got %d", stats.TotalTx)
	}
	// avg = (1+5+10+20+50)/5 = 17.2
	if stats.AvgLatencyMs != 17.2 {
		t.Errorf("AvgLatencyMs: expected 17.2, got %.2f", stats.AvgLatencyMs)
	}
	if stats.SlowCount != 2 { // 20 and 50 > 10
		t.Errorf("SlowCount: expected 2, got %d", stats.SlowCount)
	}
	if stats.P50Ms != 10.0 {
		t.Errorf("P50: expected 10.0, got %.2f", stats.P50Ms)
	}
	if stats.P95Ms != 50.0 {
		t.Errorf("P95: expected 50.0, got %.2f", stats.P95Ms)
	}
}

func TestComputeStats_SlowCountExactThreshold(t *testing.T) {
	// 恰好等于阈值的应不算慢事务
	txns := []*Transaction{
		{ID: 1, LatencyMs: 10.0},
		{ID: 2, LatencyMs: 10.001},
	}
	stats := ComputeStats(txns, 10)
	if stats.SlowCount != 1 {
		t.Errorf("expected 1 slow (only 10.001 > 10), got %d", stats.SlowCount)
	}
}

func TestComputeStats_QPS(t *testing.T) {
	// 两个事务在 2 秒的时间窗口内
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	txns := []*Transaction{
		{ID: 1, StartTime: base, EndTime: base.Add(1 * time.Second), LatencyMs: 1000},
		{ID: 2, StartTime: base.Add(500 * time.Millisecond), EndTime: base.Add(2 * time.Second), LatencyMs: 1500},
	}
	stats := ComputeStats(txns, 10)
	// capture span = 2s, 2 transactions → QPS = 1
	if stats.QPS != 1.0 {
		t.Errorf("QPS: expected 1.0, got %.2f", stats.QPS)
	}
}

// ──────────────────────────────────────────────
// Statement timing 测试
// ──────────────────────────────────────────────

func TestCollectStmtTimings(t *testing.T) {
	txns := []*Transaction{
		{
			Statements: []Statement{
				{SendTime: ts(0), ResponseTime: ts(5)},
				{SendTime: ts(10), ResponseTime: ts(15)},
				{SendTime: ts(20), ResponseTime: ts(25)},
			},
		},
	}
	stats := &Stats{}
	collectStmtTimings(txns, stats)

	if stats.AvgReqLatencyMs != 5.0 {
		t.Errorf("AvgReqLatencyMs: expected 5.0, got %.2f", stats.AvgReqLatencyMs)
	}
	if stats.AvgIdleGapMs != 5.0 {
		t.Errorf("AvgIdleGapMs: expected 5.0, got %.2f", stats.AvgIdleGapMs)
	}
}

func TestRoundTo2(t *testing.T) {
	tests := []struct {
		input float64
		want  float64
	}{
		{1.23456, 1.23},
		{1.235, 1.24},
		{0, 0},
		{99.999, 100.00},
		{-1.234, -1.23},
	}
	for _, tc := range tests {
		got := roundTo2(tc.input)
		if got != tc.want {
			t.Errorf("roundTo2(%f) = %.2f, want %.2f", tc.input, got, tc.want)
		}
	}
}

func TestAvgFloat64_Empty(t *testing.T) {
	if avg := avgFloat64(nil); avg != 0 {
		t.Errorf("expected 0, got %.2f", avg)
	}
}

func TestAvgFloat64(t *testing.T) {
	if avg := avgFloat64([]float64{1, 2, 3}); avg != 2.0 {
		t.Errorf("expected 2.0, got %.2f", avg)
	}
}

func TestBuildReportData_Empty(t *testing.T) {
	data := buildReportData(&Stats{}, ":3306", "10.0.1.1:12345", 10.0)
	if data.Meta.ReportTime == "" {
		t.Errorf("ReportTime should not be empty")
	}
	if data.Summary.TotalTx != 0 {
		t.Errorf("TotalTx: expected 0, got %d", data.Summary.TotalTx)
	}
}

func TestBuildReportData_WithStats(t *testing.T) {
	txns := []*Transaction{
		{ID: 1, StartTime: ts(0), EndTime: ts(5), LatencyMs: 5.0},
	}
	stats := ComputeStats(txns, 10)
	data := buildReportData(stats, ":3306", "10.0.1.1:12345", 10.0)
	if data.Summary.TotalTx != 1 {
		t.Errorf("TotalTx: expected 1, got %d", data.Summary.TotalTx)
	}
}
package analyzer

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"gdb-tcploader/internal/mysql"
)

// Stats holds computed statistics from analyzed transactions
type Stats struct {
	TotalTx       int
	AvgLatencyMs  float64
	MinLatencyMs  float64
	MaxLatencyMs  float64
	P50Ms         float64
	P75Ms         float64
	P90Ms         float64
	P95Ms         float64
	P99Ms         float64
	P999Ms        float64
	SlowCount     int
	QPS           float64
	ExplicitCount int
	AutocommitCnt int

	// Per-request timing aggregates
	AvgReqLatencyMs float64
	P50ReqLatencyMs float64
	P95ReqLatencyMs float64
	P99ReqLatencyMs float64
	AvgIdleGapMs    float64
	P50IdleGapMs    float64
	P95IdleGapMs    float64
	P99IdleGapMs    float64

	Histogram          []HistBucket
	SQLTypes           []SQLTypeStat
	SignatureBreakdown []SignatureStat
	ClientBreakdown    []ClientStat
	SlowTxns           []TxnDetail
	AllTxns           []TxnDetail

	CaptureStart time.Time
	CaptureEnd   time.Time
}

// HistBucket is a histogram bucket
type HistBucket struct {
	Range string `json:"range"`
	Count int    `json:"count"`
}

// SQLTypeStat holds per-SQL-type statistics
type SQLTypeStat struct {
	Type          string  `json:"type"`
	Count         int     `json:"count"`
	AvgMs         float64 `json:"avgMs"`
	P50Ms         float64 `json:"p50Ms"`
	P95Ms         float64 `json:"p95Ms"`
	P99Ms         float64 `json:"p99Ms"`
	MaxMs         float64 `json:"maxMs"`
	SlowPct       float64 `json:"slowPct"`
	ExplicitPct   float64 `json:"explicitPct"`
	AutocommitPct float64 `json:"autocommitPct"`
}

// SignatureStat holds per-transaction-signature statistics
type SignatureStat struct {
	Signature   string  `json:"signature"`
	Tables      string  `json:"tables"`
	Count       int     `json:"count"`
	AvgMs       float64 `json:"avgMs"`
	P50Ms       float64 `json:"p50Ms"`
	P95Ms       float64 `json:"p95Ms"`
	P99Ms       float64 `json:"p99Ms"`
	MaxMs       float64 `json:"maxMs"`
	SlowPct     float64 `json:"slowPct"`
	ExplicitPct float64 `json:"explicitPct"`
}

// ClientStat holds per-client-IP statistics
type ClientStat struct {
	ClientIP      string  `json:"clientIP"`
	Count         int     `json:"count"`
	AvgMs         float64 `json:"avgMs"`
	P50Ms         float64 `json:"p50Ms"`
	P95Ms         float64 `json:"p95Ms"`
	P99Ms         float64 `json:"p99Ms"`
	MaxMs         float64 `json:"maxMs"`
	SlowPct       float64 `json:"slowPct"`
	ExplicitPct   float64 `json:"explicitPct"`
}

// StmtTiming holds per-statement timing within a transaction
type StmtTiming struct {
	SQL              string  `json:"sql"`
	SQLType          string  `json:"sqlType"`
	SendTime         string  `json:"sendTime"`
	ResponseTime     string  `json:"responseTime"`
	RequestLatencyMs float64 `json:"requestLatencyMs"`
	IdleGapMs        float64 `json:"idleGapMs"`
}

// TxnDetail is a transaction detail row for the report
type TxnDetail struct {
	ID          int          `json:"id"`
	StartTime   string       `json:"startTime"`
	LatencyMs   float64      `json:"latencyMs"`
	SQLType     string       `json:"sqlType"`
	TxnMode     string       `json:"txnMode"`
	StmtCount   int          `json:"stmtCount"`
	SQLPreview  string       `json:"sqlPreview"`
	SQLFull     string       `json:"sqlFull"`
	StmtTimings []StmtTiming `json:"stmtTimings"`
	TotalReqMs  float64      `json:"totalReqMs"`
	TotalGapMs  float64      `json:"totalGapMs"`
	Signature   string       `json:"signature"`
	Tables      string       `json:"tables"`
	ClientIP    string       `json:"clientIP"`
}

// ComputeStats computes statistics from a list of transactions
func ComputeStats(txns []*Transaction, slowThresholdMs float64) *Stats {
	if len(txns) == 0 {
		return &Stats{}
	}

	// Sort by latency for percentile calculation
	sorted := make([]float64, len(txns))
	for i, t := range txns {
		sorted[i] = t.LatencyMs
	}
	sort.Float64s(sorted)

	n := len(sorted)
	stats := &Stats{
		TotalTx:      n,
		MinLatencyMs: sorted[0],
		MaxLatencyMs: sorted[n-1],
		P50Ms:        percentile(sorted, 50),
		P75Ms:        percentile(sorted, 75),
		P90Ms:        percentile(sorted, 90),
		P95Ms:        percentile(sorted, 95),
		P99Ms:        percentile(sorted, 99),
		P999Ms:       percentile(sorted, 99.9),
	}

	// Avg
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	stats.AvgLatencyMs = sum / float64(n)

	// Time range
	var earliest, latest time.Time
	for _, t := range txns {
		if earliest.IsZero() || t.StartTime.Before(earliest) {
			earliest = t.StartTime
		}
		if latest.IsZero() || t.EndTime.After(latest) {
			latest = t.EndTime
		}
	}
	stats.CaptureStart = earliest
	stats.CaptureEnd = latest

	durationSec := latest.Sub(earliest).Seconds()
	if durationSec > 0 {
		stats.QPS = float64(n) / durationSec
	}

	// Counts by mode
	for _, t := range txns {
		if t.Mode == TxnExplicit {
			stats.ExplicitCount++
		} else {
			stats.AutocommitCnt++
		}
	}

	// Histogram
	stats.Histogram = buildHistogram(sorted)

	// SQL type breakdown
	stats.SQLTypes = computeSQLTypeStats(txns, slowThresholdMs)

	// Signature breakdown
	stats.SignatureBreakdown = computeSignatureStats(txns, slowThresholdMs)

	// Client IP breakdown
	stats.ClientBreakdown = computeClientStats(txns, slowThresholdMs)

	// Per-request timing aggregates
	collectStmtTimings(txns, stats)

	// Slow transactions
	stats.SlowCount = 0
	for _, t := range txns {
		if t.LatencyMs > slowThresholdMs {
			stats.SlowCount++
			stats.SlowTxns = append(stats.SlowTxns, txnToDetail(t))
		}
	}
	// Sort slow txns by latency descending
	sort.Slice(stats.SlowTxns, func(i, j int) bool {
		return stats.SlowTxns[i].LatencyMs > stats.SlowTxns[j].LatencyMs
	})

	// All transactions (limited to 2000 for performance; StmtTimings stripped)
	maxAll := 2000
	if len(txns) > maxAll {
		txns = txns[:maxAll]
	}
	for _, t := range txns {
		detail := txnToDetail(t)
		detail.StmtTimings = nil // strip heavy nested data from bulk list
		stats.AllTxns = append(stats.AllTxns, detail)
	}

	return stats
}

// collectStmtTimings gathers per-statement request latencies and idle gaps
func collectStmtTimings(txns []*Transaction, stats *Stats) {
	var allReqLatencies []float64
	var allIdleGaps []float64

	for _, txn := range txns {
		var prevRespTime time.Time
		for i, s := range txn.Statements {
			// Request latency: send -> response
			if !s.ResponseTime.IsZero() {
				latency := float64(s.ResponseTime.Sub(s.SendTime)) / float64(time.Millisecond)
				allReqLatencies = append(allReqLatencies, latency)
			}
			// Idle gap: previous response -> current send
			if i > 0 && !prevRespTime.IsZero() {
				gap := float64(s.SendTime.Sub(prevRespTime)) / float64(time.Millisecond)
				if gap > 0 {
					allIdleGaps = append(allIdleGaps, gap)
				}
			}
			if !s.ResponseTime.IsZero() {
				prevRespTime = s.ResponseTime
			}
		}
	}

	if len(allReqLatencies) > 0 {
		sort.Float64s(allReqLatencies)
		stats.AvgReqLatencyMs = avgFloat64(allReqLatencies)
		stats.P50ReqLatencyMs = percentile(allReqLatencies, 50)
		stats.P95ReqLatencyMs = percentile(allReqLatencies, 95)
		stats.P99ReqLatencyMs = percentile(allReqLatencies, 99)
	}
	if len(allIdleGaps) > 0 {
		sort.Float64s(allIdleGaps)
		stats.AvgIdleGapMs = avgFloat64(allIdleGaps)
		stats.P50IdleGapMs = percentile(allIdleGaps, 50)
		stats.P95IdleGapMs = percentile(allIdleGaps, 95)
		stats.P99IdleGapMs = percentile(allIdleGaps, 99)
	}
}

func avgFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

func percentile(sorted []float64, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(float64(len(sorted))*pct/100.0)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func buildHistogram(sorted []float64) []HistBucket {
	buckets := []struct {
		name string
		min  float64
		max  float64
	}{
		{"0-1ms", 0, 1},
		{"1-2ms", 1, 2},
		{"2-5ms", 2, 5},
		{"5-10ms", 5, 10},
		{"10-20ms", 10, 20},
		{"20-50ms", 20, 50},
		{"50-100ms", 50, 100},
		{"100ms+", 100, math.MaxFloat64},
	}

	result := make([]HistBucket, len(buckets))
	for i, b := range buckets {
		result[i].Range = b.name
		for _, v := range sorted {
			if v >= b.min && v < b.max {
				result[i].Count++
			}
		}
	}
	return result
}

func computeSQLTypeStats(txns []*Transaction, slowThresholdMs float64) []SQLTypeStat {
	typeMap := make(map[string][]*Transaction)
	for _, t := range txns {
		typeMap[t.PrimaryType] = append(typeMap[t.PrimaryType], t)
	}

	var result []SQLTypeStat
	for sqlType, typeTxns := range typeMap {
		latencies := make([]float64, len(typeTxns))
		for i, t := range typeTxns {
			latencies[i] = t.LatencyMs
		}
		sort.Float64s(latencies)

		var sum float64
		var slowCount, explicitCount int
		for _, t := range typeTxns {
			sum += t.LatencyMs
			if t.LatencyMs > slowThresholdMs {
				slowCount++
			}
			if t.Mode == TxnExplicit {
				explicitCount++
			}
		}

		n := len(typeTxns)
		stat := SQLTypeStat{
			Type:          sqlType,
			Count:         n,
			AvgMs:         sum / float64(n),
			P50Ms:         percentile(latencies, 50),
			P95Ms:         percentile(latencies, 95),
			P99Ms:         percentile(latencies, 99),
			MaxMs:         latencies[n-1],
			SlowPct:       roundTo2(float64(slowCount) / float64(n) * 100),
			ExplicitPct:   roundTo2(float64(explicitCount) / float64(n) * 100),
			AutocommitPct: roundTo2(float64(n-explicitCount) / float64(n) * 100),
		}
		result = append(result, stat)
	}

	// Sort by count descending
	sort.Slice(result, func(i, j int) bool {
		return result[i].Count > result[j].Count
	})
	return result
}

func computeSignatureStats(txns []*Transaction, slowThresholdMs float64) []SignatureStat {
	sigMap := make(map[string][]*Transaction)
	for _, t := range txns {
		if t.Signature != "" {
			sigMap[t.Signature] = append(sigMap[t.Signature], t)
		}
	}

	var result []SignatureStat
	for sig, sigTxns := range sigMap {
		latencies := make([]float64, len(sigTxns))
		for i, t := range sigTxns {
			latencies[i] = t.LatencyMs
		}
		sort.Float64s(latencies)

		var sum float64
		var slowCount, explicitCount int
		for _, t := range sigTxns {
			sum += t.LatencyMs
			if t.LatencyMs > slowThresholdMs {
				slowCount++
			}
			if t.Mode == TxnExplicit {
				explicitCount++
			}
		}

		n := len(sigTxns)

		// Collect unique table names from all statements in this signature group
		var tableSet []string
		tableSeen := make(map[string]bool)
		for _, t := range sigTxns {
			for _, s := range t.Statements {
				for _, tbl := range s.Tables {
					if !tableSeen[tbl] {
						tableSeen[tbl] = true
						tableSet = append(tableSet, tbl)
					}
				}
			}
		}

		stat := SignatureStat{
			Signature:   sig,
			Tables:      strings.Join(tableSet, ", "),
			Count:       n,
			AvgMs:       roundTo2(sum / float64(n)),
			P50Ms:       roundTo2(percentile(latencies, 50)),
			P95Ms:       roundTo2(percentile(latencies, 95)),
			P99Ms:       roundTo2(percentile(latencies, 99)),
			MaxMs:       roundTo2(latencies[n-1]),
			SlowPct:     roundTo2(float64(slowCount) / float64(n) * 100),
			ExplicitPct: roundTo2(float64(explicitCount) / float64(n) * 100),
		}
		result = append(result, stat)
	}

	// Sort by count descending
	sort.Slice(result, func(i, j int) bool {
		return result[i].Count > result[j].Count
	})
	return result
}

func computeClientStats(txns []*Transaction, slowThresholdMs float64) []ClientStat {
	clientMap := make(map[string][]*Transaction)
	for _, t := range txns {
		if t.ClientIP != "" {
			clientMap[t.ClientIP] = append(clientMap[t.ClientIP], t)
		}
	}

	var result []ClientStat
	for ip, clientTxns := range clientMap {
		latencies := make([]float64, len(clientTxns))
		for i, t := range clientTxns {
			latencies[i] = t.LatencyMs
		}
		sort.Float64s(latencies)

		var sum float64
		var slowCount, explicitCount int
		for _, t := range clientTxns {
			sum += t.LatencyMs
			if t.LatencyMs > slowThresholdMs {
				slowCount++
			}
			if t.Mode == TxnExplicit {
				explicitCount++
			}
		}

		n := len(clientTxns)
		stat := ClientStat{
			ClientIP:      ip,
			Count:         n,
			AvgMs:         roundTo2(sum / float64(n)),
			P50Ms:         roundTo2(percentile(latencies, 50)),
			P95Ms:         roundTo2(percentile(latencies, 95)),
			P99Ms:         roundTo2(percentile(latencies, 99)),
			MaxMs:         roundTo2(latencies[n-1]),
			SlowPct:       roundTo2(float64(slowCount) / float64(n) * 100),
			ExplicitPct:   roundTo2(float64(explicitCount) / float64(n) * 100),
		}
		result = append(result, stat)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Count > result[j].Count
	})
	return result
}

func txnToDetail(t *Transaction) TxnDetail {
	var fullSQL string
	var previews []string
	var stmtTimings []StmtTiming
	var totalReqMs, totalGapMs float64
	var prevRespTime time.Time

	for i, s := range t.Statements {
		fullSQL += s.SQL + "\n"
		previews = append(previews, mysql.TruncateSQL(s.SQL, 80))

		// Per-statement timing
		latency := 0.0
		gap := 0.0
		respTimeStr := ""

		if !s.ResponseTime.IsZero() {
			latency = float64(s.ResponseTime.Sub(s.SendTime)) / float64(time.Millisecond)
			respTimeStr = s.ResponseTime.Format("15:04:05.000000")
		}
		if i > 0 && !prevRespTime.IsZero() {
			gap = float64(s.SendTime.Sub(prevRespTime)) / float64(time.Millisecond)
			if gap < 0 {
				gap = 0
			}
		}

		totalReqMs += latency
		totalGapMs += gap
		if !s.ResponseTime.IsZero() {
			prevRespTime = s.ResponseTime
		}

		stmtTimings = append(stmtTimings, StmtTiming{
			SQL:              mysql.TruncateSQL(s.SQL, 120),
			SQLType:          mysql.ClassifySQL(s.SQL),
			SendTime:         s.SendTime.Format("15:04:05.000000"),
			ResponseTime:     respTimeStr,
			RequestLatencyMs: roundTo2(latency),
			IdleGapMs:        roundTo2(gap),
		})
	}

	preview := ""
	if len(previews) > 0 {
		preview = previews[0]
		if len(previews) > 1 {
			preview += " (+ " + strconv.Itoa(len(previews)-1) + " more stmts)"
		}
	}

	// Collect unique table names for display
	var tables []string
	tableSeen := make(map[string]bool)
	for _, s := range t.Statements {
		for _, tbl := range s.Tables {
			if !tableSeen[tbl] {
				tableSeen[tbl] = true
				tables = append(tables, tbl)
			}
		}
	}

	return TxnDetail{
		ID:          t.ID,
		StartTime:   t.StartTime.Format("15:04:05.000"),
		LatencyMs:   t.LatencyMs,
		SQLType:     t.PrimaryType,
		TxnMode:     t.Mode.String(),
		StmtCount:   t.StmtCount,
		SQLPreview:  preview,
		SQLFull:     fullSQL,
		StmtTimings: stmtTimings,
		TotalReqMs:  roundTo2(totalReqMs),
		TotalGapMs:  roundTo2(totalGapMs),
		Signature:   t.Signature,
		Tables:      strings.Join(tables, ", "),
		ClientIP:    t.ClientIP,
	}
}

func roundTo2(v float64) float64 {
	return math.Round(v*100) / 100
}

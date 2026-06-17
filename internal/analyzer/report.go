package analyzer

import (
	_ "embed"
	"encoding/json"
	"os"
	"strings"
	"time"
)

//go:embed report.tmpl
var reportTemplate string

// ReportData is the JSON structure injected into the HTML template
type ReportData struct {
	Meta struct {
		ReportTime      string  `json:"reportTime"`
		CaptureStart    string  `json:"captureStart"`
		CaptureEnd      string  `json:"captureEnd"`
		ServerAddr      string  `json:"serverAddr"`
		ClientAddr      string  `json:"clientAddr"`
		SlowThresholdMs float64 `json:"slowThresholdMs"`
		IsLive          bool    `json:"isLive"`
	} `json:"meta"`
	Summary struct {
		TotalTx         int     `json:"totalTx"`
		AvgLatencyMs    float64 `json:"avgLatencyMs"`
		P50Ms           float64 `json:"p50Ms"`
		P75Ms           float64 `json:"p75Ms"`
		P90Ms           float64 `json:"p90Ms"`
		P95Ms           float64 `json:"p95Ms"`
		P99Ms           float64 `json:"p99Ms"`
		P999Ms          float64 `json:"p999Ms"`
		MaxLatencyMs    float64 `json:"maxLatencyMs"`
		SlowCount       int     `json:"slowCount"`
		QPS             float64 `json:"qps"`
		ExplicitCount   int     `json:"explicitCount"`
		AutocommitCnt   int     `json:"autocommitCount"`
		AvgReqLatencyMs float64 `json:"avgReqLatencyMs"`
		AvgIdleGapMs    float64 `json:"avgIdleGapMs"`
	} `json:"summary"`
	Histogram          []HistBucket    `json:"histogram"`
	SQLTypes           []SQLTypeStat   `json:"sqlTypes"`
	SignatureBreakdown []SignatureStat `json:"signatureBreakdown"`
	ClientBreakdown    []ClientStat    `json:"clientBreakdown"`
	SlowTxns           []TxnDetail     `json:"slowTxns"`
	AllTxns            []TxnDetail     `json:"allTxns"`
}

// GenerateReport generates an HTML report from statistics
func GenerateReport(stats *Stats, serverAddr, clientAddr string, slowThresholdMs float64, outputPath string) error {
	data := buildReportData(stats, serverAddr, clientAddr, slowThresholdMs)

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return err
	}

	// Replace the placeholder in the template
	output := strings.Replace(reportTemplate, "/*__REPORT_DATA__*/ {}", "/*__REPORT_DATA__*/ "+string(jsonBytes), 1)

	return os.WriteFile(outputPath, []byte(output), 0644)
}

func buildReportData(stats *Stats, serverAddr, clientAddr string, slowThresholdMs float64) ReportData {
	var data ReportData

	data.Meta.ReportTime = time.Now().Format("2006-01-02 15:04:05")
	data.Meta.CaptureStart = stats.CaptureStart.Format("2006-01-02 15:04:05")
	data.Meta.CaptureEnd = stats.CaptureEnd.Format("2006-01-02 15:04:05")
	data.Meta.ServerAddr = serverAddr
	data.Meta.ClientAddr = clientAddr
	data.Meta.SlowThresholdMs = slowThresholdMs
	data.Meta.IsLive = false

	data.Summary.TotalTx = stats.TotalTx
	data.Summary.AvgLatencyMs = roundTo2(stats.AvgLatencyMs)
	data.Summary.P50Ms = roundTo2(stats.P50Ms)
	data.Summary.P75Ms = roundTo2(stats.P75Ms)
	data.Summary.P90Ms = roundTo2(stats.P90Ms)
	data.Summary.P95Ms = roundTo2(stats.P95Ms)
	data.Summary.P99Ms = roundTo2(stats.P99Ms)
	data.Summary.P999Ms = roundTo2(stats.P999Ms)
	data.Summary.MaxLatencyMs = roundTo2(stats.MaxLatencyMs)
	data.Summary.SlowCount = stats.SlowCount
	data.Summary.QPS = roundTo2(stats.QPS)
	data.Summary.ExplicitCount = stats.ExplicitCount
	data.Summary.AutocommitCnt = stats.AutocommitCnt
	data.Summary.AvgReqLatencyMs = roundTo2(stats.AvgReqLatencyMs)
	data.Summary.AvgIdleGapMs = roundTo2(stats.AvgIdleGapMs)

	data.Histogram = stats.Histogram
	data.SQLTypes = stats.SQLTypes
	data.SignatureBreakdown = stats.SignatureBreakdown
	data.ClientBreakdown = stats.ClientBreakdown
	data.SlowTxns = stats.SlowTxns
	data.AllTxns = stats.AllTxns

	return data
}

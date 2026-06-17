// Package server provides HTTP API for querying captured MySQL transactions
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"gdb-tcploader/internal/store"
)

// Serve starts the HTTP API server
func Serve(addr string, db *store.Store) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handleWeb(db))
	mux.HandleFunc("/api/captures", handleCaptures(db))
	mux.HandleFunc("/api/stats", handleStats(db))
	mux.HandleFunc("/api/transactions", handleTransactions(db))
	mux.HandleFunc("/api/transaction/", handleTransactionDetail(db))
	mux.HandleFunc("/api/signatures", handleSignatures(db))
	mux.HandleFunc("/api/clients", handleClients(db))
	mux.HandleFunc("/api/correlations", handleCorrelations(db))
	mux.HandleFunc("/api/upload", handleUpload(db))
	mux.HandleFunc("/api/compare", handleCompare(db))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	fmt.Printf("Serving on %s\n", addr)
	return http.ListenAndServe(addr, mux)
}

func handleWeb(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, webPageHTML)
	}
}

func handleCaptures(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			idStr := r.URL.Query().Get("id")
			id, err := strconv.Atoi(idStr)
			if err != nil {
				http.Error(w, "invalid id", http.StatusBadRequest)
				return
			}
			if err := db.DeleteCapture(int64(id)); err != nil {
				httpError(w, err)
				return
			}
			writeJSON(w, map[string]string{"status": "ok"})
		default:
			caps, err := db.ListCaptures()
			if err != nil {
				httpError(w, err)
				return
			}
			writeJSON(w, caps)
		}
	}
}

func handleStats(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := parseQuery(r)
		txns, total, err := db.QueryTransactions(q)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]any{
			"total":     total,
			"count":     len(txns),
			"latencies": computeLatencyStats(txns),
		})
	}
}

func handleTransactions(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := parseQuery(r)
		txns, total, err := db.QueryTransactions(q)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]any{
			"data":  txns,
			"total": total,
			"limit": q.Limit,
			"offset": q.Offset,
		})
	}
}

func handleTransactionDetail(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimPrefix(r.URL.Path, "/api/transaction/")
		id, err := strconv.Atoi(idStr)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		txn, stmts, err := db.GetTransaction(id)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]any{
			"transaction": txn,
			"statements":  stmts,
		})
	}
}

func handleSignatures(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var captureID int64
		if v := r.URL.Query().Get("capture_id"); v != "" {
			captureID, _ = strconv.ParseInt(v, 10, 64)
		}
		result, err := db.QuerySignatureStats(captureID, 10)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, result)
	}
}

func handleClients(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var captureID int64
		if v := r.URL.Query().Get("capture_id"); v != "" {
			captureID, _ = strconv.ParseInt(v, 10, 64)
		}
		result, err := db.QueryClientStats(captureID)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, result)
	}
}

func handleCorrelations(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		appID, _ := strconv.ParseInt(r.URL.Query().Get("app"), 10, 64)
		dbID, _ := strconv.ParseInt(r.URL.Query().Get("db"), 10, 64)
		corrs, err := db.QueryCorrelations(appID, dbID)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, corrs)
	}
}

func parseQuery(r *http.Request) store.Query {
	q := store.Query{
		Limit: 200,
	}
	if v := r.URL.Query().Get("capture_id"); v != "" {
		q.CaptureID, _ = strconv.ParseInt(v, 10, 64)
	}
	if v := r.URL.Query().Get("min_ms"); v != "" {
		q.MinMs, _ = strconv.ParseFloat(v, 64)
	}
	if v := r.URL.Query().Get("max_ms"); v != "" {
		q.MaxMs, _ = strconv.ParseFloat(v, 64)
	}
	q.SQLType = r.URL.Query().Get("sql_type")
	q.ClientIP = r.URL.Query().Get("client_ip")
	q.Signature = r.URL.Query().Get("signature")
	q.TxnMode = r.URL.Query().Get("mode")
	if v := r.URL.Query().Get("limit"); v != "" {
		q.Limit, _ = strconv.Atoi(v)
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		q.Offset, _ = strconv.Atoi(v)
	}
	q.SortBy = r.URL.Query().Get("sort_by")
	q.SortOrder = r.URL.Query().Get("sort_order")
	return q
}

type signatureStat struct {
	Signature     string    `json:"signature"`
	Count         int       `json:"count"`
	Latencies     []float64 `json:"-"`
	AvgMs         float64   `json:"avgMs"`
	P50Ms         float64   `json:"p50Ms"`
	P95Ms         float64   `json:"p95Ms"`
	P99Ms         float64   `json:"p99Ms"`
	MaxMs         float64   `json:"maxMs"`
	SlowPct       float64   `json:"slowPct"`
	ExplicitCount int       `json:"-"`
	ExplicitPct   float64   `json:"explicitPct"`
	SlowCount     int       `json:"-"`
}

func (s *signatureStat) compute() {
	if len(s.Latencies) == 0 {
		return
	}
	var sum float64
	for _, v := range s.Latencies {
		sum += v
	}
	s.AvgMs = round2(sum / float64(len(s.Latencies)))
	p50 := percentile(s.Latencies, 50)
	s.P50Ms = round2(p50)
	s.P95Ms = round2(percentile(s.Latencies, 95))
	s.P99Ms = round2(percentile(s.Latencies, 99))
	s.MaxMs = round2(s.Latencies[len(s.Latencies)-1])
	s.SlowPct = round2(float64(s.SlowCount) / float64(len(s.Latencies)) * 100)
	s.ExplicitPct = round2(float64(s.ExplicitCount) / float64(len(s.Latencies)) * 100)
}

type clientStat struct {
	ClientIP  string    `json:"clientIP"`
	Count     int       `json:"count"`
	Latencies []float64 `json:"-"`
	AvgMs     float64   `json:"avgMs"`
	P50Ms     float64   `json:"p50Ms"`
	P95Ms     float64   `json:"p95Ms"`
	P99Ms     float64   `json:"p99Ms"`
	MaxMs     float64   `json:"maxMs"`
	SlowPct   float64   `json:"slowPct"`
}

func (c *clientStat) compute() {
	if len(c.Latencies) == 0 {
		return
	}
	var sum float64
	for _, v := range c.Latencies {
		sum += v
	}
	c.AvgMs = round2(sum / float64(len(c.Latencies)))
	c.P50Ms = round2(percentile(c.Latencies, 50))
	c.P95Ms = round2(percentile(c.Latencies, 95))
	c.P99Ms = round2(percentile(c.Latencies, 99))
	c.MaxMs = round2(c.Latencies[len(c.Latencies)-1])
	slow := 0
	for _, v := range c.Latencies {
		if v > 10 {
			slow++
		}
	}
	c.SlowPct = round2(float64(slow) / float64(len(c.Latencies)) * 100)
}

func computeLatencyStats(txns []store.TxnRow) map[string]float64 {
	if len(txns) == 0 {
		return map[string]float64{}
	}
	var lats []float64
	for _, t := range txns {
		lats = append(lats, t.LatencyMs)
	}
	return map[string]float64{
		"avg": round2(avg(lats)),
		"p50": round2(percentile(lats, 50)),
		"p95": round2(percentile(lats, 95)),
		"p99": round2(percentile(lats, 99)),
		"max": round2(maxF(lats)),
	}
}

func avg(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

func maxF(vals []float64) float64 {
	m := vals[0]
	for _, v := range vals[1:] {
		if v > m {
			m = v
		}
	}
	return m
}

func percentile(sorted []float64, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	s := make([]float64, len(sorted))
	copy(s, sorted)
	sort.Float64s(s)
	idx := int(float64(len(s))*pct/100.0 + 0.5) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return s[idx]
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func httpError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

// Correlate matches transactions between app-server and db-server captures
func Correlate(db *store.Store) error {
	captures, err := db.ListCaptures()
	if err != nil {
		return fmt.Errorf("failed to list captures: %w", err)
	}

	var appCaps, dbCaps []store.Capture
	for _, c := range captures {
		if c.Source == "app-server" {
			appCaps = append(appCaps, c)
		} else if c.Source == "db-server" {
			dbCaps = append(dbCaps, c)
		}
	}

	if len(appCaps) == 0 || len(dbCaps) == 0 {
		fmt.Println("No matching app-server and db-server captures found.")
		fmt.Println("Use -source app-server and -source db-server when importing.")
		return nil
	}

	fmt.Printf("Found %d app-server capture(s) and %d db-server capture(s)\n", len(appCaps), len(dbCaps))

	totalMatches := 0
	for _, appCap := range appCaps {
		for _, dbCap := range dbCaps {
			matches, err := correlateCapturePair(db, int64(appCap.ID), int64(dbCap.ID))
			if err != nil {
				fmt.Printf("  Warning: correlation error for captures %d<->%d: %v\n", appCap.ID, dbCap.ID, err)
				continue
			}
			totalMatches += matches
			fmt.Printf("  Captures %d (%s) <-> %d (%s): %d transaction pairs matched\n",
				appCap.ID, appCap.Source, dbCap.ID, dbCap.Source, matches)
		}
	}

	fmt.Printf("\nCorrelation complete: %d transaction pairs matched\n", totalMatches)
	return nil
}

// correlateCapturePair matches transactions between one app capture and one db capture
func correlateCapturePair(db *store.Store, appCapID, dbCapID int64) (int, error) {
	// Get all app-side transactions with connection_id
	appTxns, err := db.QueryTransactionsByCapture(appCapID)
	if err != nil {
		return 0, err
	}

	// Get all db-side transactions with connection_id
	dbTxns, err := db.QueryTransactionsByCapture(dbCapID)
	if err != nil {
		return 0, err
	}

	// Group by connection_id
	appByConn := groupByConnID(appTxns)
	dbByConn := groupByConnID(dbTxns)

	matches := 0
	for connID, appList := range appByConn {
		dbList, ok := dbByConn[connID]
		if !ok {
			continue
		}

		// Match by flow_order within the same connection
		pairs := matchByFlowOrder(appList, dbList)
		for _, pair := range pairs {
			overhead := pair.app.LatencyMs - pair.db.LatencyMs
			if overhead < 0 {
				overhead = 0
			}
			score := computeMatchScore(pair.app, pair.db)

			corr := &store.CorrelationRow{
				AppCaptureID:      int(appCapID),
				DBCaptureID:       int(dbCapID),
				AppTxnID:          pair.app.ID,
				DBTxnID:           pair.db.ID,
				AppLatencyMs:      pair.app.LatencyMs,
				DBLatencyMs:       pair.db.LatencyMs,
				NetworkOverheadMs: overhead,
				MatchScore:        score,
			}
			if err := db.InsertCorrelation(corr); err != nil {
				return matches, err
			}

			// Update match status
			db.UpdateMatchStatus(pair.app.ID, "matched")
			db.UpdateMatchStatus(pair.db.ID, "matched")
			matches++
		}
	}

	return matches, nil
}

type txnPair struct {
	app store.TxnRow
	db  store.TxnRow
}

func groupByConnID(txns []store.TxnRow) map[uint32][]store.TxnRow {
	result := make(map[uint32][]store.TxnRow)
	for _, t := range txns {
		result[t.ConnectionID] = append(result[t.ConnectionID], t)
	}
	return result
}

func matchByFlowOrder(appTxns, dbTxns []store.TxnRow) []txnPair {
	sortByFlowOrder(appTxns)
	sortByFlowOrder(dbTxns)

	// Build map for O(1) lookup by flow_order
	appMap := make(map[int]store.TxnRow, len(appTxns))
	for _, t := range appTxns {
		appMap[t.FlowOrder] = t
	}

	var pairs []txnPair
	for _, dbTxn := range dbTxns {
		appTxn, ok := appMap[dbTxn.FlowOrder]
		if !ok {
			continue
		}
		pairs = append(pairs, txnPair{app: appTxn, db: dbTxn})
	}
	return pairs
}

func sortByFlowOrder(txns []store.TxnRow) {
	sort.Slice(txns, func(i, j int) bool {
		return txns[i].FlowOrder < txns[j].FlowOrder
	})
}

func computeMatchScore(app, db store.TxnRow) float64 {
	score := 0.0

	// Same connection_id: +0.4
	if app.ConnectionID == db.ConnectionID && app.ConnectionID > 0 {
		score += 0.4
	}

	// Same signature: +0.3
	if app.Signature != "" && app.Signature == db.Signature {
		score += 0.3
	}

	// Same primary type: +0.15
	if app.PrimaryType == db.PrimaryType {
		score += 0.15
	}

	// Same stmt count: +0.1
	if app.StmtCount == db.StmtCount {
		score += 0.1
	}

	// Latency ratio reasonable (app >= db): +0.05
	if app.LatencyMs >= db.LatencyMs {
		score += 0.05
	}

	return score
}

const webPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>gdb-tcploader — MySQL Transaction Analyzer</title>
<style>
:root { --bg:#0f1117; --card:#1a1d26; --border:#2a2d3a; --text:#e1e4e8; --text-muted:#8b949e; --accent:#58a6ff; --green:#3fb950; --yellow:#d29922; --red:#f85149; --sidebar-w:200px; }
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; display:flex; min-height:100vh; }

/* Sidebar */
.sidebar { width:var(--sidebar-w); background:var(--card); border-right:1px solid var(--border); position:fixed; top:0; left:0; height:100vh; padding:16px 0; }
.sidebar h1 { font-size:14px; padding:0 16px 16px; border-bottom:1px solid var(--border); margin-bottom:8px; }
.sidebar h1 span { color:var(--accent); }
.sidebar nav { display:flex; flex-direction:column; gap:2px; padding:8px; }
.sidebar nav a { display:flex; align-items:center; gap:8px; padding:8px 12px; border-radius:6px; color:var(--text-muted); text-decoration:none; font-size:13px; cursor:pointer; transition:all 0.15s; }
.sidebar nav a:hover { background:rgba(88,166,255,0.08); color:var(--text); }
.sidebar nav a.active { background:rgba(88,166,255,0.15); color:var(--accent); font-weight:500; }
.sidebar nav a .icon { font-size:16px; width:20px; text-align:center; }

/* Main */
.main { margin-left:var(--sidebar-w); flex:1; padding:24px 32px; min-width:0; }
.tab { display:none; }
.tab.active { display:block; }

/* Tables */
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { padding:8px 12px; text-align:left; border-bottom:1px solid var(--border); }
th { color:var(--text-muted); font-size:11px; text-transform:uppercase; letter-spacing:0.5px; position:sticky; top:0; background:var(--card); }
tr:hover td { background:rgba(88,166,255,0.05); }
.badge { display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; }
.badge-app { background:rgba(188,140,255,0.15); color:#bc8cff; }
.badge-db { background:rgba(57,210,192,0.15); color:#39d2c0; }
.mono { font-family:'SF Mono',Monaco,Consolas,monospace; font-size:12px; }
.filter-bar { display:flex; gap:12px; margin-bottom:16px; flex-wrap:wrap; align-items:center; }
.filter-bar input, .filter-bar select { background:var(--card); border:1px solid var(--border); color:var(--text); border-radius:6px; padding:6px 12px; font-size:13px; }
.filter-bar input { width:120px; }
.filter-bar button { background:var(--accent); color:#000; border:none; border-radius:6px; padding:6px 16px; font-size:13px; cursor:pointer; }
.filter-bar button:hover { opacity:0.9; }
.table-wrap { background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:auto; max-height:calc(100vh - 200px); }
.pagination { display:flex; gap:8px; align-items:center; margin-top:12px; font-size:13px; }
.pagination button { background:var(--card); border:1px solid var(--border); color:var(--text); border-radius:4px; padding:4px 12px; cursor:pointer; }
.pagination button:hover:not(:disabled) { background:var(--accent); color:#000; }
.pagination button:disabled { opacity:0.3; cursor:default; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:24px; }
.stat-card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px; }
.stat-card .label { font-size:11px; color:var(--text-muted); text-transform:uppercase; }
.stat-card .value { font-size:22px; font-weight:700; margin-top:4px; }
.sql-tag { display:inline-block; padding:1px 6px; border-radius:3px; font-size:11px; font-weight:600; }
.sql-select { background:rgba(88,166,255,0.15); color:#58a6ff; }
.sql-insert { background:rgba(63,185,80,0.15); color:#3fb950; }
.sql-update { background:rgba(210,153,34,0.15); color:#d29922; }
.sql-delete { background:rgba(248,81,73,0.15); color:#f85149; }
.sql-begin { background:rgba(188,140,255,0.15); color:#bc8cff; }
.sql-commit { background:rgba(57,210,192,0.15); color:#39d2c0; }
.sql-other { background:rgba(139,148,158,0.15); color:#8b949e; }
.del-btn { background:none; border:none; color:var(--red); cursor:pointer; font-size:16px; padding:0 4px; }
.del-btn:hover { opacity:0.7; }
.empty { text-align:center; color:var(--text-muted); padding:40px 20px; }
</style>
</head>
<body>
<div class="sidebar">
  <h1><span>MySQL</span> Analyzer</h1>
  <nav>
    <a class="active" onclick="switchTab('overview')" id="nav-overview"><span class="icon">&#9632;</span> Overview</a>
    <a onclick="switchTab('transactions')" id="nav-transactions"><span class="icon">&#9654;</span> Transactions</a>
    <a onclick="switchTab('signatures')" id="nav-signatures"><span class="icon">&#9830;</span> Signatures</a>
    <a onclick="switchTab('clients')" id="nav-clients"><span class="icon">&#128187;</span> Clients</a>
    <a onclick="switchTab('captures')" id="nav-captures"><span class="icon">&#128451;</span> Captures</a>
    <a onclick="switchTab('upload')" id="nav-upload"><span class="icon">&#128228;</span> Upload</a>
    <a onclick="switchTab('compare')" id="nav-compare"><span class="icon">&#8644;</span> Compare</a>
  </nav>
</div>

<div class="main">
  <!-- Overview -->
  <div class="tab active" id="tab-overview">
    <h2 style="font-size:18px;margin-bottom:16px;">Dashboard</h2>
    <div class="stats" id="overviewStats">
      <div class="stat-card"><div class="label">Total Txns</div><div class="value" id="ovTotal">-</div></div>
      <div class="stat-card"><div class="label">Avg Latency</div><div class="value" id="ovAvg">-</div></div>
      <div class="stat-card"><div class="label">P50</div><div class="value" id="ovP50">-</div></div>
      <div class="stat-card"><div class="label">P95</div><div class="value" id="ovP95">-</div></div>
      <div class="stat-card"><div class="label">P99</div><div class="value" id="ovP99">-</div></div>
      <div class="stat-card"><div class="label">Max</div><div class="value" id="ovMax">-</div></div>
      <div class="stat-card"><div class="label">Captures</div><div class="value" id="ovCaptures">-</div></div>
    </div>
    <h3 style="font-size:14px;margin:24px 0 12px;">Top Signatures</h3>
    <div class="table-wrap"><table><thead><tr><th>Signature</th><th>Count</th><th>Avg</th><th>P95</th><th>Slow %</th></tr></thead><tbody id="ovSigBody"><tr><td colspan="5" class="empty">Loading...</td></tr></tbody></table></div>
  </div>

  <!-- Transactions -->
  <div class="tab" id="tab-transactions">
    <h2 style="font-size:18px;margin-bottom:16px;">Transactions</h2>
    <div class="filter-bar">
      <select id="captureFilter"><option value="">All Captures</option></select>
      <input type="number" id="minMs" placeholder="Min ms" style="width:80px;">
      <input type="number" id="maxMs" placeholder="Max ms" style="width:80px;">
      <select id="typeFilter"><option value="">All Types</option><option value="SELECT">SELECT</option><option value="INSERT">INSERT</option><option value="UPDATE">UPDATE</option><option value="DELETE">DELETE</option></select>
      <input type="text" id="clientFilter" placeholder="Client IP..." style="width:140px;">
      <select id="sortField"><option value="latency_ms">Latency</option><option value="start_time">Time</option><option value="id">ID</option></select>
      <select id="sortOrder"><option value="DESC">DESC</option><option value="ASC">ASC</option></select>
      <button onclick="loadTransactions(0)">Search</button>
    </div>
    <div class="table-wrap"><table><thead><tr><th></th><th>ID</th><th>Start</th><th>Latency</th><th>Type</th><th>Mode</th><th>Stmts</th><th>Client</th><th>Signature</th></tr></thead><tbody id="txnBody"><tr><td colspan="9" class="empty">Click Search to load</td></tr></tbody></table></div>
    <div class="pagination" id="txnPagination"></div>
  </div>

  <!-- Signatures -->
  <div class="tab" id="tab-signatures">
    <h2 style="font-size:18px;margin-bottom:16px;">Signatures</h2>
    <div class="filter-bar">
      <select id="sigCaptureFilter" onchange="loadSignatures()"><option value="">All Captures</option></select>
    </div>
    <div class="table-wrap"><table><thead><tr><th>Signature</th><th>Count</th><th>Avg</th><th>P50</th><th>P95</th><th>P99</th><th>Max</th><th>Slow %</th><th>Explicit %</th></tr></thead><tbody id="sigBody"><tr><td colspan="9" class="empty">Loading...</td></tr></tbody></table></div>
  </div>

  <!-- Clients -->
  <div class="tab" id="tab-clients">
    <h2 style="font-size:18px;margin-bottom:16px;">Clients</h2>
    <div class="filter-bar">
      <select id="clientCaptureFilter" onchange="loadClients()"><option value="">All Captures</option></select>
    </div>
    <div class="table-wrap"><table><thead><tr><th>Client IP</th><th>Count</th><th>Avg</th><th>P50</th><th>P95</th><th>P99</th><th>Max</th><th>Slow %</th></tr></thead><tbody id="clientBody"><tr><td colspan="8" class="empty">Loading...</td></tr></tbody></table></div>
  </div>

  <!-- Captures -->
  <div class="tab" id="tab-captures">
    <h2 style="font-size:18px;margin-bottom:16px;">Captures</h2>
    <div class="table-wrap"><table><thead><tr><th>ID</th><th>Source</th><th>File</th><th>Analyzed</th><th>Packets</th><th>Flows</th><th></th></tr></thead><tbody id="captureBody"><tr><td colspan="7" class="empty">Loading...</td></tr></tbody></table></div>
  </div>

  <!-- Upload -->
  <div class="tab" id="tab-upload">
    <h2 style="font-size:18px;margin-bottom:16px;">Upload &amp; Analyze</h2>
    <div style="background:var(--card);border:1px solid var(--border);border-radius:8px;padding:24px;max-width:600px;">
      <div style="margin-bottom:16px;">
        <label style="display:block;font-size:12px;color:var(--text-muted);margin-bottom:4px;">PCAP File</label>
        <input type="file" id="uploadFile" accept=".pcap,.pcapng" style="background:var(--bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:8px;width:100%;">
      </div>
      <div style="margin-bottom:16px;">
        <label style="display:block;font-size:12px;color:var(--text-muted);margin-bottom:4px;">Source Label</label>
        <select id="uploadSource" style="background:var(--bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:8px;width:100%;">
          <option value="app-server">app-server</option>
          <option value="db-server">db-server</option>
          <option value="custom">custom</option>
        </select>
      </div>
      <div style="margin-bottom:16px;">
        <label style="display:block;font-size:12px;color:var(--text-muted);margin-bottom:4px;">MySQL Port</label>
        <input type="number" id="uploadPort" value="3306" style="background:var(--bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:8px;width:100%;">
      </div>
      <button onclick="uploadPcap()" id="uploadBtn" style="background:var(--accent);color:#000;border:none;border-radius:6px;padding:10px 24px;font-size:14px;cursor:pointer;width:100%;">Upload &amp; Analyze</button>
      <div id="uploadStatus" style="margin-top:16px;font-size:13px;color:var(--text-muted);"></div>
    </div>
  </div>

  <!-- Compare -->
  <div class="tab" id="tab-compare">
    <h2 style="font-size:18px;margin-bottom:16px;">Compare Captures</h2>
    <div class="filter-bar">
      <select id="compareA"><option value="">Select capture A</option></select>
      <select id="compareB"><option value="">Select capture B</option></select>
      <button onclick="runCompare()">Compare</button>
    </div>
    <div id="compareResult"></div>
  </div>
</div>

<script>
let pageSize = 200, currentPage = 0;
let capturedData = null;

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(function(t){ t.classList.remove('active'); });
  document.querySelectorAll('.sidebar nav a').forEach(function(a){ a.classList.remove('active'); });
  document.getElementById('tab-'+name).classList.add('active');
  document.getElementById('nav-'+name).classList.add('active');
}

async function api(url) {
  const r = await fetch(url);
  return r.json();
}

async function loadOverview() {
  try {
    const caps = await api('/api/captures');
    document.getElementById('ovCaptures').textContent = caps.length || '-';
    if (!capturedData) capturedData = caps;
  } catch(e) {}
  try {
    const res = await api('/api/stats');
    if (res.total) {
      document.getElementById('ovTotal').textContent = res.total.toLocaleString();
      const lats = res.latencies;
      if (lats) {
        document.getElementById('ovAvg').textContent = (lats.avg||0).toFixed(2)+'ms';
        document.getElementById('ovP50').textContent = (lats.p50||0).toFixed(2)+'ms';
        document.getElementById('ovP95').textContent = (lats.p95||0).toFixed(2)+'ms';
        document.getElementById('ovP99').textContent = (lats.p99||0).toFixed(2)+'ms';
        document.getElementById('ovMax').textContent = (lats.max||0).toFixed(2)+'ms';
      }
    }
  } catch(e) {}
  try {
    const sigs = await api('/api/signatures');
    const body = document.getElementById('ovSigBody');
    if (sigs && sigs.length) {
      body.innerHTML = sigs.slice(0,20).map(function(s){
        return '<tr><td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">'+s.signature+'</td><td>'+s.count+'</td><td class="mono">'+s.avgMs.toFixed(2)+'ms</td><td class="mono">'+s.p95Ms.toFixed(2)+'ms</td><td>'+s.slowPct+'%</td></tr>';
      }).join('');
    }
  } catch(e) {}
}

async function loadCaptures() {
  try {
    const caps = await api('/api/captures');
    const body = document.getElementById('captureBody');
    const sel = document.getElementById('captureFilter');
    capturedData = caps;
    if (!caps.length) { body.innerHTML = '<tr><td colspan="7" class="empty">No captures imported. Use -db flag when analyzing.</td></tr>'; return; }
    body.innerHTML = caps.map(function(c){
      return '<tr><td>'+c.id+'</td><td><span class="badge badge-'+(c.source.indexOf('app')>=0?'app':'db')+'">'+c.source+'</span></td><td class="mono">'+c.file_path+'</td><td>'+c.analyzed_at+'</td><td>'+c.total_packets.toLocaleString()+'</td><td>'+c.total_flows+'</td><td><button class="del-btn" onclick="deleteCapture('+c.id+')" title="Delete">&#128465;</button></td></tr>';
    }).join('');
    sel.innerHTML = '<option value="">All Captures</option>' + caps.map(function(c){ return '<option value="'+c.id+'">'+c.id+' ('+c.source+')</option>'; }).join('');
    var sigSel = document.getElementById('sigCaptureFilter');
    if (sigSel) sigSel.innerHTML = '<option value="">All Captures</option>' + caps.map(function(c){ return '<option value="'+c.id+'">'+c.id+' ('+c.source+')</option>'; }).join('');
    var clientSel = document.getElementById('clientCaptureFilter');
    if (clientSel) clientSel.innerHTML = '<option value="">All Captures</option>' + caps.map(function(c){ return '<option value="'+c.id+'">'+c.id+' ('+c.source+')</option>'; }).join('');
  } catch(e) {
    document.getElementById('captureBody').innerHTML = '<tr><td colspan="7" class="empty">Error loading captures</td></tr>';
  }
}

function deleteCapture(id) {
  if (!confirm('Delete capture #'+id+' and all its data?')) return;
  fetch('/api/captures?id='+id, {method:'DELETE'}).then(function(r){ return r.json(); }).then(function(){ loadCaptures(); loadOverview(); });
}

function sqlTagClass(type) {
  var map = {SELECT:'sql-select',INSERT:'sql-insert',UPDATE:'sql-update',DELETE:'sql-delete',BEGIN:'sql-begin',COMMIT:'sql-commit'};
  return map[type] || 'sql-other';
}

async function loadTransactions(page) {
  currentPage = page;
  var cap = document.getElementById('captureFilter').value;
  var min = document.getElementById('minMs').value;
  var max = document.getElementById('maxMs').value;
  var type = document.getElementById('typeFilter').value;
  var client = document.getElementById('clientFilter').value;
  var sortBy = document.getElementById('sortField').value;
  var order = document.getElementById('sortOrder').value;
  var url = '/api/transactions?limit='+pageSize+'&offset='+(page*pageSize)+'&sort_by='+sortBy+'&sort_order='+order;
  if (cap) url += '&capture_id='+cap;
  if (min) url += '&min_ms='+min;
  if (max) url += '&max_ms='+max;
  if (type) url += '&sql_type='+type;
  if (client) url += '&client_ip='+client;
  var res = await api(url);
  var body = document.getElementById('txnBody');
  if (!res.data.length) { body.innerHTML = '<tr><td colspan="9" class="empty">No transactions</td></tr>'; return; }
  var html = '';
  res.data.forEach(function(t) {
    var cls = t.latencyMs > 100 ? ' style="color:var(--red)"' : t.latencyMs > 10 ? ' style="color:var(--yellow)"' : '';
    html += '<tr>';
    html += '<td><a href="#" onclick="showDetail('+t.id+');return false;" style="color:var(--accent);font-size:14px;">&#9654;</a></td>';
    html += '<td>'+t.id+'</td>';
    html += '<td class="mono">'+t.startTime+'</td>';
    html += '<td class="mono"'+cls+'>'+t.latencyMs.toFixed(2)+'ms</td>';
    html += '<td><span class="sql-tag '+sqlTagClass(t.sqlType)+'">'+t.sqlType+'</span></td>';
    html += '<td>'+t.mode+'</td>';
    html += '<td>'+t.stmtCount+'</td>';
    html += '<td class="mono">'+t.clientIP+'</td>';
    html += '<td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="'+t.signature+'">'+t.signature+'</td>';
    html += '</tr><tr id="detail-'+t.id+'" style="display:none;"><td colspan="9"><div id="stmts-'+t.id+'" style="padding:8px 12px;">Loading...</div></td></tr>';
  });
  body.innerHTML = html;
  var pages = Math.max(1, Math.ceil(res.total / pageSize));
  document.getElementById('txnPagination').innerHTML =
    '<span class="mono">'+(page*pageSize+1)+'-'+Math.min((page+1)*pageSize, res.total)+' of '+res.total+'</span>'+
    '<button onclick="loadTransactions('+Math.max(0,page-1)+')" '+(page<=0?'disabled':'')+'>Prev</button>'+
    '<button onclick="loadTransactions('+Math.min(pages-1,page+1)+')" '+(page>=pages-1?'disabled':'')+'>Next</button>'+
    '<span class="mono">Page '+(page+1)+'/'+pages+'</span>';
}

async function showDetail(id) {
  var row = document.getElementById('detail-'+id);
  var container = document.getElementById('stmts-'+id);
  if (row.style.display === 'table-row') { row.style.display = 'none'; return; }
  row.style.display = 'table-row';
  var res = await api('/api/transaction/'+id);
  var stmts = res.statements || [];
  if (!stmts.length) { container.innerHTML = '<span style="color:var(--text-muted);">No statements</span>'; return; }
  var html = '<table style="font-size:11px;"><thead><tr><th>#</th><th>Type</th><th>SQL</th><th>Sent</th><th>Responded</th><th>Req Latency</th><th>Idle Gap</th></tr></thead><tbody>';
  stmts.forEach(function(s) {
    html += '<tr><td>'+s.stmtIndex+'</td><td><span class="sql-tag '+sqlTagClass(s.sqlType)+'">'+s.sqlType+'</span></td><td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="'+s.sql+'">'+s.sql+'</td><td class="mono">'+s.sendTime+'</td><td class="mono">'+s.responseTime+'</td><td class="mono">'+s.requestLatencyMs.toFixed(2)+'ms</td><td class="mono">'+(s.idleGapMs > 0 ? s.idleGapMs.toFixed(2)+'ms' : '-')+'</td></tr>';
  });
  html += '</tbody></table>';
  container.innerHTML = html;
}

async function loadSignatures() {
  try {
    var cap = document.getElementById('sigCaptureFilter').value;
    var url = '/api/signatures';
    if (cap) url += '?capture_id=' + cap;
    var sigs = await api(url);
    var body = document.getElementById('sigBody');
    if (!sigs || !sigs.length) { body.innerHTML = '<tr><td colspan="9" class="empty">No signatures</td></tr>'; return; }
    body.innerHTML = sigs.map(function(s){
      return '<tr><td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="'+s.signature+'">'+s.signature+'</td><td>'+s.count+'</td><td class="mono">'+s.avgMs.toFixed(2)+'ms</td><td class="mono">'+s.p50Ms.toFixed(2)+'ms</td><td class="mono">'+s.p95Ms.toFixed(2)+'ms</td><td class="mono">'+s.p99Ms.toFixed(2)+'ms</td><td class="mono">'+s.maxMs.toFixed(2)+'ms</td><td>'+s.slowPct+'%</td><td>'+s.explicitPct+'%</td></tr>';
    }).join('');
  } catch(e) {}
}

async function loadClients() {
  try {
    var cap = document.getElementById('clientCaptureFilter').value;
    var url = '/api/clients';
    if (cap) url += '?capture_id=' + cap;
    var clients = await api(url);
    var body = document.getElementById('clientBody');
    if (!clients || !clients.length) { body.innerHTML = '<tr><td colspan="8" class="empty">No clients</td></tr>'; return; }
    body.innerHTML = clients.map(function(c){
      return '<tr><td class="mono">'+c.clientIP+'</td><td>'+c.count+'</td><td class="mono">'+c.avgMs.toFixed(2)+'ms</td><td class="mono">'+c.p50Ms.toFixed(2)+'ms</td><td class="mono">'+c.p95Ms.toFixed(2)+'ms</td><td class="mono">'+c.p99Ms.toFixed(2)+'ms</td><td class="mono">'+c.maxMs.toFixed(2)+'ms</td><td>'+c.slowPct+'%</td></tr>';
    }).join('');
  } catch(e) {}
}

function uploadPcap() {
  var file = document.getElementById('uploadFile').files[0];
  if (!file) { alert('Please select a pcap file'); return; }
  var source = document.getElementById('uploadSource').value;
  var port = document.getElementById('uploadPort').value;
  var status = document.getElementById('uploadStatus');
  var btn = document.getElementById('uploadBtn');
  btn.disabled = true;
  btn.textContent = 'Uploading...';
  status.textContent = 'Uploading and analyzing...';
  var fd = new FormData();
  fd.append('pcap', file);
  fd.append('source', source);
  fd.append('port', port);
  fetch('/api/upload', {method:'POST', body:fd})
    .then(function(r){ return r.json(); })
    .then(function(data){
      btn.disabled = false;
      btn.textContent = 'Upload & Analyze';
      if (data.status === 'ok') {
        status.innerHTML = '<span style="color:var(--green);">Done!</span> ' + data.totalTxns + ' transactions from ' + data.totalFlows + ' flows (' + data.totalPackets + ' packets)';
        loadCaptures();
        loadOverview();
        loadCompareSelects();
      } else {
        status.innerHTML = '<span style="color:var(--red);">Error:</span> ' + (data.error || 'unknown error');
      }
    })
    .catch(function(e){
      btn.disabled = false;
      btn.textContent = 'Upload & Analyze';
      status.innerHTML = '<span style="color:var(--red);">Error:</span> ' + e.message;
    });
}

function loadCompareSelects() {
  api('/api/captures').then(function(caps){
    if (!caps) return;
    var html = caps.map(function(c){ return '<option value="'+c.id+'">#'+c.id+' '+c.source+' ('+c.file_path.split('/').pop()+')</option>'; }).join('');
    document.getElementById('compareA').innerHTML = '<option value="">Select capture A</option>' + html;
    document.getElementById('compareB').innerHTML = '<option value="">Select capture B</option>' + html;
  }).catch(function(){});
}

function runCompare() {
  var a = document.getElementById('compareA').value;
  var b = document.getElementById('compareB').value;
  if (!a || !b) { alert('Select two captures to compare'); return; }
  var container = document.getElementById('compareResult');
  container.innerHTML = '<div class="empty">Loading...</div>';
  api('/api/compare?capture_id='+a+'&capture_id='+b).then(function(data){
    var caps = data.captures || [];
    if (caps.length < 2) { container.innerHTML = '<div class="empty">Not enough data</div>'; return; }
    var html = '<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px;">';
    caps.forEach(function(c){
      var sigRows = (c.topSignatures||[]).map(function(s){
        return '<tr><td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">'+s.signature+'</td><td>'+s.count+'</td></tr>';
      }).join('');
      html += '<div style="background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;">';
      html += '<h3 style="font-size:14px;margin-bottom:12px;"><span class="badge badge-'+(c.source.indexOf('app')>=0?'app':'db')+'">'+c.source+'</span> #'+c.captureId+'</h3>';
      html += '<div class="stats" style="grid-template-columns:1fr 1fr;">';
      html += '<div class="stat-card"><div class="label">Txns</div><div class="value">'+c.totalTxns+'</div></div>';
      html += '<div class="stat-card"><div class="label">Avg</div><div class="value">'+c.avgMs.toFixed(2)+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">P95</div><div class="value">'+c.p95Ms.toFixed(2)+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">P99</div><div class="value">'+c.p99Ms.toFixed(2)+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">Max</div><div class="value">'+c.maxMs.toFixed(2)+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">Slow</div><div class="value">'+c.slowCount+'</div></div>';
      html += '</div>';
      html += '<h4 style="font-size:12px;margin:12px 0 8px;color:var(--text-muted);">TOP SIGNATURES</h4>';
      html += '<table style="font-size:12px;"><thead><tr><th>Signature</th><th>Count</th></tr></thead><tbody>'+sigRows+'</tbody></table>';
      html += '</div>';
    });
    html += '</div>';

    // Add delta section
    if (caps.length === 2) {
      var dAvg = (caps[0].avgMs - caps[1].avgMs).toFixed(2);
      var dP95 = (caps[0].p95Ms - caps[1].p95Ms).toFixed(2);
      var dMax = (caps[0].maxMs - caps[1].maxMs).toFixed(2);
      html += '<div style="background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;margin-top:16px;">';
      html += '<h3 style="font-size:14px;margin-bottom:12px;">Delta (A - B)</h3>';
      html += '<div class="stats">';
      html += '<div class="stat-card"><div class="label">Avg Diff</div><div class="value" style="color:'+(parseFloat(dAvg)>0?'var(--red)':'var(--green)')+'">'+dAvg+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">P95 Diff</div><div class="value" style="color:'+(parseFloat(dP95)>0?'var(--red)':'var(--green)')+'">'+dP95+'ms</div></div>';
      html += '<div class="stat-card"><div class="label">Max Diff</div><div class="value" style="color:'+(parseFloat(dMax)>0?'var(--red)':'var(--green)')+'">'+dMax+'ms</div></div>';
      html += '</div></div>';
    }

    container.innerHTML = html;
  }).catch(function(e){ container.innerHTML = '<div class="empty">Error: '+e.message+'</div>'; });
}

document.addEventListener('DOMContentLoaded', function() {
  loadOverview();
  loadCaptures();
  loadSignatures();
  loadClients();
  loadCompareSelects();
});
</script>
</body>
</html>`

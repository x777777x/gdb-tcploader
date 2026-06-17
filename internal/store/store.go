package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps SQLite operations
type Store struct {
	db *sql.DB
}

// Open opens or creates a SQLite database
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.init(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) init() error {
	if _, err := s.db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return err
	}
	_, err := s.db.Exec(schemaSQL)
	return err
}

// Capture represents a pcap analysis session
type Capture struct {
	ID           int    `json:"id"`
	Source       string `json:"source"`
	FilePath     string `json:"file_path"`
	AnalyzedAt   string `json:"analyzed_at"`
	CaptureFrom  string `json:"capture_from"`
	CaptureTo    string `json:"capture_to"`
	TotalPackets int    `json:"total_packets"`
	TotalFlows   int    `json:"total_flows"`
}

// InsertCapture inserts a new capture record
func (s *Store) InsertCapture(c *Capture) (int64, error) {
	c.AnalyzedAt = time.Now().Format("2006-01-02 15:04:05")
	res, err := s.db.Exec(`
		INSERT INTO capture (source, file_path, analyzed_at, capture_from, capture_to, total_packets, total_flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, c.Source, c.FilePath, c.AnalyzedAt, c.CaptureFrom, c.CaptureTo, c.TotalPackets, c.TotalFlows)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Flow represents a TCP connection flow
type Flow struct {
	ID           int64
	CaptureID    int64
	ClientIP     string
	ClientPort   int
	ServerIP     string
	ServerPort   int
	ConnectionID uint32
	Direction    string
	PacketCount  int
}

// InsertFlow inserts or returns existing flow ID
func (s *Store) InsertFlow(f *Flow) (int64, error) {
	res, err := s.db.Exec(`
		INSERT OR IGNORE INTO flow
			(capture_id, client_ip, client_port, server_ip, server_port, connection_id, direction, packet_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, f.CaptureID, f.ClientIP, f.ClientPort, f.ServerIP, f.ServerPort, f.ConnectionID, f.Direction, f.PacketCount)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if id == 0 {
		// Flow already exists, get existing ID
		err = s.db.QueryRow(`
			SELECT id FROM flow WHERE capture_id=? AND client_ip=? AND client_port=? AND server_ip=? AND server_port=? AND connection_id=?
		`, f.CaptureID, f.ClientIP, f.ClientPort, f.ServerIP, f.ServerPort, f.ConnectionID).Scan(&id)
	}
	return id, err
}

// TxnRow represents a transaction row for queries
type TxnRow struct {
	ID           int     `json:"id"`
	CaptureID    int     `json:"captureId"`
	FlowID       int     `json:"flowId"`
	TxnID        int     `json:"txnId"`
	ConnectionID uint32  `json:"connectionId"`
	StartTime    string  `json:"startTime"`
	EndTime     string  `json:"endTime"`
	LatencyMs   float64 `json:"latencyMs"`
	Mode        string  `json:"mode"`
	Signature   string  `json:"signature"`
	PrimaryType string  `json:"sqlType"`
	StmtCount   int     `json:"stmtCount"`
	ClientIP    string  `json:"clientIP"`
	FlowOrder   int     `json:"flowOrder"`
	MatchStatus string  `json:"matchStatus"`
}

// StmtRow represents a statement row for queries
type StmtRow struct {
	ID             int     `json:"id"`
	TxnID          int     `json:"txnId"`
	StmtIndex      int     `json:"stmtIndex"`
	SQL            string  `json:"sql"`
	CmdType        int     `json:"cmdType"`
	SQLType        string  `json:"sqlType"`
	SendTime       string  `json:"sendTime"`
	ResponseTime   string  `json:"responseTime"`
	Tables         string  `json:"tables"`
	ReqLatencyMs   float64 `json:"requestLatencyMs"`
	IdleGapMs      float64 `json:"idleGapMs"`
}

// Query holds filter parameters for transaction queries
type Query struct {
	CaptureID int64
	MinMs     float64
	MaxMs     float64
	SQLType   string
	ClientIP  string
	Signature string
	TxnMode   string
	Limit     int
	Offset    int
	SortBy    string
	SortOrder string
}

// QueryTransactions returns filtered transactions with pagination
func (s *Store) QueryTransactions(q Query) ([]TxnRow, int, error) {
	where := []string{"1=1"}
	args := []any{}

	if q.CaptureID > 0 {
		where = append(where, "capture_id=?")
		args = append(args, q.CaptureID)
	}
	if q.MinMs > 0 {
		where = append(where, "latency_ms>=?")
		args = append(args, q.MinMs)
	}
	if q.MaxMs > 0 {
		where = append(where, "latency_ms<=?")
		args = append(args, q.MaxMs)
	}
	if q.SQLType != "" && q.SQLType != "all" {
		where = append(where, "primary_type=?")
		args = append(args, q.SQLType)
	}
	if q.ClientIP != "" {
		where = append(where, "client_ip LIKE ?")
		args = append(args, "%"+q.ClientIP+"%")
	}
	if q.Signature != "" {
		where = append(where, "signature LIKE ?")
		args = append(args, "%"+q.Signature+"%")
	}
	if q.TxnMode != "" && q.TxnMode != "all" {
		where = append(where, "mode=?")
		args = append(args, q.TxnMode)
	}

	whereClause := strings.Join(where, " AND ")

	// Get total count
	var total int
	err := s.db.QueryRow("SELECT COUNT(*) FROM \"transaction\" WHERE "+whereClause, args...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	// Build order (whitelist to prevent SQL injection)
	allowedSort := map[string]bool{"latency_ms": true, "start_time": true, "id": true, "signature": true, "primary_type": true, "client_ip": true}
	sortBy := "latency_ms"
	if q.SortBy != "" && allowedSort[q.SortBy] {
		sortBy = q.SortBy
	}
	sortOrder := "DESC"
	if strings.EqualFold(q.SortOrder, "asc") {
		sortOrder = "ASC"
	}
	limit := 200
	if q.Limit > 0 {
		limit = q.Limit
	}
	offset := 0
	if q.Offset > 0 {
		offset = q.Offset
	}

	query := fmt.Sprintf(
	"SELECT id, capture_id, flow_id, txn_id, connection_id, start_time, end_time, latency_ms, mode, signature, primary_type, stmt_count, client_ip, flow_order, match_status FROM \"transaction\" WHERE %s ORDER BY %s %s LIMIT ? OFFSET ?",
		whereClause, sortBy, sortOrder,
	)
	args = append(args, limit, offset)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var txns []TxnRow
	for rows.Next() {
		var t TxnRow
		err := rows.Scan(&t.ID, &t.CaptureID, &t.FlowID, &t.TxnID, &t.ConnectionID, &t.StartTime, &t.EndTime, &t.LatencyMs, &t.Mode, &t.Signature, &t.PrimaryType, &t.StmtCount, &t.ClientIP, &t.FlowOrder, &t.MatchStatus)
		if err != nil {
			return nil, 0, err
		}
		txns = append(txns, t)
	}
	return txns, total, nil
}

// GetTransaction returns a single transaction with its statements
func (s *Store) GetTransaction(txnID int) (*TxnRow, []StmtRow, error) {
	var t TxnRow
	err := s.db.QueryRow(`
		SELECT id, capture_id, flow_id, txn_id, connection_id, start_time, end_time, latency_ms, mode, signature, primary_type, stmt_count, client_ip, flow_order, match_status
		FROM "transaction" WHERE id=?
	`, txnID).Scan(&t.ID, &t.CaptureID, &t.FlowID, &t.TxnID, &t.ConnectionID, &t.StartTime, &t.EndTime, &t.LatencyMs, &t.Mode, &t.Signature, &t.PrimaryType, &t.StmtCount, &t.ClientIP, &t.FlowOrder, &t.MatchStatus)
	if err != nil {
		return nil, nil, err
	}

	rows, err := s.db.Query(`
		SELECT id, txn_id, stmt_index, sql, cmd_type, sql_type, send_time, response_time, tables, req_latency_ms, idle_gap_ms
		FROM statement WHERE txn_id=? ORDER BY stmt_index
	`, txnID)
	if err != nil {
		return &t, nil, err
	}
	defer rows.Close()

	var stmts []StmtRow
	for rows.Next() {
		var st StmtRow
		if err := rows.Scan(&st.ID, &st.TxnID, &st.StmtIndex, &st.SQL, &st.CmdType, &st.SQLType, &st.SendTime, &st.ResponseTime, &st.Tables, &st.ReqLatencyMs, &st.IdleGapMs); err != nil {
			return &t, nil, err
		}
		stmts = append(stmts, st)
	}
	return &t, stmts, nil
}

// BatchWriteTransactions writes transactions and statements in a single transaction
func (s *Store) BatchWriteTransactions(captureID int64, flowID int64, txns []TxnInsert) error {
	if len(txns) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmtIns, err := tx.Prepare(`
		INSERT INTO "transaction"
			(capture_id, flow_id, txn_id, connection_id, start_time, end_time, latency_ms, mode, signature, primary_type, stmt_count, client_ip, flow_order)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmtIns.Close()

	stmtStmtIns, err := tx.Prepare(`
		INSERT INTO statement
			(capture_id, txn_id, stmt_index, sql, cmd_type, sql_type, send_time, response_time, tables, req_latency_ms, idle_gap_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmtStmtIns.Close()

	for _, txn := range txns {
		res, err := stmtIns.Exec(
			captureID, flowID, txn.TxnID, txn.ConnectionID, txn.StartTime, txn.EndTime,
			txn.LatencyMs, txn.Mode, txn.Signature, txn.PrimaryType,
			txn.StmtCount, txn.ClientIP, txn.FlowOrder,
		)
		if err != nil {
			return err
		}
		txnDBID, _ := res.LastInsertId()

		for _, st := range txn.Statements {
			tablesJSON, err := json.Marshal(st.Tables)
			if err != nil {
				tablesJSON = []byte("[]")
			}
			_, err = stmtStmtIns.Exec(
				captureID, txnDBID, st.StmtIndex, st.SQL, st.CmdType, st.SQLType,
				st.SendTime, st.ResponseTime, string(tablesJSON),
				st.ReqLatencyMs, st.IdleGapMs,
			)
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// TxnInsert is the input for batch transaction write
type TxnInsert struct {
	TxnID        int
	ConnectionID uint32
	StartTime    string
	EndTime     string
	LatencyMs   float64
	Mode        string
	Signature   string
	PrimaryType string
	StmtCount   int
	ClientIP    string
	FlowOrder   int
	Statements  []StmtInsert
}

// StmtInsert is the input for statement write
type StmtInsert struct {
	StmtIndex      int
	SQL            string
	CmdType        int
	SQLType        string
	SendTime       string
	ResponseTime   string
	Tables         []string
	ReqLatencyMs   float64
	IdleGapMs      float64
}

// PrecomputedStats returns precomputed summary statistics
func (s *Store) PrecomputedStats(captureID int64) (map[string]string, error) {
	rows, err := s.db.Query("SELECT key, value FROM precomputed WHERE key LIKE ? || '_%'", captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		result[key] = value
	}
	return result, nil
}

// SavePrecomputed saves a precomputed value
func (s *Store) SavePrecomputed(key, value string) error {
	_, err := s.db.Exec("INSERT OR REPLACE INTO precomputed (key, value) VALUES (?, ?)", key, value)
	return err
}

// CorrelationRow represents a correlation match
type CorrelationRow struct {
	ID                int     `json:"id"`
	AppCaptureID      int     `json:"appCaptureId"`
	DBCaptureID       int     `json:"dbCaptureId"`
	AppTxnID          int     `json:"appTxnId"`
	DBTxnID           int     `json:"dbTxnId"`
	AppLatencyMs      float64 `json:"appLatencyMs"`
	DBLatencyMs       float64 `json:"dbLatencyMs"`
	NetworkOverheadMs float64 `json:"networkOverheadMs"`
	MatchScore        float64 `json:"matchScore"`
}

// QueryCorrelations returns correlation matches
func (s *Store) QueryCorrelations(appCaptureID, dbCaptureID int64) ([]CorrelationRow, error) {
	rows, err := s.db.Query(`
		SELECT id, app_capture_id, db_capture_id, app_txn_id, db_txn_id,
		       app_latency_ms, db_latency_ms, network_overhead_ms, match_score
		FROM txn_correlation
		WHERE app_capture_id=? AND db_capture_id=?
		ORDER BY network_overhead_ms DESC
	`, appCaptureID, dbCaptureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var corrs []CorrelationRow
	for rows.Next() {
		var c CorrelationRow
		if err := rows.Scan(&c.ID, &c.AppCaptureID, &c.DBCaptureID, &c.AppTxnID, &c.DBTxnID,
			&c.AppLatencyMs, &c.DBLatencyMs, &c.NetworkOverheadMs, &c.MatchScore); err != nil {
			return nil, err
		}
		corrs = append(corrs, c)
	}
	return corrs, nil
}

// InsertCorrelation inserts a correlation match
func (s *Store) InsertCorrelation(c *CorrelationRow) error {
	_, err := s.db.Exec(`
		INSERT INTO txn_correlation
			(app_capture_id, db_capture_id, app_txn_id, db_txn_id,
			 app_latency_ms, db_latency_ms, network_overhead_ms, match_score, matched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.AppCaptureID, c.DBCaptureID, c.AppTxnID, c.DBTxnID,
		c.AppLatencyMs, c.DBLatencyMs, c.NetworkOverheadMs, c.MatchScore,
		time.Now().Format("2006-01-02 15:04:05"))
	return err
}

// ListCaptures returns all capture records
func (s *Store) ListCaptures() ([]Capture, error) {
	rows, err := s.db.Query("SELECT id, source, file_path, analyzed_at, capture_from, capture_to, total_packets, total_flows FROM capture ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var caps []Capture
	for rows.Next() {
		var c Capture
		if err := rows.Scan(&c.ID, &c.Source, &c.FilePath, &c.AnalyzedAt, &c.CaptureFrom, &c.CaptureTo, &c.TotalPackets, &c.TotalFlows); err != nil {
			return nil, err
		}
		caps = append(caps, c)
	}
	return caps, nil
}

// GetCapture returns a single capture record
func (s *Store) GetCapture(id int64) (*Capture, error) {
	var c Capture
	err := s.db.QueryRow("SELECT id, source, file_path, analyzed_at, capture_from, capture_to, total_packets, total_flows FROM capture WHERE id=?", id).
		Scan(&c.ID, &c.Source, &c.FilePath, &c.AnalyzedAt, &c.CaptureFrom, &c.CaptureTo, &c.TotalPackets, &c.TotalFlows)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteCapture deletes a capture and all its related flows, transactions, and statements
func (s *Store) DeleteCapture(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Delete statements for transactions in this capture
	_, err = tx.Exec(`
		DELETE FROM statement WHERE capture_id=?
	`, id)
	if err != nil {
		return err
	}

	// Delete correlations involving this capture
	_, err = tx.Exec(`
		DELETE FROM txn_correlation WHERE app_capture_id=? OR db_capture_id=?
	`, id, id)
	if err != nil {
		return err
	}

	// Delete transactions
	_, err = tx.Exec(`
		DELETE FROM "transaction" WHERE capture_id=?
	`, id)
	if err != nil {
		return err
	}

	// Delete flows
	_, err = tx.Exec(`
		DELETE FROM flow WHERE capture_id=?
	`, id)
	if err != nil {
		return err
	}

	// Delete precomputed stats for this capture
	_, err = tx.Exec(`
		DELETE FROM precomputed WHERE key LIKE ? || '_%'
	`, id)
	if err != nil {
		return err
	}

	// Delete capture
	_, err = tx.Exec(`
		DELETE FROM capture WHERE id=?
	`, id)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// QueryTransactionsByCapture returns all transactions for a given capture_id
func (s *Store) QueryTransactionsByCapture(captureID int64) ([]TxnRow, error) {
	rows, err := s.db.Query(`
		SELECT id, capture_id, flow_id, txn_id, connection_id, start_time, end_time, latency_ms, mode, signature, primary_type, stmt_count, client_ip, flow_order, match_status
		FROM "transaction" WHERE capture_id=? ORDER BY flow_id, flow_order
	`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var txns []TxnRow
	for rows.Next() {
		var t TxnRow
		if err := rows.Scan(&t.ID, &t.CaptureID, &t.FlowID, &t.TxnID, &t.ConnectionID, &t.StartTime, &t.EndTime, &t.LatencyMs, &t.Mode, &t.Signature, &t.PrimaryType, &t.StmtCount, &t.ClientIP, &t.FlowOrder, &t.MatchStatus); err != nil {
			return nil, err
		}
		txns = append(txns, t)
	}
	return txns, nil
}

// UpdateMatchStatus updates the match_status of a transaction
func (s *Store) UpdateMatchStatus(txnID int, status string) error {
	_, err := s.db.Exec(`UPDATE "transaction" SET match_status=? WHERE id=?`, status, txnID)
	return err
}

// SignatureStats holds aggregated signature statistics
type SignatureStats struct {
	Signature     string  `json:"signature"`
	Count         int     `json:"count"`
	AvgMs         float64 `json:"avgMs"`
	P50Ms         float64 `json:"p50Ms"`
	P95Ms         float64 `json:"p95Ms"`
	P99Ms         float64 `json:"p99Ms"`
	MaxMs         float64 `json:"maxMs"`
	SlowPct       float64 `json:"slowPct"`
	ExplicitPct   float64 `json:"explicitPct"`
}

// rawTxn is an intermediate row for computing per-group percentiles
type rawTxn struct {
	groupKey string
	latency  float64
	mode     string
}

// QuerySignatureStats computes full signature statistics including percentiles in Go
func (s *Store) QuerySignatureStats(captureID int64, slowThreshold float64) ([]SignatureStats, error) {
	query := `SELECT signature, latency_ms, mode FROM "transaction" WHERE signature != ''`
	args := []any{}
	if captureID > 0 {
		query += ` AND capture_id = ?`
		args = append(args, captureID)
	}
	query += ` ORDER BY signature, latency_ms`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Group by signature in Go
	type grouped struct {
		latencies []float64
		explicit  int
	}
	groups := make(map[string]*grouped)
	var order []string

	for rows.Next() {
		var sig, mode string
		var lat float64
		if err := rows.Scan(&sig, &lat, &mode); err != nil {
			return nil, err
		}
		g, ok := groups[sig]
		if !ok {
			g = &grouped{latencies: make([]float64, 0, 64)}
			groups[sig] = g
			order = append(order, sig)
		}
		g.latencies = append(g.latencies, lat)
		if mode == "explicit" {
			g.explicit++
		}
	}

	results := make([]SignatureStats, 0, len(order))
	for _, sig := range order {
		g := groups[sig]
		n := len(g.latencies)
		if n == 0 {
			continue
		}
		var sum float64
		var slowCount int
		for _, v := range g.latencies {
			sum += v
			if v > slowThreshold {
				slowCount++
			}
		}
		sort.Float64s(g.latencies)

		ss := SignatureStats{
			Signature:   sig,
			Count:       n,
			AvgMs:       round2(sum / float64(n)),
			P50Ms:       round2(percentile(g.latencies, 50)),
			P95Ms:       round2(percentile(g.latencies, 95)),
			P99Ms:       round2(percentile(g.latencies, 99)),
			MaxMs:       round2(g.latencies[n-1]),
			SlowPct:     round2(float64(slowCount) / float64(n) * 100),
			ExplicitPct: round2(float64(g.explicit) / float64(n) * 100),
		}
		results = append(results, ss)
	}

	return results, nil
}

// ClientStats holds aggregated client statistics
type ClientStats struct {
	ClientIP string  `json:"clientIP"`
	Count    int     `json:"count"`
	AvgMs    float64 `json:"avgMs"`
	P50Ms    float64 `json:"p50Ms"`
	P95Ms    float64 `json:"p95Ms"`
	P99Ms    float64 `json:"p99Ms"`
	MaxMs    float64 `json:"maxMs"`
	SlowPct  float64 `json:"slowPct"`
}

// QueryClientStats computes full client statistics including percentiles in Go
func (s *Store) QueryClientStats(captureID int64) ([]ClientStats, error) {
	query := `SELECT client_ip, latency_ms FROM "transaction" WHERE client_ip != ''`
	args := []any{}
	if captureID > 0 {
		query += ` AND capture_id = ?`
		args = append(args, captureID)
	}
	query += ` ORDER BY client_ip, latency_ms`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Group by client_ip in Go
	type cGrouped struct {
		latencies []float64
	}
	groups := make(map[string]*cGrouped)
	var order []string

	for rows.Next() {
		var ip string
		var lat float64
		if err := rows.Scan(&ip, &lat); err != nil {
			return nil, err
		}
		g, ok := groups[ip]
		if !ok {
			g = &cGrouped{latencies: make([]float64, 0, 64)}
			groups[ip] = g
			order = append(order, ip)
		}
		g.latencies = append(g.latencies, lat)
	}

	results := make([]ClientStats, 0, len(order))
	for _, ip := range order {
		g := groups[ip]
		n := len(g.latencies)
		if n == 0 {
			continue
		}
		var sum float64
		var slowCount int
		for _, v := range g.latencies {
			sum += v
			if v > 10 { // default slow threshold 10ms
				slowCount++
			}
		}
		sort.Float64s(g.latencies)

		cs := ClientStats{
			ClientIP: ip,
			Count:    n,
			AvgMs:    round2(sum / float64(n)),
			P50Ms:    round2(percentile(g.latencies, 50)),
			P95Ms:    round2(percentile(g.latencies, 95)),
			P99Ms:    round2(percentile(g.latencies, 99)),
			MaxMs:    round2(g.latencies[n-1]),
			SlowPct:  round2(float64(slowCount) / float64(n) * 100),
		}
		results = append(results, cs)
	}

	return results, nil
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func percentile(sorted []float64, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted))*pct/100.0+0.5) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

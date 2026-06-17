package server

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"gdb-tcploader/internal/analyzer"
	"gdb-tcploader/internal/mysql"
	"gdb-tcploader/internal/pcap"
	"gdb-tcploader/internal/store"
)

// dbWriter implements analyzer.PcapDBWriter
type dbWriter struct {
	db     *store.Store
	source string
	cache  map[string]int64
}

func newDBWriter(db *store.Store, source string) *dbWriter {
	return &dbWriter{
		db:     db,
		source: source,
		cache:  make(map[string]int64),
	}
}

func (w *dbWriter) WriteFlowAndTxns(filePath string, flow *pcap.TCPFlow, txns []*analyzer.Transaction, totalPackets, totalFlows int) error {
	absPath, _ := filepath.Abs(filePath)

	captureID, ok := w.cache[absPath]
	if !ok {
		id, err := w.db.InsertCapture(&store.Capture{
			Source:       w.source,
			FilePath:     absPath,
			TotalPackets: totalPackets,
			TotalFlows:   totalFlows,
		})
		if err != nil {
			return err
		}
		captureID = id
		w.cache[absPath] = captureID
	}

	flowID, err := w.db.InsertFlow(&store.Flow{
		CaptureID:    captureID,
		ClientIP:     flow.ClientIP.String(),
		ClientPort:   int(flow.ClientPort),
		ServerIP:     flow.ServerIP.String(),
		ServerPort:   int(flow.ServerPort),
		ConnectionID: flow.ConnectionID,
		PacketCount:  len(flow.Packets),
	})
	if err != nil {
		return err
	}

	txnInserts := make([]store.TxnInsert, 0, len(txns))
	for _, txn := range txns {
		txnInserts = append(txnInserts, txnToInsert(txn))
	}
	return w.db.BatchWriteTransactions(captureID, flowID, txnInserts)
}

func txnToInsert(t *analyzer.Transaction) store.TxnInsert {
	stmts := make([]store.StmtInsert, 0, len(t.Statements))
	var prevRespTime time.Time
	for i, s := range t.Statements {
		latency := 0.0
		gap := 0.0
		respTimeStr := ""
		if !s.ResponseTime.IsZero() {
			latency = float64(s.ResponseTime.Sub(s.SendTime)) / float64(time.Millisecond)
			respTimeStr = s.ResponseTime.Format("2006-01-02 15:04:05.000000")
		}
		if i > 0 && !prevRespTime.IsZero() {
			gap = float64(s.SendTime.Sub(prevRespTime)) / float64(time.Millisecond)
			if gap < 0 {
				gap = 0
			}
		}
		if !s.ResponseTime.IsZero() {
			prevRespTime = s.ResponseTime
		}
		stmts = append(stmts, store.StmtInsert{
			StmtIndex:    i,
			SQL:          s.SQL,
			CmdType:      int(s.CmdType),
			SQLType:      mysql.ClassifySQL(s.SQL),
			SendTime:     s.SendTime.Format("2006-01-02 15:04:05.000000"),
			ResponseTime: respTimeStr,
			Tables:       s.Tables,
			ReqLatencyMs: float64(int(latency*100+0.5)) / 100,
			IdleGapMs:    float64(int(gap*100+0.5)) / 100,
		})
	}
	return store.TxnInsert{
		TxnID:        t.ID,
		ConnectionID: t.ConnectionID,
		StartTime:    t.StartTime.Format("2006-01-02 15:04:05.000000"),
		EndTime:      t.EndTime.Format("2006-01-02 15:04:05.000000"),
		LatencyMs:    t.LatencyMs,
		Mode:         t.Mode.String(),
		Signature:    t.Signature,
		PrimaryType:  t.PrimaryType,
		StmtCount:    t.StmtCount,
		ClientIP:     t.ClientIP,
		FlowOrder:    t.FlowOrder,
		Statements:   stmts,
	}
}

func handleUpload(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeJSONError(w, "parse form: "+err.Error(), http.StatusBadRequest)
			return
		}

		file, _, err := r.FormFile("pcap")
		if err != nil {
			writeJSONError(w, "read file: "+err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()

		source := r.FormValue("source")
		portStr := r.FormValue("port")
		port := uint16(3306)
		if portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil {
				port = uint16(p)
			}
		}

		tmpDir := os.TempDir()
		tmpFile, err := os.CreateTemp(tmpDir, "gdb-upload-*.pcap")
		if err != nil {
			writeJSONError(w, "create temp: "+err.Error(), http.StatusInternalServerError)
			return
		}
		tmpPath := tmpFile.Name()

		if _, err := io.Copy(tmpFile, file); err != nil {
			tmpFile.Close()
			os.Remove(tmpPath)
			writeJSONError(w, "save file: "+err.Error(), http.StatusInternalServerError)
			return
		}
		tmpFile.Close()
		defer os.Remove(tmpPath)

		origName := filepath.Base(tmpPath)

		writer := newDBWriter(db, source)
		result, err := analyzer.AnalyzePcap(tmpPath, port, writer)
		if err != nil {
			writeJSONError(w, "analyze: "+err.Error(), http.StatusInternalServerError)
			return
		}

		_ = origName

		writeJSON(w, map[string]any{
			"status":       "ok",
			"source":       source,
			"totalPackets": result.TotalPackets,
			"totalFlows":   result.TotalFlows,
			"totalTxns":    result.TotalTxns,
			"flows":        result.Flows,
		})
	}
}

type compareSigInfo struct {
	Signature string `json:"signature"`
	Count     int    `json:"count"`
}

func handleCompare(db *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		captureIDs := r.URL.Query()["capture_id"]
		if len(captureIDs) < 2 {
			http.Error(w, "need at least 2 capture_id params", http.StatusBadRequest)
			return
		}

		var results []map[string]any
		for _, idStr := range captureIDs {
			id, err := strconv.ParseInt(idStr, 10, 64)
			if err != nil {
				continue
			}

			cap, err := db.GetCapture(id)
			if err != nil {
				continue
			}

			txns, total, err := db.QueryTransactions(store.Query{CaptureID: id, Limit: 10000})
			if err != nil {
				continue
			}

			typeCount := make(map[string]int)
			sigCount := make(map[string]int)
			clientCount := make(map[string]int)
			var slowCount int

			for _, t := range txns {
				typeCount[t.PrimaryType]++
				sigCount[t.Signature]++
				clientCount[t.ClientIP]++
				if t.LatencyMs > 10 {
					slowCount++
				}
			}

			var avgMs, p50Ms, p95Ms, p99Ms, maxMs float64
			if len(txns) > 0 {
				lats := computeLatencyStats(txns)
				avgMs = lats["avg"]
				p50Ms = lats["p50"]
				p95Ms = lats["p95"]
				p99Ms = lats["p99"]
				maxMs = lats["max"]
			}

			var topSigs []compareSigInfo
			for sig, cnt := range sigCount {
				topSigs = append(topSigs, compareSigInfo{sig, cnt})
			}
			sort.Slice(topSigs, func(i, j int) bool {
				return topSigs[i].Count > topSigs[j].Count
			})
			if len(topSigs) > 10 {
				topSigs = topSigs[:10]
			}

			results = append(results, map[string]any{
				"captureId":     cap.ID,
				"source":        cap.Source,
				"file":          cap.FilePath,
				"totalTxns":     total,
				"avgMs":         avgMs,
				"p50Ms":         p50Ms,
				"p95Ms":         p95Ms,
				"p99Ms":         p99Ms,
				"maxMs":         maxMs,
				"slowCount":     slowCount,
				"typeCount":     typeCount,
				"topSignatures": topSigs,
				"clientCount":   clientCount,
			})
		}

		writeJSON(w, map[string]any{
			"captures": results,
		})
	}
}

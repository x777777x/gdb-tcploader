package server

import (
	"os"
	"testing"

	"gdb-tcploader/internal/store"
)

func TestCorrelateCapturePair(t *testing.T) {
	dbPath := "/tmp/test_correlate_pair.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	// Create captures
	appCapID, _ := s.InsertCapture(&store.Capture{Source: "app-server", FilePath: "/tmp/app.pcap"})
	dbCapID, _ := s.InsertCapture(&store.Capture{Source: "db-server", FilePath: "/tmp/db.pcap"})

	// Create flows with matching connection_ids
	appFlowID, _ := s.InsertFlow(&store.Flow{
		CaptureID: appCapID, ClientIP: "10.0.1.10", ClientPort: 45678,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 42,
	})
	dbFlowID, _ := s.InsertFlow(&store.Flow{
		CaptureID: dbCapID, ClientIP: "10.0.1.10", ClientPort: 45678,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 42,
	})

	// Insert matching transactions (same connection_id, same flow_order)
	appTxns := []store.TxnInsert{
		{TxnID: 1, ConnectionID: 42, StartTime: "10:00:00", EndTime: "10:00:00", LatencyMs: 10.0, Mode: "explicit", Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, FlowOrder: 1},
		{TxnID: 2, ConnectionID: 42, StartTime: "10:00:01", EndTime: "10:00:01", LatencyMs: 5.0, Mode: "explicit", Signature: "users:SELECT", PrimaryType: "SELECT", StmtCount: 1, FlowOrder: 2},
	}
	dbTxns := []store.TxnInsert{
		{TxnID: 1, ConnectionID: 42, StartTime: "10:00:00", EndTime: "10:00:00", LatencyMs: 8.0, Mode: "explicit", Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, FlowOrder: 1},
		{TxnID: 2, ConnectionID: 42, StartTime: "10:00:01", EndTime: "10:00:01", LatencyMs: 3.5, Mode: "explicit", Signature: "users:SELECT", PrimaryType: "SELECT", StmtCount: 1, FlowOrder: 2},
	}
	s.BatchWriteTransactions(appCapID, appFlowID, appTxns)
	s.BatchWriteTransactions(dbCapID, dbFlowID, dbTxns)

	// Run correlation
	matches, err := correlateCapturePair(s, appCapID, dbCapID)
	if err != nil {
		t.Fatalf("correlateCapturePair failed: %v", err)
	}

	if matches != 2 {
		t.Errorf("Expected 2 matches, got %d", matches)
	}

	// Verify correlations were inserted
	corrs, err := s.QueryCorrelations(appCapID, dbCapID)
	if err != nil {
		t.Fatalf("QueryCorrelations failed: %v", err)
	}

	if len(corrs) != 2 {
		t.Fatalf("Expected 2 correlations, got %d", len(corrs))
	}

	for _, c := range corrs {
		t.Logf("Correlation: app_txn=%d db_txn=%d app_lat=%.2f db_lat=%.2f overhead=%.2f score=%.2f",
			c.AppTxnID, c.DBTxnID, c.AppLatencyMs, c.DBLatencyMs, c.NetworkOverheadMs, c.MatchScore)

		// Verify overhead = app_latency - db_latency
		expectedOverhead := c.AppLatencyMs - c.DBLatencyMs
		if c.NetworkOverheadMs != expectedOverhead {
			t.Errorf("Expected overhead %.2f, got %.2f", expectedOverhead, c.NetworkOverheadMs)
		}

		// Verify match score > 0
		if c.MatchScore <= 0 {
			t.Errorf("Expected match score > 0, got %.2f", c.MatchScore)
		}
	}
}

func TestMatchScore(t *testing.T) {
	// Same connection_id, same signature, same type, same stmt count, app >= db
	app := store.TxnRow{ConnectionID: 42, Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, LatencyMs: 10.0}
	db := store.TxnRow{ConnectionID: 42, Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, LatencyMs: 8.0}
	score := computeMatchScore(app, db)
	if score != 1.0 {
		t.Errorf("Expected perfect score 1.0, got %.2f", score)
	}

	// Different connection_id
	app2 := store.TxnRow{ConnectionID: 42, Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, LatencyMs: 10.0}
	db2 := store.TxnRow{ConnectionID: 99, Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, LatencyMs: 8.0}
	score2 := computeMatchScore(app2, db2)
	if score2 >= score {
		t.Errorf("Expected lower score for different connection_id, got %.2f (vs %.2f)", score2, score)
	}

	// Different signature
	app3 := store.TxnRow{ConnectionID: 42, Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, LatencyMs: 10.0}
	db3 := store.TxnRow{ConnectionID: 42, Signature: "users:SELECT", PrimaryType: "SELECT", StmtCount: 1, LatencyMs: 8.0}
	score3 := computeMatchScore(app3, db3)
	if score3 >= score {
		t.Errorf("Expected lower score for different signature, got %.2f (vs %.2f)", score3, score)
	}

	t.Logf("Perfect match: %.2f", score)
	t.Logf("Different conn_id: %.2f", score2)
	t.Logf("Different signature: %.2f", score3)
}

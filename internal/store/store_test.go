package store

import (
	"os"
	"testing"
)

func TestCorrelationEndToEnd(t *testing.T) {
	dbPath := "/tmp/test_correlation.db"
	os.Remove(dbPath)
	defer os.Remove(dbPath)

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	// Insert app-server capture
	appCapID, err := s.InsertCapture(&Capture{
		Source:       "app-server",
		FilePath:     "/tmp/app.pcap",
		TotalPackets: 100,
		TotalFlows:   2,
	})
	if err != nil {
		t.Fatalf("InsertCapture app failed: %v", err)
	}

	// Insert db-server capture
	dbCapID, err := s.InsertCapture(&Capture{
		Source:       "db-server",
		FilePath:     "/tmp/db.pcap",
		TotalPackets: 100,
		TotalFlows:   2,
	})
	if err != nil {
		t.Fatalf("InsertCapture db failed: %v", err)
	}

	// Insert app-side flows (connection_id=42, connection_id=43)
	appFlow1ID, err := s.InsertFlow(&Flow{
		CaptureID: appCapID, ClientIP: "10.0.1.10", ClientPort: 45678,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 42,
	})
	if err != nil {
		t.Fatalf("InsertFlow app1 failed: %v", err)
	}
	appFlow2ID, err := s.InsertFlow(&Flow{
		CaptureID: appCapID, ClientIP: "10.0.1.10", ClientPort: 45679,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 43,
	})
	if err != nil {
		t.Fatalf("InsertFlow app2 failed: %v", err)
	}

	// Insert db-side flows (same connection_ids)
	dbFlow1ID, err := s.InsertFlow(&Flow{
		CaptureID: dbCapID, ClientIP: "10.0.1.10", ClientPort: 45678,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 42,
	})
	if err != nil {
		t.Fatalf("InsertFlow db1 failed: %v", err)
	}
	dbFlow2ID, err := s.InsertFlow(&Flow{
		CaptureID: dbCapID, ClientIP: "10.0.1.10", ClientPort: 45679,
		ServerIP: "10.0.1.50", ServerPort: 3306, ConnectionID: 43,
	})
	if err != nil {
		t.Fatalf("InsertFlow db2 failed: %v", err)
	}

	// Insert app-side transactions
	appTxns := []TxnInsert{
		{TxnID: 1, ConnectionID: 42, StartTime: "2026-05-30 10:00:00", EndTime: "2026-05-30 10:00:00", LatencyMs: 10.5, Mode: "explicit", Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, ClientIP: "10.0.1.10", FlowOrder: 1},
		{TxnID: 2, ConnectionID: 42, StartTime: "2026-05-30 10:00:01", EndTime: "2026-05-30 10:00:01", LatencyMs: 5.0, Mode: "explicit", Signature: "users:SELECT", PrimaryType: "SELECT", StmtCount: 1, ClientIP: "10.0.1.10", FlowOrder: 2},
		{TxnID: 3, ConnectionID: 43, StartTime: "2026-05-30 10:00:02", EndTime: "2026-05-30 10:00:02", LatencyMs: 20.0, Mode: "explicit", Signature: "items:UPDATE", PrimaryType: "UPDATE", StmtCount: 2, ClientIP: "10.0.1.10", FlowOrder: 1},
	}
	if err := s.BatchWriteTransactions(appCapID, appFlow1ID, appTxns[:2]); err != nil {
		t.Fatalf("BatchWrite app flow1 failed: %v", err)
	}
	if err := s.BatchWriteTransactions(appCapID, appFlow2ID, appTxns[2:]); err != nil {
		t.Fatalf("BatchWrite app flow2 failed: %v", err)
	}

	// Insert db-side transactions (same connection_ids, same flow_orders, lower latency)
	dbTxns := []TxnInsert{
		{TxnID: 1, ConnectionID: 42, StartTime: "2026-05-30 10:00:00", EndTime: "2026-05-30 10:00:00", LatencyMs: 8.0, Mode: "explicit", Signature: "orders:INSERT", PrimaryType: "INSERT", StmtCount: 3, ClientIP: "10.0.1.10", FlowOrder: 1},
		{TxnID: 2, ConnectionID: 42, StartTime: "2026-05-30 10:00:01", EndTime: "2026-05-30 10:00:01", LatencyMs: 3.5, Mode: "explicit", Signature: "users:SELECT", PrimaryType: "SELECT", StmtCount: 1, ClientIP: "10.0.1.10", FlowOrder: 2},
		{TxnID: 3, ConnectionID: 43, StartTime: "2026-05-30 10:00:02", EndTime: "2026-05-30 10:00:02", LatencyMs: 15.0, Mode: "explicit", Signature: "items:UPDATE", PrimaryType: "UPDATE", StmtCount: 2, ClientIP: "10.0.1.10", FlowOrder: 1},
	}
	if err := s.BatchWriteTransactions(dbCapID, dbFlow1ID, dbTxns[:2]); err != nil {
		t.Fatalf("BatchWrite db flow1 failed: %v", err)
	}
	if err := s.BatchWriteTransactions(dbCapID, dbFlow2ID, dbTxns[2:]); err != nil {
		t.Fatalf("BatchWrite db flow2 failed: %v", err)
	}

	// Verify data was inserted
	appRows, err := s.QueryTransactionsByCapture(appCapID)
	if err != nil {
		t.Fatalf("QueryTransactionsByCapture app failed: %v", err)
	}
	if len(appRows) != 3 {
		t.Fatalf("Expected 3 app transactions, got %d", len(appRows))
	}

	dbRows, err := s.QueryTransactionsByCapture(dbCapID)
	if err != nil {
		t.Fatalf("QueryTransactionsByCapture db failed: %v", err)
	}
	if len(dbRows) != 3 {
		t.Fatalf("Expected 3 db transactions, got %d", len(dbRows))
	}

	// Verify connection_id is stored
	for _, r := range appRows {
		if r.ConnectionID == 0 {
			t.Errorf("App transaction %d has connection_id=0, expected non-zero", r.ID)
		}
	}

	t.Logf("Test data: %d app txns, %d db txns", len(appRows), len(dbRows))
	t.Logf("App captures: %d, DB captures: %d", appCapID, dbCapID)
}

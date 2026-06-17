package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gdb-tcploader/internal/analyzer"
	"gdb-tcploader/internal/mysql"
	"gdb-tcploader/internal/pcap"
	"gdb-tcploader/internal/server"
	"gdb-tcploader/internal/store"
)

var (
	inputFile  = flag.String("input", "", "Input pcap/pcapng file (required)")
	outputFile = flag.String("output", "report.html", "Output HTML report file")
	slowMs     = flag.Float64("slow", 10, "Slow transaction threshold in milliseconds")
	serverPort = flag.Uint("port", 3306, "MySQL server port")
	source     = flag.String("source", "", "Capture source label (e.g. app-server, db-server)")
	dbFile     = flag.String("db", "", "Export to SQLite database file")
	serveAddr  = flag.String("serve", "", "Start HTTP server on address (e.g. :8080) with SQLite db)")
	correlate  = flag.Bool("correlate", false, "Correlate app-server and db-server captures in SQLite db")
)

func main() {
	flag.Parse()

	if *serveAddr != "" {
		if *dbFile == "" {
			fmt.Fprintf(os.Stderr, "Error: -serve requires -db\n")
			os.Exit(1)
		}
		s, err := store.Open(*dbFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening database: %v\n", err)
			os.Exit(1)
		}
		defer s.Close()
		fmt.Printf("Starting HTTP server on %s\n", *serveAddr)
		fmt.Printf("  Open http://localhost%s in your browser\n", *serveAddr)
		if err := server.Serve(*serveAddr, s); err != nil {
			fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *correlate {
		if *dbFile == "" {
			fmt.Fprintf(os.Stderr, "Error: -correlate requires -db\n")
			os.Exit(1)
		}
		s, err := store.Open(*dbFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening database: %v\n", err)
			os.Exit(1)
		}
		defer s.Close()
		if err := server.Correlate(s); err != nil {
			fmt.Fprintf(os.Stderr, "Correlation error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *inputFile == "" {
		fmt.Fprintf(os.Stderr, "Usage: gdb-tcploader -input <file.pcap> [options]\n")
		fmt.Fprintf(os.Stderr, "\nOptions:\n")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Open pcap file
	fmt.Printf("Reading pcap file: %s\n", *inputFile)
	reader, err := pcap.NewReader(*inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening pcap: %v\n", err)
		os.Exit(1)
	}
	defer reader.Handle.Close()

	// Read TCP packets on MySQL port
	packets, err := reader.ReadTCPPackets(uint16(*serverPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading packets: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Found %d TCP packets on port %d\n", len(packets), *serverPort)

	// Group packets by TCP flow
	flows := pcap.GroupByFlow(packets, uint16(*serverPort))
	fmt.Printf("Found %d TCP flow(s)\n", len(flows))

	// Validate all flows before processing
	if err := validateFlows(flows); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	// Open SQLite store if requested
	var db *store.Store
	if *dbFile != "" {
		db, err = store.Open(*dbFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()
	}

	// Process each flow
	var allTxns []*analyzer.Transaction
	for key, flow := range flows {
		fmt.Printf("Processing flow: %s (%d packets, conn_id=%d)\n",
			key, len(flow.Packets), flow.ConnectionID)

		// Build tagged packets from raw TCP payloads
		var tagged []analyzer.TaggedPacket
		for _, pkt := range flow.Packets {
			if len(pkt.Payload) == 0 {
				continue
			}
			var dir mysql.Direction
			if pkt.DstPort == uint16(*serverPort) {
				dir = mysql.ClientToServer
			} else {
				dir = mysql.ServerToClient
			}
			tagged = append(tagged, analyzer.TaggedPacket{
				Data: pkt.Payload,
				Ts:   pkt.Timestamp,
				Dir:  dir,
			})
		}

		tracker := analyzer.NewTracker(flow.ClientIP.String(), flow.ConnectionID)
		txns := tracker.ProcessFlow(tagged)

		// Write to SQLite if enabled
		if db != nil && len(txns) > 0 {
			captureID, err := ensureCapture(db, *inputFile, *source, len(packets), len(flows))
			if err != nil {
				fmt.Fprintf(os.Stderr, "  Warning: failed to ensure capture record: %v\n", err)
			} else {
				flowID, err := db.InsertFlow(&store.Flow{
					CaptureID:    captureID,
					ClientIP:     flow.ClientIP.String(),
					ClientPort:   int(flow.ClientPort),
					ServerIP:     flow.ServerIP.String(),
					ServerPort:   int(flow.ServerPort),
					ConnectionID: flow.ConnectionID,
					PacketCount:  len(flow.Packets),
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "  Warning: failed to insert flow: %v\n", err)
				} else {
					txnInserts := make([]store.TxnInsert, 0, len(txns))
					for _, txn := range txns {
						ti := txnToInsert(txn)
						txnInserts = append(txnInserts, ti)
					}
					if err := db.BatchWriteTransactions(captureID, flowID, txnInserts); err != nil {
						fmt.Fprintf(os.Stderr, "  Warning: failed to batch write transactions: %v\n", err)
					}
				}
			}
		}

		allTxns = append(allTxns, txns...)
		fmt.Printf("  Found %d transaction(s)\n", len(txns))
	}

	// Generate offline HTML report
	// Compute statistics
	fmt.Println("Computing statistics...")
	stats := analyzer.ComputeStats(allTxns, *slowMs)

	// Determine client address from flows
	var clientAddr string
	if len(flows) > 0 {
		for _, flow := range flows {
			clientAddr = fmt.Sprintf("%s:%d", flow.ClientIP, flow.ClientPort)
			break
		}
	}

	// Generate report
	serverAddr := fmt.Sprintf(":%d", *serverPort)
	fmt.Printf("Generating report: %s\n", *outputFile)
	err = analyzer.GenerateReport(stats, serverAddr, clientAddr, *slowMs, *outputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating report: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\nDone! %d transactions analyzed\n", stats.TotalTx)
	fmt.Printf("  Avg latency: %.2f ms\n", stats.AvgLatencyMs)
	fmt.Printf("  P50: %.2f ms, P95: %.2f ms, P99: %.2f ms\n", stats.P50Ms, stats.P95Ms, stats.P99Ms)
	fmt.Printf("  Slow transactions (>%gms): %d\n", *slowMs, stats.SlowCount)
}

var captureCache map[string]int64

func ensureCapture(db *store.Store, filePath, source string, packets, flows int) (int64, error) {
	if captureCache == nil {
		captureCache = make(map[string]int64)
	}
	absPath, _ := filepath.Abs(filePath)
	if id, ok := captureCache[absPath]; ok {
		return id, nil
	}
	captureID, err := db.InsertCapture(&store.Capture{
		Source:       source,
		FilePath:     absPath,
		TotalPackets: packets,
		TotalFlows:   flows,
	})
	if err != nil {
		return 0, err
	}
	captureCache[absPath] = captureID
	return captureID, nil
}

// validateFlows checks all flows for SSL encryption and MySQL version compliance.
// Returns an error if any flow violates the constraints.
func validateFlows(flows map[string]*pcap.TCPFlow) error {
	var sslFlows []string
	var oldVersionFlows []string

	for key, flow := range flows {
		hi := flow.HandshakeInfo
		if hi == nil {
			continue // no handshake captured, skip validation
		}
		if flow.IsSSL {
			sslFlows = append(sslFlows, key)
		}
		if !hi.IsMySQL57Plus {
			oldVersionFlows = append(oldVersionFlows,
				fmt.Sprintf("  %s (version: %s)", key, hi.ServerVersion))
		}
	}

	if len(sslFlows) > 0 {
		return fmt.Errorf("Error: SSL/TLS encrypted connection detected.\n"+
			"gdb-tcploader does not support SSL-encrypted MySQL traffic.\n"+
			"Please disable MySQL SSL (--ssl=0) before capturing traffic.\n"+
			"Affected flow(s):\n%s",
			formatFlowList(sslFlows))
	}

	if len(oldVersionFlows) > 0 {
		return fmt.Errorf("Error: Unsupported MySQL version detected.\n"+
			"gdb-tcploader only supports MySQL 5.7 and later.\n"+
			"Affected flow(s):\n%s",
			joinStrings(oldVersionFlows, "\n"))
	}

	return nil
}

func formatFlowList(keys []string) string {
	var result []string
	for _, k := range keys {
		result = append(result, "  "+k)
	}
	return joinStrings(result, "\n")
}

func joinStrings(strs []string, sep string) string {
	if len(strs) == 0 {
		return ""
	}
	result := strs[0]
	for _, s := range strs[1:] {
		result += sep + s
	}
	return result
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
			ReqLatencyMs: round2(latency),
			IdleGapMs:    round2(gap),
		})
	}
	return store.TxnInsert{
		TxnID:        t.ID,
		ConnectionID: t.ConnectionID,
		StartTime:    t.StartTime.Format("2006-01-02 15:04:05.000000"),
		EndTime:     t.EndTime.Format("2006-01-02 15:04:05.000000"),
		LatencyMs:   t.LatencyMs,
		Mode:        t.Mode.String(),
		Signature:   t.Signature,
		PrimaryType: t.PrimaryType,
		StmtCount:   t.StmtCount,
		ClientIP:    t.ClientIP,
		FlowOrder:   t.FlowOrder,
		Statements:  stmts,
	}
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
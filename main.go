package main

import (
	"flag"
	"fmt"
	"os"

	"gdb-tcploader/internal/analyzer"
	"gdb-tcploader/internal/mysql"
	"gdb-tcploader/internal/pcap"
)

var (
	inputFile  = flag.String("input", "", "Input pcap/pcapng file (required)")
	outputFile = flag.String("output", "report.html", "Output HTML report file")
	slowMs     = flag.Float64("slow", 10, "Slow transaction threshold in milliseconds")
	serverPort = flag.Uint("port", 3306, "MySQL server port")
)

func main() {
	flag.Parse()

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

	// Process each flow
	var allTxns []*analyzer.Transaction
	for key, flow := range flows {
		fmt.Printf("Processing flow: %s (%d packets)\n", key, len(flow.Packets))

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

		tracker := analyzer.NewTracker()
		txns := tracker.ProcessFlow(tagged)
		allTxns = append(allTxns, txns...)
		fmt.Printf("  Found %d transaction(s)\n", len(txns))
	}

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

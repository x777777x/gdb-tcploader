package analyzer

import (
	"fmt"

	"gdb-tcploader/internal/mysql"
	"gdb-tcploader/internal/pcap"
)

// AnalyzeResult holds the results of pcap analysis
type AnalyzeResult struct {
	TotalPackets int
	TotalFlows   int
	TotalTxns    int
	Stats        *Stats
	Flows        []*FlowSummary
}

// FlowSummary holds summary info for a single TCP flow
type FlowSummary struct {
	ClientIP     string
	ClientPort   int
	ServerIP     string
	ServerPort   int
	ConnectionID uint32
	PacketCount  int
	TxnCount     int
}

// AnalyzePcap performs full pcap analysis and optionally writes to SQLite
func AnalyzePcap(filePath string, serverPort uint16, dbWriter PcapDBWriter) (*AnalyzeResult, error) {
	reader, err := pcap.NewReader(filePath)
	if err != nil {
		return nil, fmt.Errorf("open pcap: %w", err)
	}
	defer reader.Handle.Close()

	packets, err := reader.ReadTCPPackets(serverPort)
	if err != nil {
		return nil, fmt.Errorf("read packets: %w", err)
	}

	flows := pcap.GroupByFlow(packets, serverPort)

	// Validate all flows before processing
	if err := validatePcapFlows(flows); err != nil {
		return nil, err
	}

	var allTxns []*Transaction
	var flowSummaries []*FlowSummary

	for key, flow := range flows {
		_ = key

		var tagged []TaggedPacket
		for _, pkt := range flow.Packets {
			if len(pkt.Payload) == 0 {
				continue
			}
			var dir mysql.Direction
			if pkt.DstPort == serverPort {
				dir = mysql.ClientToServer
			} else {
				dir = mysql.ServerToClient
			}
			tagged = append(tagged, TaggedPacket{
				Data: pkt.Payload,
				Ts:   pkt.Timestamp,
				Dir:  dir,
			})
		}

		tracker := NewTracker(flow.ClientIP.String(), flow.ConnectionID)
		txns := tracker.ProcessFlow(tagged)

		fs := &FlowSummary{
			ClientIP:     flow.ClientIP.String(),
			ClientPort:   int(flow.ClientPort),
			ServerIP:     flow.ServerIP.String(),
			ServerPort:   int(flow.ServerPort),
			ConnectionID: flow.ConnectionID,
			PacketCount:  len(flow.Packets),
			TxnCount:     len(txns),
		}
		flowSummaries = append(flowSummaries, fs)

		if dbWriter != nil && len(txns) > 0 {
			if err := dbWriter.WriteFlowAndTxns(filePath, flow, txns, len(packets), len(flows)); err != nil {
				return nil, fmt.Errorf("write to db: %w", err)
			}
		}

		allTxns = append(allTxns, txns...)
	}

	stats := ComputeStats(allTxns, 10) // default slow threshold

	return &AnalyzeResult{
		TotalPackets: len(packets),
		TotalFlows:   len(flows),
		TotalTxns:    len(allTxns),
		Stats:        stats,
		Flows:        flowSummaries,
	}, nil
}

// validatePcapFlows checks all flows for SSL encryption and MySQL version compliance.
func validatePcapFlows(flows map[string]*pcap.TCPFlow) error {
	var sslFlows []string
	var oldVersionFlows []string

	for key, flow := range flows {
		hi := flow.HandshakeInfo
		if hi == nil {
			continue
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
			formatFlowKeys(sslFlows))
	}

	if len(oldVersionFlows) > 0 {
		return fmt.Errorf("Error: Unsupported MySQL version detected.\n"+
			"gdb-tcploader only supports MySQL 5.7 and later.\n"+
			"Affected flow(s):\n%s",
			formatFlowKeys(oldVersionFlows))
	}

	return nil
}

func formatFlowKeys(keys []string) string {
	var result string
	for _, k := range keys {
		if result != "" {
			result += "\n"
		}
		result += "  " + k
	}
	return result
}
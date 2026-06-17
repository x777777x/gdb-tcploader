package analyzer

import (
	"gdb-tcploader/internal/pcap"
)

// PcapDBWriter is an interface for writing analysis results to a database
type PcapDBWriter interface {
	WriteFlowAndTxns(filePath string, flow *pcap.TCPFlow, txns []*Transaction, totalPackets, totalFlows int) error
}

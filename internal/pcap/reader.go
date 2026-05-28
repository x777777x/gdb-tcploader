package pcap

import (
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// TCPPacket represents a single TCP packet extracted from pcap
type TCPPacket struct {
	Timestamp time.Time
	SrcIP     net.IP
	DstIP     net.IP
	SrcPort   uint16
	DstPort   uint16
	Payload   []byte
	SYN       bool
	FIN       bool
	RST       bool
	ACK       bool
	Seq       uint32
	Ack       uint32
}

// Reader reads packets from a pcap file
type Reader struct {
	Handle *pcap.Handle
}

// NewReader opens a pcap file
func NewReader(path string) (*Reader, error) {
	h, err := pcap.OpenOffline(path)
	if err != nil {
		return nil, err
	}
	return &Reader{Handle: h}, nil
}

// ReadTCPPackets reads all packets and filters for TCP packets on the specified port
func (r *Reader) ReadTCPPackets(serverPort uint16) ([]TCPPacket, error) {
	var result []TCPPacket
	packetSource := gopacket.NewPacketSource(r.Handle, r.Handle.LinkType())

	for packet := range packetSource.Packets() {
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
			continue
		}

		tcp, _ := tcpLayer.(*layers.TCP)
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		if ipLayer == nil {
			ipLayer = packet.Layer(layers.LayerTypeIPv6)
			if ipLayer == nil {
				continue
			}
		}

		var srcIP, dstIP net.IP
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			srcIP = ip.SrcIP
			dstIP = ip.DstIP
		case *layers.IPv6:
			srcIP = ip.SrcIP
			dstIP = ip.DstIP
		}

		// Filter: packets where either src or dst port matches serverPort
		if tcp.SrcPort != layers.TCPPort(serverPort) && tcp.DstPort != layers.TCPPort(serverPort) {
			continue
		}

		result = append(result, TCPPacket{
			Timestamp: packet.Metadata().Timestamp,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   uint16(tcp.SrcPort),
			DstPort:   uint16(tcp.DstPort),
			Payload:   tcp.Payload,
			SYN:       tcp.SYN,
			FIN:       tcp.FIN,
			RST:       tcp.RST,
			ACK:       tcp.ACK,
			Seq:       tcp.Seq,
			Ack:       tcp.Ack,
		})
	}

	return result, nil
}

// TCPFlow represents a single TCP connection flow
type TCPFlow struct {
	ServerIP   net.IP
	ServerPort uint16
	ClientIP   net.IP
	ClientPort uint16
	Packets    []TCPPacket
}

// GroupByFlow groups TCP packets by connection (client <-> server)
func GroupByFlow(packets []TCPPacket, serverPort uint16) map[string]*TCPFlow {
	flows := make(map[string]*TCPFlow)

	for _, pkt := range packets {
		var key string
		var flow *TCPFlow

		if pkt.DstPort == serverPort {
			// Client -> Server
			key = flowKey(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
			flow = flows[key]
			if flow == nil {
				flow = &TCPFlow{
					ServerIP:   pkt.DstIP,
					ServerPort: pkt.DstPort,
					ClientIP:   pkt.SrcIP,
					ClientPort: pkt.SrcPort,
				}
				flows[key] = flow
			}
		} else {
			// Server -> Client
			key = flowKey(pkt.DstIP, pkt.DstPort, pkt.SrcIP, pkt.SrcPort)
			flow = flows[key]
			if flow == nil {
				flow = &TCPFlow{
					ServerIP:   pkt.SrcIP,
					ServerPort: pkt.SrcPort,
					ClientIP:   pkt.DstIP,
					ClientPort: pkt.DstPort,
				}
				flows[key] = flow
			}
		}

		flow.Packets = append(flow.Packets, pkt)
	}

	return flows
}

func flowKey(clientIP net.IP, clientPort uint16, serverIP net.IP, serverPort uint16) string {
	return clientIP.String() + ":" + itoa(clientPort) + "->" + serverIP.String() + ":" + itoa(serverPort)
}

func itoa(n uint16) string {
	if n == 0 {
		return "0"
	}
	var buf [6]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

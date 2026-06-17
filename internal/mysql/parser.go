package mysql

import (
	"encoding/binary"
	"strings"
	"time"
)

// HandshakeInfo holds parsed MySQL server handshake information.
type HandshakeInfo struct {
	ConnectionID     uint32
	ServerVersion    string
	CapabilityFlags  uint32
	SupportsSSL      bool
	IsMySQL57Plus    bool
}

// ParseHandshake extracts the MySQL connection_id and capability flags from the server greeting packet.
// Server Greeting format:
//
//	[1: protocol_version=0x0a] [N: server_version\0] [4: connection_id]
//	[8: auth_data] [1: filler] [2: cap_flags_lower] [1: charset] [2: status] [2: cap_flags_upper] ...
func ParseHandshake(payload []byte) (*HandshakeInfo, bool) {
	if len(payload) < 1 || payload[0] != 0x0a {
		return nil, false
	}
	// Find null-terminated server version string starting at offset 1
	versionEnd := 1
	for versionEnd < len(payload) && payload[versionEnd] != 0 {
		versionEnd++
	}
	serverVersion := string(payload[1:versionEnd])

	// connection_id is the 4 bytes after the null terminator
	connIDOffset := versionEnd + 1
	if connIDOffset+4 > len(payload) {
		return nil, false
	}
	connID := binary.LittleEndian.Uint32(payload[connIDOffset : connIDOffset+4])

	// Parse capability flags (offset from connID: +4 for connID +8 for auth-data-part1 +1 filler = +13)
	capLowOffset := connIDOffset + 4 + 8 + 1 // = versionEnd + 14
	capHighOffset := capLowOffset + 2 + 1 + 2 // +cap_low +charset +status = versionEnd + 19

	if capLowOffset+2 > len(payload) || capHighOffset+2 > len(payload) {
		return nil, false
	}
	capLow := binary.LittleEndian.Uint16(payload[capLowOffset : capLowOffset+2])
	capHigh := binary.LittleEndian.Uint16(payload[capHighOffset : capHighOffset+2])
	capFlags := uint32(capLow) | uint32(capHigh)<<16

	major, minor, verOK := parseVersion(serverVersion)
	is57Plus := verOK && (major > 5 || (major == 5 && minor >= 7))

	return &HandshakeInfo{
		ConnectionID:    connID,
		ServerVersion:   serverVersion,
		CapabilityFlags: capFlags,
		SupportsSSL:     capFlags&CLIENT_SSL != 0,
		IsMySQL57Plus:   is57Plus,
	}, true
}

// parseVersion extracts major.minor from a MySQL version string like "5.7.35-log".
func parseVersion(version string) (major, minor int, ok bool) {
	dot1 := indexByte(version, '.')
	if dot1 < 0 {
		return 0, 0, false
	}
	major = parseInt(version[:dot1])
	rest := version[dot1+1:]
	dot2 := indexByte(rest, '.')
	if dot2 < 0 {
		return 0, 0, false
	}
	minor = parseInt(rest[:dot2])
	return major, minor, true
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func parseInt(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		} else {
			break
		}
	}
	return n
}

// Direction indicates packet direction
type Direction int

const (
	ClientToServer Direction = iota
	ServerToClient
)

// MySQLPacket represents a parsed MySQL protocol packet
type MySQLPacket struct {
	Timestamp time.Time
	Direction Direction
	SeqID     byte
	Payload   []byte
}

// ParsedQuery represents a client query with metadata
type ParsedQuery struct {
	Timestamp time.Time
	CmdType   byte
	SQL       string
	StmtID    uint32 // for COM_STMT_EXECUTE
}

// ParsedResponse represents a server response
type ParsedResponse struct {
	Timestamp time.Time
	Type      byte // PKT_OK, PKT_ERR, or first byte of result set
	StmtID    uint32
	MoreData  bool // CLIENT_MULTI_RESULTS flag
}

// Parser parses MySQL protocol packets from a byte stream
type Parser struct {
	buf []byte
}

func NewParser() *Parser {
	return &Parser{
		buf: make([]byte, 0, 65536),
	}
}

// Feed adds data to the parser buffer (should be called with TCP stream data in order)
func (p *Parser) Feed(data []byte) {
	p.buf = append(p.buf, data...)
}

// ParseNextPacket extracts the next MySQL packet from the buffer
// Returns nil if not enough data for a complete packet
func (p *Parser) ParseNextPacket(ts time.Time, dir Direction) *MySQLPacket {
	if len(p.buf) < 4 {
		return nil
	}

	// MySQL packet header: 3 bytes length (little-endian) + 1 byte sequence_id
	pktLen := int(p.buf[0]) | int(p.buf[1])<<8 | int(p.buf[2])<<16
	seqID := p.buf[3]

	if len(p.buf) < 4+pktLen {
		return nil
	}

	payload := make([]byte, pktLen)
	copy(payload, p.buf[4:4+pktLen])
	p.buf = p.buf[4+pktLen:]

	return &MySQLPacket{
		Timestamp: ts,
		Direction: dir,
		SeqID:     seqID,
		Payload:   payload,
	}
}

// ParseClientPacket parses a client-side packet and returns query info
func ParseClientPacket(pkt *MySQLPacket) *ParsedQuery {
	if len(pkt.Payload) == 0 {
		return nil
	}

	cmd := pkt.Payload[0]
	switch cmd {
	case COM_QUERY:
		if len(pkt.Payload) < 3 {
			return nil
		}
		// MySQL 5.7+: skip 1-byte command + 2-byte flags
		sql := string(pkt.Payload[3:])
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_QUERY,
			SQL:       sql,
		}

	case COM_STMT_PREPARE:
		if len(pkt.Payload) < 3 {
			return nil
		}
		sql := string(pkt.Payload[1:])
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_STMT_PREPARE,
			SQL:       sql,
		}

	case COM_STMT_EXECUTE:
		if len(pkt.Payload) < 5 {
			return nil
		}
		stmtID := binary.LittleEndian.Uint32(pkt.Payload[1:5])
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_STMT_EXECUTE,
			StmtID:    stmtID,
		}

	case COM_PING:
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_PING,
			SQL:       "PING",
		}

	case COM_QUIT:
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_QUIT,
			SQL:       "QUIT",
		}

	default:
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   cmd,
			SQL:       "CMD_" + string(cmd),
		}
	}
}

// ParseServerResponse parses a server response packet
func ParseServerResponse(pkt *MySQLPacket) *ParsedResponse {
	if len(pkt.Payload) == 0 {
		return nil
	}

	firstByte := pkt.Payload[0]
	resp := &ParsedResponse{
		Timestamp: pkt.Timestamp,
		Type:      firstByte,
	}

	// OK packet: 0x00 or 0xfe (if CLIENT_PROTOCOL_41 and not EOF)
	if firstByte == PKT_OK || (firstByte == PKT_EOF && len(pkt.Payload) < 9) {
		// Check for more results flag (capability flags at offset 7 in OK packet)
		if len(pkt.Payload) >= 9 {
			// status flags at offset 7
			resp.MoreData = (pkt.Payload[8] & 0x08) != 0 // SERVER_MORE_RESULTS_EXISTS
		}
	}

	// OK packet also contains StmtID for COM_STMT_PREPARE responses
	if firstByte == PKT_OK && len(pkt.Payload) >= 5 {
		// For PREPARE OK response, StmtID is at offset 1
		resp.StmtID = binary.LittleEndian.Uint32(pkt.Payload[1:5])
	}

	// ERR packet
	if firstByte == PKT_ERR {
		resp.MoreData = false
	}

	return resp
}

// TruncateSQL truncates long SQL for display
func TruncateSQL(sql string, maxLen int) string {
	if len(sql) <= maxLen {
		return sql
	}
	// Find a good truncation point
	s := sql[:maxLen]
	if idx := strings.LastIndexAny(s, " \t\n\r,"); idx > maxLen/2 {
		return s[:idx] + "..."
	}
	return s + "..."
}

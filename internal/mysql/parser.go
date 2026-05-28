package mysql

import (
	"encoding/binary"
	"strings"
	"time"
)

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
		if len(pkt.Payload) < 2 {
			return nil
		}
		// MySQL 5.7+ COM_QUERY includes a 2-byte flags field after the command byte.
		// Skip it when it doesn't look like printable SQL.
		sqlData := pkt.Payload[1:]
		if len(sqlData) >= 2 && (sqlData[0] == 0x00 || sqlData[1] < 0x20) {
			sqlData = sqlData[2:]
		}
		sql := string(sqlData)
		return &ParsedQuery{
			Timestamp: pkt.Timestamp,
			CmdType:   COM_QUERY,
			SQL:       sql,
		}

	case COM_STMT_PREPARE:
		if len(pkt.Payload) < 2 {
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

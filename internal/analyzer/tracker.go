package analyzer

import (
	"encoding/binary"
	"sort"
	"strings"
	"time"

	"gdb-tcploader/internal/mysql"
)

// TxnMode represents transaction mode
type TxnMode int

const (
	TxnAutocommit TxnMode = iota
	TxnExplicit
)

func (m TxnMode) String() string {
	if m == TxnExplicit {
		return "explicit"
	}
	return "autocommit"
}

// Statement represents a single SQL statement within a transaction
type Statement struct {
	SQL          string
	CmdType      byte
	SendTime     time.Time
	ResponseTime time.Time // when server responded to this statement
	Tables       []string  // table names referenced
}

// Transaction represents a complete database transaction
type Transaction struct {
	ID           int
	StartTime    time.Time
	EndTime      time.Time
	LatencyMs    float64
	Mode         TxnMode
	Statements   []Statement
	PrimaryType  string
	StmtCount    int
	Signature    string // composite key: "table:OP,table:OP"
	ClientIP     string // source client IP address
	ConnectionID uint32 // MySQL connection_id from handshake
	FlowOrder    int    // order of this txn within its flow
}

// TaggedPacket is a data chunk with direction and timestamp
type TaggedPacket struct {
	Data []byte
	Ts   time.Time
	Dir  mysql.Direction
}

// Tracker tracks MySQL transactions from parsed packets
type Tracker struct {
	transactions         []*Transaction
	currentTxn           *Transaction
	inExplicitTxn        bool
	txnCounter           int
	stmtIDMap            map[uint32]string
	nextStmtIdx          int  // next Statement index awaiting server response
	awaitingCommitResp   bool // COMMIT sent, awaiting server OK to close txn
	awaitingNonStmtResp  bool // non-statement command (SET/PING) sent, awaiting response
	ClientIP             string
	ConnectionID         uint32
}

func NewTracker(clientIP string, connectionID uint32) *Tracker {
	return &Tracker{
		stmtIDMap:    make(map[uint32]string),
		ClientIP:     clientIP,
		ConnectionID: connectionID,
	}
}

// ProcessFlow processes a TCP flow and extracts transactions
func (t *Tracker) ProcessFlow(packets []TaggedPacket) []*Transaction {
	t.transactions = nil
	t.currentTxn = nil
	t.inExplicitTxn = false
	t.txnCounter = 0
	t.stmtIDMap = make(map[uint32]string)
	t.nextStmtIdx = 0
	t.awaitingCommitResp = false
	t.awaitingNonStmtResp = false

	clientParser := mysql.NewParser()
	serverParser := mysql.NewParser()

	// Sort by timestamp
	sort.Slice(packets, func(i, j int) bool {
		return packets[i].Ts.Before(packets[j].Ts)
	})

	// Feed data to parsers and process MySQL packets
	for _, p := range packets {
		if p.Dir == mysql.ClientToServer {
			clientParser.Feed(p.Data)
			for {
				pkt := clientParser.ParseNextPacket(p.Ts, mysql.ClientToServer)
				if pkt == nil {
					break
				}
				t.handleClientPacket(pkt)
			}
		} else {
			serverParser.Feed(p.Data)
			for {
				pkt := serverParser.ParseNextPacket(p.Ts, mysql.ServerToClient)
				if pkt == nil {
					break
				}
				t.handleServerPacket(pkt)
			}
		}
	}

	// Close any open transaction
	if len(packets) > 0 {
		t.closeCurrentTxn(packets[len(packets)-1].Ts)
	}

	return t.transactions
}

func (t *Tracker) handleClientPacket(pkt *mysql.MySQLPacket) {
	query := mysql.ParseClientPacket(pkt)
	if query == nil {
		return
	}

	switch query.CmdType {
	case mysql.COM_STMT_PREPARE:
		if t.currentTxn == nil {
			t.startAutocommitTxn(pkt.Timestamp, query)
		} else if !t.inExplicitTxn {
			t.closeCurrentTxn(pkt.Timestamp)
			t.startAutocommitTxn(pkt.Timestamp, query)
		} else {
			t.currentTxn.Statements = append(t.currentTxn.Statements, Statement{
				SQL:      query.SQL,
				CmdType:  query.CmdType,
				SendTime: pkt.Timestamp,
				Tables:   mysql.ExtractTables(query.SQL),
			})
		}

	case mysql.COM_STMT_EXECUTE:
		sql := query.SQL
		if s, ok := t.stmtIDMap[query.StmtID]; ok {
			sql = s
		}
		q := *query
		q.SQL = sql
		if t.currentTxn == nil {
			t.startAutocommitTxn(pkt.Timestamp, &q)
		} else if !t.inExplicitTxn {
			t.closeCurrentTxn(pkt.Timestamp)
			t.startAutocommitTxn(pkt.Timestamp, &q)
		} else {
			t.currentTxn.Statements = append(t.currentTxn.Statements, Statement{
				SQL:      sql,
				CmdType:  query.CmdType,
				SendTime: pkt.Timestamp,
				Tables:   mysql.ExtractTables(sql),
			})
		}

	case mysql.COM_QUERY:
		sql := query.SQL
		sqlType := mysql.ClassifySQL(sql)

		if mysql.IsBeginQuery(sql) {
			if t.currentTxn != nil && !t.inExplicitTxn {
				t.closeCurrentTxn(pkt.Timestamp)
			}
			t.txnCounter++
			t.currentTxn = &Transaction{
				ID:        t.txnCounter,
				StartTime: pkt.Timestamp,
				Mode:      TxnExplicit,
			}
			t.inExplicitTxn = true
			t.currentTxn.Statements = append(t.currentTxn.Statements, Statement{
				SQL:      sql,
				CmdType:  query.CmdType,
				SendTime: pkt.Timestamp,
			})
		} else if mysql.IsCommitQuery(sql) {
			if t.inExplicitTxn && t.currentTxn != nil {
				t.currentTxn.Statements = append(t.currentTxn.Statements, Statement{
					SQL:      sql,
					CmdType:  query.CmdType,
					SendTime: pkt.Timestamp,
				})
				// Defer closing until server responds to COMMIT
				t.awaitingCommitResp = true
			}
			// Do NOT clear currentTxn/inExplicitTxn here;
			// they will be cleared when the server responds.
		} else if sqlType == "SET" || sqlType == "PING" || sqlType == "QUIT" {
			// Control commands don't form transactions
			if t.inExplicitTxn {
				t.awaitingNonStmtResp = true
			}
			if sqlType == "QUIT" && t.currentTxn != nil {
				t.closeCurrentTxn(pkt.Timestamp)
			}
		} else {
			if t.currentTxn == nil {
				t.startAutocommitTxn(pkt.Timestamp, query)
			} else if !t.inExplicitTxn {
				t.closeCurrentTxn(pkt.Timestamp)
				t.startAutocommitTxn(pkt.Timestamp, query)
			} else {
				t.currentTxn.Statements = append(t.currentTxn.Statements, Statement{
					SQL:      sql,
					CmdType:  query.CmdType,
					SendTime: pkt.Timestamp,
					Tables:   mysql.ExtractTables(sql),
				})
			}
		}

	case mysql.COM_PING:
	case mysql.COM_QUIT:
		if t.currentTxn != nil {
			t.closeCurrentTxn(pkt.Timestamp)
		}
	}
}

func (t *Tracker) handleServerPacket(pkt *mysql.MySQLPacket) {
	resp := mysql.ParseServerResponse(pkt)
	if resp == nil {
		return
	}

	// --- Explicit transaction: match server responses to pending statements ---
	if t.inExplicitTxn && t.currentTxn != nil {
		// Consume response for non-statement command (SET, PING, etc.)
		if t.awaitingNonStmtResp {
			t.awaitingNonStmtResp = false
			return
		}

		// Match "final" response to the next pending statement.
		// A final response is OK, ERR, or a short EOF (payload < 9 bytes).
		// Intermediate packets (column count, column defs, row data) are skipped.
		isFinal := resp.Type == mysql.PKT_OK || resp.Type == mysql.PKT_ERR ||
			(resp.Type == mysql.PKT_EOF && len(pkt.Payload) < 9)

		if isFinal && t.nextStmtIdx < len(t.currentTxn.Statements) {
			stmt := &t.currentTxn.Statements[t.nextStmtIdx]

			// For COM_STMT_PREPARE, extract the assigned StmtID from the OK response
			if stmt.CmdType == mysql.COM_STMT_PREPARE && resp.Type == mysql.PKT_OK && len(pkt.Payload) >= 5 {
				stmtID := binary.LittleEndian.Uint32(pkt.Payload[1:5])
				t.stmtIDMap[stmtID] = stmt.SQL
			}

			stmt.ResponseTime = pkt.Timestamp
			t.nextStmtIdx++
		}

		// Close transaction when all statements (including COMMIT) have been matched
		if t.awaitingCommitResp && t.nextStmtIdx >= len(t.currentTxn.Statements) {
			t.currentTxn.EndTime = pkt.Timestamp
			t.currentTxn.LatencyMs = float64(t.currentTxn.EndTime.Sub(t.currentTxn.StartTime)) / float64(time.Millisecond)
			t.currentTxn.PrimaryType = t.determinePrimaryType()
			t.currentTxn.Signature = computeSignature(t.currentTxn.Statements)
			t.currentTxn.StmtCount = len(t.currentTxn.Statements)
			t.currentTxn.ClientIP = t.ClientIP
			t.currentTxn.ConnectionID = t.ConnectionID
			t.currentTxn.FlowOrder = t.txnCounter
			t.transactions = append(t.transactions, t.currentTxn)
			t.currentTxn = nil
			t.inExplicitTxn = false
			t.awaitingCommitResp = false
			return
		}

		return
	}

	// --- Autocommit transaction: complete on first server response ---
	if t.currentTxn != nil && !t.inExplicitTxn {
		// Set response time on the single statement
		if len(t.currentTxn.Statements) > 0 {
			t.currentTxn.Statements[0].ResponseTime = pkt.Timestamp
		}
		t.currentTxn.EndTime = pkt.Timestamp
		t.currentTxn.LatencyMs = float64(t.currentTxn.EndTime.Sub(t.currentTxn.StartTime)) / float64(time.Millisecond)
		t.currentTxn.PrimaryType = t.determinePrimaryType()
		t.currentTxn.Signature = computeSignature(t.currentTxn.Statements)
		t.currentTxn.StmtCount = len(t.currentTxn.Statements)
		t.currentTxn.ClientIP = t.ClientIP
		t.currentTxn.ConnectionID = t.ConnectionID
		t.currentTxn.FlowOrder = t.txnCounter
		t.transactions = append(t.transactions, t.currentTxn)
		t.currentTxn = nil
	}
}

func (t *Tracker) startAutocommitTxn(ts time.Time, query *mysql.ParsedQuery) {
	t.txnCounter++
	t.currentTxn = &Transaction{
		ID:        t.txnCounter,
		StartTime: ts,
		Mode:      TxnAutocommit,
		Statements: []Statement{
			{
				SQL:      query.SQL,
				CmdType:  query.CmdType,
				SendTime: ts,
				Tables:   mysql.ExtractTables(query.SQL),
			},
		},
	}
	t.inExplicitTxn = false
}

func (t *Tracker) closeCurrentTxn(ts time.Time) {
	if t.currentTxn == nil {
		return
	}
	t.currentTxn.EndTime = ts
	t.currentTxn.LatencyMs = float64(t.currentTxn.EndTime.Sub(t.currentTxn.StartTime)) / float64(time.Millisecond)
	t.currentTxn.PrimaryType = t.determinePrimaryType()
	t.currentTxn.StmtCount = len(t.currentTxn.Statements)
	t.currentTxn.Signature = computeSignature(t.currentTxn.Statements)
	t.currentTxn.ClientIP = t.ClientIP
	t.currentTxn.ConnectionID = t.ConnectionID
	t.currentTxn.FlowOrder = t.txnCounter
	t.transactions = append(t.transactions, t.currentTxn)
	t.currentTxn = nil
	t.inExplicitTxn = false
	t.awaitingCommitResp = false
	t.awaitingNonStmtResp = false
	t.nextStmtIdx = 0
}

func (t *Tracker) determinePrimaryType() string {
	if t.currentTxn == nil || len(t.currentTxn.Statements) == 0 {
		return "OTHER"
	}
	for _, stmt := range t.currentTxn.Statements {
		sqlType := mysql.ClassifySQL(stmt.SQL)
		switch sqlType {
		case "SELECT", "INSERT", "UPDATE", "DELETE":
			return sqlType
		}
	}
	firstStmt := t.currentTxn.Statements[0]
	return mysql.ClassifySQL(firstStmt.SQL)
}

// computeSignature builds a composite key from statements preserving order and count.
// E.g. "orders:INSERT,orders:INSERT,users:SELECT"
func computeSignature(stmts []Statement) string {
	var parts []string
	for _, s := range stmts {
		sqlType := mysql.ClassifySQL(s.SQL)
		switch sqlType {
		case "BEGIN", "COMMIT", "ROLLBACK", "SET", "PING", "QUIT":
			continue
		}
		if len(s.Tables) > 0 {
			for _, table := range s.Tables {
				parts = append(parts, table+":"+sqlType)
			}
		} else {
			parts = append(parts, "(unknown):"+sqlType)
		}
	}
	return strings.Join(parts, ",")
}

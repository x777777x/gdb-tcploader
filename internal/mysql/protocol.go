package mysql

import "strings"

// MySQL protocol constants
const (
	// Command types (client to server)
	COM_SLEEP       byte = 0x00
	COM_QUIT        byte = 0x01
	COM_INIT_DB     byte = 0x02
	COM_QUERY       byte = 0x03
	COM_FIELD_LIST  byte = 0x04
	COM_CREATE_DB   byte = 0x05
	COM_DROP_DB     byte = 0x06
	COM_REFRESH     byte = 0x07
	COM_SHUTDOWN    byte = 0x08
	COM_STATISTICS  byte = 0x09
	COM_PROCESS_INFO byte = 0x0a
	COM_CONNECT     byte = 0x0b
	COM_PROCESS_KILL byte = 0x0c
	COM_DEBUG       byte = 0x0d
	COM_PING        byte = 0x0e
	COM_CHANGE_USER byte = 0x11
	COM_STMT_PREPARE byte = 0x16
	COM_STMT_EXECUTE byte = 0x17
	COM_STMT_SEND_LONG_DATA byte = 0x18
	COM_STMT_CLOSE  byte = 0x19
	COM_STMT_RESET  byte = 0x1a
	COM_SET_OPTION  byte = 0x1b

	// Packet type indicators (server to client)
	PKT_OK   byte = 0x00
	PKT_EOF  byte = 0xfe
	PKT_ERR  byte = 0xff
)

// SQL keyword prefixes for query classification
var SQLKeywords = []string{
	"SELECT", "INSERT", "UPDATE", "DELETE",
	"REPLACE", "CREATE", "ALTER", "DROP",
	"TRUNCATE", "SHOW", "DESCRIBE", "EXPLAIN",
	"SET", "BEGIN", "START", "COMMIT", "ROLLBACK",
	"PREPARE", "EXECUTE", "DEALLOCATE",
}

func IsBeginQuery(sql string) bool {
	sql = normalizeSQL(sql)
	return sql == "begin" || sql == "start transaction"
}

func IsCommitQuery(sql string) bool {
	sql = normalizeSQL(sql)
	return sql == "commit" || sql == "rollback"
}

func ClassifySQL(sql string) string {
	sql = normalizeSQL(sql)
	if sql == "" {
		return "OTHER"
	}
	switch {
	case strings.HasPrefix(sql, "select"):
		return "SELECT"
	case strings.HasPrefix(sql, "insert"):
		return "INSERT"
	case strings.HasPrefix(sql, "update"):
		return "UPDATE"
	case strings.HasPrefix(sql, "delete"):
		return "DELETE"
	case strings.HasPrefix(sql, "replace"):
		return "REPLACE"
	case strings.HasPrefix(sql, "create"):
		return "CREATE"
	case strings.HasPrefix(sql, "alter"):
		return "ALTER"
	case strings.HasPrefix(sql, "drop"):
		return "DROP"
	case strings.HasPrefix(sql, "truncate"):
		return "TRUNCATE"
	case strings.HasPrefix(sql, "show"):
		return "SHOW"
	case strings.HasPrefix(sql, "desc") || strings.HasPrefix(sql, "describe"):
		return "DESCRIBE"
	case strings.HasPrefix(sql, "begin") || strings.HasPrefix(sql, "start transaction"):
		return "BEGIN"
	case strings.HasPrefix(sql, "commit") || strings.HasPrefix(sql, "rollback"):
		return "COMMIT"
	case strings.HasPrefix(sql, "set "):
		return "SET"
	case strings.HasPrefix(sql, "ping"):
		return "PING"
	default:
		return "OTHER"
	}
}

func normalizeSQL(sql string) string {
	if len(sql) == 0 {
		return ""
	}
	// Trim leading whitespace and convert first word to lowercase
	start := 0
	for start < len(sql) && (sql[start] == ' ' || sql[start] == '\t' || sql[start] == '\n' || sql[start] == '\r') {
		start++
	}
	if start >= len(sql) {
		return ""
	}
	// Take first word (up to space)
	end := start
	for end < len(sql) && sql[end] != ' ' && sql[end] != '\t' && sql[end] != '\n' && sql[end] != '\r' {
		c := sql[end]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		sql = sql[:end] + string(c) + sql[end+1:]
		end++
	}
	return sql[start:end]
}

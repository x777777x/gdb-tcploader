package mysql

import (
	"testing"
)

// ──────────────────────────────────────────────
// HandshakeInfo / ParseHandshake 测试
// ──────────────────────────────────────────────

// buildHandshakePayload 构造一个模拟的 MySQL 服务端 Greeting 包 payload。
// protocol_version=0x0a, server_version 长度可变, connection_id 可指定,
// capability_flags 可通过 capLow/capHigh 控制。
// 返回的 payload 长度为：22 + len(version) bytes
func buildHandshakePayload(serverVersion string, connID uint32, capLow, capHigh uint16) []byte {
	payload := []byte{0x0a} // protocol_version
	payload = append(payload, []byte(serverVersion)...)
	payload = append(payload, 0) // null terminator
	// connection_id (4 bytes LE)
	payload = append(payload, byte(connID), byte(connID>>8), byte(connID>>16), byte(connID>>24))
	// auth-plugin-data-part-1 (8 bytes)
	payload = append(payload, make([]byte, 8)...)
	// filler (1 byte)
	payload = append(payload, 0)
	// capability_flags_lower (2 bytes)
	payload = append(payload, byte(capLow), byte(capLow>>8))
	// character_set (1 byte)
	payload = append(payload, 8) // utf8_general_ci
	// status_flags (2 bytes)
	payload = append(payload, 0, 0)
	// capability_flags_upper (2 bytes)
	payload = append(payload, byte(capHigh), byte(capHigh>>8))
	return payload
}

func TestParseHandshake_Success(t *testing.T) {
	payload := buildHandshakePayload("5.7.35", 12345, 0xffff&^0x0800, 0)
	hi, ok := ParseHandshake(payload)
	if !ok {
		t.Fatal("expected handshake parse to succeed")
	}
	if hi.ConnectionID != 12345 {
		t.Errorf("expected conn_id=12345, got %d", hi.ConnectionID)
	}
	if hi.ServerVersion != "5.7.35" {
		t.Errorf("expected version 5.7.35, got %s", hi.ServerVersion)
	}
	if hi.SupportsSSL {
		t.Errorf("expected SupportsSSL=false")
	}
	if !hi.IsMySQL57Plus {
		t.Errorf("expected IsMySQL57Plus=true for 5.7.35")
	}
}

func TestParseHandshake_SSLSupport(t *testing.T) {
	payload := buildHandshakePayload("5.7.35", 1, 0x0800, 0)
	hi, ok := ParseHandshake(payload)
	if !ok {
		t.Fatal("expected handshake parse to succeed")
	}
	if !hi.SupportsSSL {
		t.Errorf("expected SupportsSSL=true when cap_flags has CLIENT_SSL")
	}
}

func TestParseHandshake_MySQL57Plus_RejectsOldVersions(t *testing.T) {
	tests := []struct {
		version string
		want57  bool
	}{
		{"5.7.35", true},
		{"5.7.0", true},
		{"8.0.32", true},
		{"8.1.0", true},
		{"9.0.0", true},
		{"5.6.50", false},
		{"5.5.62", false},
		{"5.1.73", false},
		{"4.1.22", false},
	}
	for _, tc := range tests {
		payload := buildHandshakePayload(tc.version, 0, 0, 0)
		hi, ok := ParseHandshake(payload)
		if !ok {
			t.Fatalf("ParseHandshake failed for version %s", tc.version)
		}
		if hi.IsMySQL57Plus != tc.want57 {
			t.Errorf("version %s: IsMySQL57Plus=%v, want %v", tc.version, hi.IsMySQL57Plus, tc.want57)
		}
	}
}

func TestParseHandshake_TruncatedPayload(t *testing.T) {
	// payload 过短：只有 protocol_version+部分版本号，没有 connection_id
	payload := []byte{0x0a, '5', '.', '7', 0}
	_, ok := ParseHandshake(payload)
	if ok {
		t.Errorf("expected false for truncated payload")
	}

	// 有 version 和 connID 但缺少 capability_flags_upper
	// buildHandshakePayload("5.7.35", ...) 总长 22+6=28 字节
	// cap_low 在 offset 21, cap_high 在 offset 26
	// 截断到 22 字节：cap_low 存在（21<22）但 cap_high 不存在（26>=22）
	payload = buildHandshakePayload("5.7.35", 1, 0, 0)
	payload = payload[:22]
	_, ok = ParseHandshake(payload)
	if ok {
		t.Errorf("expected false for truncated payload (missing cap_flags_upper)")
	}
}

func TestParseHandshake_InvalidProtocol(t *testing.T) {
	payload := []byte{0x09, '5', '.', '7', 0, 1, 0, 0, 0}
	_, ok := ParseHandshake(payload)
	if ok {
		t.Errorf("expected false for non-0x0a protocol")
	}
}

// ──────────────────────────────────────────────
// COM_QUERY 解析测试（5.7+ 2-byte flags）
// ──────────────────────────────────────────────

func TestParseClientPacket_COM_QUERY_57Plus(t *testing.T) {
	payload := []byte{COM_QUERY, 0x00, 0x00, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q == nil {
		t.Fatal("expected parsed query, got nil")
	}
	if q.SQL != "SELECT 1" {
		t.Errorf("expected SQL 'SELECT 1', got %q", q.SQL)
	}
	if q.CmdType != COM_QUERY {
		t.Errorf("expected CmdType COM_QUERY")
	}
}

func TestParseClientPacket_COM_QUERY_TooShort(t *testing.T) {
	payload := []byte{COM_QUERY, 0x00}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q != nil {
		t.Errorf("expected nil for <3 byte COM_QUERY, got SQL=%q", q.SQL)
	}
}

func TestParseClientPacket_COM_QUERY_FlagsPreserved(t *testing.T) {
	// 非零 flags 时仍被正确跳过
	payload := []byte{COM_QUERY, 0x01, 0x40, 'U', 'P', 'D', 'A', 'T', 'E'}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q == nil {
		t.Fatal("expected parsed query")
	}
	if q.SQL != "UPDATE" {
		t.Errorf("expected SQL 'UPDATE', got %q", q.SQL)
	}
}

func TestParseClientPacket_COM_STMT_PREPARE(t *testing.T) {
	payload := []byte{COM_STMT_PREPARE, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q == nil {
		t.Fatal("expected parsed query")
	}
	if q.SQL != "SELECT 1" {
		t.Errorf("expected SQL 'SELECT 1', got %q", q.SQL)
	}
	if q.CmdType != COM_STMT_PREPARE {
		t.Errorf("expected CmdType COM_STMT_PREPARE")
	}
}

func TestParseClientPacket_COM_STMT_EXECUTE(t *testing.T) {
	payload := []byte{COM_STMT_EXECUTE, 0x2a, 0x00, 0x00, 0x00}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q == nil {
		t.Fatal("expected parsed query")
	}
	if q.StmtID != 42 {
		t.Errorf("expected stmtID=42, got %d", q.StmtID)
	}
}

func TestParseClientPacket_EmptyPayload(t *testing.T) {
	pkt := &MySQLPacket{Payload: []byte{}}
	q := ParseClientPacket(pkt)
	if q != nil {
		t.Errorf("expected nil for empty payload")
	}
}

func TestParseClientPacket_UnknownCommand(t *testing.T) {
	command := byte(0x25)
	payload := []byte{command}
	pkt := &MySQLPacket{Payload: payload}
	q := ParseClientPacket(pkt)
	if q == nil {
		t.Fatal("expected parsed query for unknown command")
	}
	if q.CmdType != command {
		t.Errorf("expected cmd type 0x%02x, got 0x%02x", command, q.CmdType)
	}
	if q.SQL == "" {
		t.Errorf("expected non-empty SQL for unknown command")
	}
}

// ──────────────────────────────────────────────
// 服务端响应解析测试
// ──────────────────────────────────────────────

func TestParseServerResponse_OK(t *testing.T) {
	payload := []byte{PKT_OK, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00}
	pkt := &MySQLPacket{Payload: payload}
	r := ParseServerResponse(pkt)
	if r == nil {
		t.Fatal("expected parsed response")
	}
	if r.Type != PKT_OK {
		t.Errorf("expected type 0x00, got 0x%02x", r.Type)
	}
}

func TestParseServerResponse_ERR(t *testing.T) {
	payload := []byte{PKT_ERR, 0x01, 0x02, 0x03, 0x04}
	pkt := &MySQLPacket{Payload: payload}
	r := ParseServerResponse(pkt)
	if r == nil {
		t.Fatal("expected parsed response")
	}
	if r.Type != PKT_ERR {
		t.Errorf("expected type 0xff, got 0x%02x", r.Type)
	}
}

func TestParseServerResponse_ShortEOF(t *testing.T) {
	payload := []byte{PKT_EOF, 0x00, 0x00}
	pkt := &MySQLPacket{Payload: payload}
	r := ParseServerResponse(pkt)
	if r == nil {
		t.Fatal("expected parsed response")
	}
	if r.MoreData {
		t.Errorf("expected MoreData=false for short EOF")
	}
}

func TestParseServerResponse_Empty(t *testing.T) {
	pkt := &MySQLPacket{Payload: []byte{}}
	r := ParseServerResponse(pkt)
	if r != nil {
		t.Errorf("expected nil for empty payload")
	}
}

// ──────────────────────────────────────────────
// SQL 分类测试
// ──────────────────────────────────────────────

func TestClassifySQL(t *testing.T) {
	tests := []struct {
		sql  string
		want string
	}{
		{"SELECT * FROM users", "SELECT"},
		{"select * from users", "SELECT"},
		{"  SELECT 1", "SELECT"},
		{"INSERT INTO users VALUES (1)", "INSERT"},
		{"UPDATE users SET name='x'", "UPDATE"},
		{"DELETE FROM users WHERE id=1", "DELETE"},
		{"REPLACE INTO users VALUES (1)", "REPLACE"},
		{"CREATE TABLE t (id int)", "CREATE"},
		{"ALTER TABLE t ADD c int", "ALTER"},
		{"DROP TABLE t", "DROP"},
		{"TRUNCATE TABLE t", "TRUNCATE"},
		{"SHOW TABLES", "SHOW"},
		{"DESCRIBE users", "DESCRIBE"},
		{"DESC users", "DESCRIBE"},
		{"BEGIN", "BEGIN"},
		{"start transaction", "BEGIN"},
		{"START TRANSACTION", "BEGIN"},
		{"COMMIT", "COMMIT"},
		{"ROLLBACK", "COMMIT"},
		{"SET @a = 1", "SET"},
		{"PING", "PING"},
		{"OPTIMIZE TABLE t", "OTHER"},
		{"LOCK TABLES t WRITE", "OTHER"},
		{"UNLOCK TABLES", "OTHER"},
		{"", "OTHER"},
	}
	for _, tc := range tests {
		got := ClassifySQL(tc.sql)
		if got != tc.want {
			t.Errorf("ClassifySQL(%q) = %q, want %q", tc.sql, got, tc.want)
		}
	}
}

func TestIsBeginQuery(t *testing.T) {
	if !IsBeginQuery("BEGIN") {
		t.Error("expected IsBeginQuery('BEGIN')=true")
	}
	if !IsBeginQuery("start transaction") {
		t.Error("expected IsBeginQuery('start transaction')=true")
	}
	if !IsBeginQuery("START TRANSACTION") {
		t.Error("expected IsBeginQuery('START TRANSACTION')=true")
	}
	if IsBeginQuery("SELECT 1") {
		t.Error("expected IsBeginQuery('SELECT 1')=false")
	}
	if IsBeginQuery("SHOW TABLES") {
		t.Error("expected IsBeginQuery('SHOW TABLES')=false")
	}
}

func TestIsCommitQuery(t *testing.T) {
	if !IsCommitQuery("COMMIT") {
		t.Error("expected IsCommitQuery('COMMIT')=true")
	}
	if !IsCommitQuery("ROLLBACK") {
		t.Error("expected IsCommitQuery('ROLLBACK')=true")
	}
	if IsCommitQuery("SELECT 1") {
		t.Error("expected IsCommitQuery('SELECT 1')=false")
	}
}

// ──────────────────────────────────────────────
// 版本解析测试
// ──────────────────────────────────────────────

func TestParseMySQLVersion(t *testing.T) {
	tests := []struct {
		input   string
		wantMaj int
		wantMin int
		wantOK  bool
	}{
		{"5.7.35", 5, 7, true},
		{"5.7.35-log", 5, 7, true},
		{"8.0.32", 8, 0, true},
		{"8.0.32-community", 8, 0, true},
		{"5.6.50", 5, 6, true},
		{"10.11.3-MariaDB", 10, 11, true},
		{"", 0, 0, false},
		{"invalid", 0, 0, false},
		{"5", 0, 0, false},
		{"5.invalid", 0, 0, false},
		{"5.7", 5, 7, false}, // no patch version
	}
	for _, tc := range tests {
		maj, min, ok := ParseMySQLVersion(tc.input)
		if ok != tc.wantOK {
			t.Errorf("ParseMySQLVersion(%q) ok=%v, want %v", tc.input, ok, tc.wantOK)
			continue
		}
		if ok && (maj != tc.wantMaj || min != tc.wantMin) {
			t.Errorf("ParseMySQLVersion(%q) = (%d,%d), want (%d,%d)",
				tc.input, maj, min, tc.wantMaj, tc.wantMin)
		}
	}
}

func TestIsMySQL57Plus(t *testing.T) {
	tests := []struct {
		v    string
		want bool
	}{
		{"5.7.0", true},
		{"5.7.1", true},
		{"5.7.35", true},
		{"8.0.32", true},
		{"8.1.0", true},
		{"5.6.35", false},
		{"5.5.62", false},
		{"4.1.22", false},
		{"", false},
		{"invalid", false},
		{"5.7", false}, // no patch, parse fails
	}
	for _, tc := range tests {
		got := IsMySQL57Plus(tc.v)
		if got != tc.want {
			t.Errorf("IsMySQL57Plus(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestTruncateSQL(t *testing.T) {
	if s := TruncateSQL("short", 100); s != "short" {
		t.Errorf("expected 'short', got %q", s)
	}
	if s := TruncateSQL("exactly20chars!!", 20); s != "exactly20chars!!" {
		t.Errorf("expected 'exactly20chars!!', got %q", s)
	}

	long := "SELECT a, b, c, d, e, f, g, h, i, j FROM users WHERE x = 1 ORDER BY y"
	trunc := TruncateSQL(long, 20)
	if len(trunc) > 24 {
		t.Errorf("truncation too long: %q (%d)", trunc, len(trunc))
	}

	// 没有好的截断点（都在前半段）
	noBreak := "aaaaaaaaaaaaaaaaaaaaXbbbbbbbbbb"
	trunc = TruncateSQL(noBreak, 20)
	if trunc != "aaaaaaaaaaaaaaaaaaaa..." {
		t.Errorf("unexpected truncation without break point: %q", trunc)
	}
}

func TestNormalizeSQL(t *testing.T) {
	if s := normalizeSQL("SELECT * FROM users"); s != "select" {
		t.Errorf("expected 'select', got %q", s)
	}
	if s := normalizeSQL(""); s != "" {
		t.Errorf("expected empty, got %q", s)
	}
	if s := normalizeSQL("   \t\n  INSERT INTO t"); s != "insert" {
		t.Errorf("expected 'insert', got %q", s)
	}
	if s := normalizeSQL("  "); s != "" {
		t.Errorf("expected empty for whitespace-only, got %q", s)
	}
	if s := normalizeSQL("START TRANSACTION"); s != "start" {
		t.Errorf("expected 'start', got %q", s)
	}
	if s := normalizeSQL("SET @a = 1"); s != "set" {
		t.Errorf("expected 'set', got %q", s)
	}
}
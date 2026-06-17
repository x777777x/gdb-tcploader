package analyzer

import (
	"encoding/binary"
	"testing"
	"time"

	"gdb-tcploader/internal/mysql"
)

// ──────────────────────────────────────────────
// 辅助函数：构建 MySQL 协议包（含 4 字节头）
// ──────────────────────────────────────────────

func ts(ms int) time.Time {
	return time.Date(2026, 6, 1, 10, 0, 0, ms*int(time.Millisecond), time.UTC)
}

// buildMySQLPacket 构建一个完整的 MySQL 协议包：
// [3-byte payload_len LE] [1-byte seq_id] [payload]
func buildMySQLPacket(seqID byte, payload []byte) []byte {
	header := make([]byte, 4)
	binary.LittleEndian.PutUint32(header, uint32(len(payload)))
	header[3] = seqID
	result := make([]byte, 0, 4+len(payload))
	result = append(result, header...)
	result = append(result, payload...)
	return result
}

// clientPacket 构建一个客户端 MySQL 包 TaggedPacket（含 4 字节头）。
// cmd: 命令字节, sql: SQL 文本。
func clientPacket(relMs int, cmd byte, sql string) TaggedPacket {
	payload := []byte{cmd}
	if cmd == mysql.COM_QUERY {
		// MySQL 5.7+: 命令字节后跟 2-byte flags
		payload = append(payload, 0x00, 0x00)
	}
	payload = append(payload, []byte(sql)...)
	return TaggedPacket{
		Data: buildMySQLPacket(0, payload),
		Ts:   ts(relMs),
		Dir:  mysql.ClientToServer,
	}
}

// clientExecute 构建一个 COM_STMT_EXECUTE 包（含 stmtID）。
func clientExecute(relMs int, stmtID uint32) TaggedPacket {
	payload := make([]byte, 5)
	payload[0] = mysql.COM_STMT_EXECUTE
	binary.LittleEndian.PutUint32(payload[1:5], stmtID)
	return TaggedPacket{
		Data: buildMySQLPacket(0, payload),
		Ts:   ts(relMs),
		Dir:  mysql.ClientToServer,
	}
}

// serverOK 构建一个服务端 OK 响应 TaggedPacket（含 4 字节头）。
// OK 包：首字节 0x00, 后跟 affected_rows, last_insert_id, status_flags, warnings 等
func serverOK(relMs int) TaggedPacket {
	// 最小 OK 包：首字节 0x00 + 长度编码的 affected_rows(1byte) + last_insert_id(1byte)
	// + 2byte status_flags + 2byte warnings
	payload := []byte{mysql.PKT_OK, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	return TaggedPacket{
		Data: buildMySQLPacket(0, payload),
		Ts:   ts(relMs),
		Dir:  mysql.ServerToClient,
	}
}

// serverResultSet 构建一个模拟的结果集中间包（非终止响应）。
func serverResultSet(relMs int) TaggedPacket {
	// 列定义包：首字节 0x03（字段类型为 VAR_STRING 的示例）
	payload := []byte{0x03, 0x64, 0x65, 0x66, 0x00}
	return TaggedPacket{
		Data: buildMySQLPacket(1, payload),
		Ts:   ts(relMs),
		Dir:  mysql.ServerToClient,
	}
}

// prepareOK 构建一个 COM_STMT_PREPARE OK 响应包，含 stmtID。
func prepareOK(relMs int, stmtID uint32) TaggedPacket {
	payload := make([]byte, 12)
	payload[0] = 0x00 // OK marker
	// statement_id (4 bytes) at offset 1
	binary.LittleEndian.PutUint32(payload[1:5], stmtID)
	// column_count (2 bytes) at offset 5
	payload[5] = 0x00
	// param_count (2 bytes) at offset 7
	payload[7] = 0x00
	// reserved (1 byte)
	// warning_count (2 bytes)
	return TaggedPacket{
		Data: buildMySQLPacket(0, payload),
		Ts:   ts(relMs),
		Dir:  mysql.ServerToClient,
	}
}

func txnCount(txns []*Transaction) int {
	return len(txns)
}

// ──────────────────────────────────────────────
// Autocommit 事务测试
// ──────────────────────────────────────────────

func TestAutocommit_SingleSelect(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(5),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	if txn.Mode != TxnAutocommit {
		t.Errorf("expected autocommit mode, got %s", txn.Mode)
	}
	if txn.LatencyMs != 5.0 {
		t.Errorf("expected latency 5.0ms, got %.2f", txn.LatencyMs)
	}
	if txn.StmtCount != 1 {
		t.Errorf("expected 1 statement, got %d", txn.StmtCount)
	}
	if txn.ClientIP != "10.0.1.1" {
		t.Errorf("expected clientIP 10.0.1.1, got %s", txn.ClientIP)
	}
}

func TestAutocommit_MultipleQueries(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(5),
		clientPacket(10, mysql.COM_QUERY, "SELECT 2"),
		serverOK(15),
		clientPacket(20, mysql.COM_QUERY, "SELECT 3"),
		serverOK(25),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 3 {
		t.Fatalf("expected 3 transactions, got %d", txnCount(txns))
	}
	if txns[0].LatencyMs != 5.0 {
		t.Errorf("txn0 latency: %.2f", txns[0].LatencyMs)
	}
	if txns[1].LatencyMs != 5.0 {
		t.Errorf("txn1 latency: %.2f", txns[1].LatencyMs)
	}
	if txns[2].LatencyMs != 5.0 {
		t.Errorf("txn2 latency: %.2f", txns[2].LatencyMs)
	}
}

func TestAutocommit_MixedTypes(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "INSERT INTO users VALUES (1)"),
		serverOK(5),
		clientPacket(10, mysql.COM_QUERY, "UPDATE users SET name='x'"),
		serverOK(15),
		clientPacket(20, mysql.COM_QUERY, "DELETE FROM users WHERE id=1"),
		serverOK(25),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 3 {
		t.Fatalf("expected 3 transactions, got %d", txnCount(txns))
	}
	if txns[0].PrimaryType != "INSERT" {
		t.Errorf("txn0 type: %s", txns[0].PrimaryType)
	}
	if txns[1].PrimaryType != "UPDATE" {
		t.Errorf("txn1 type: %s", txns[1].PrimaryType)
	}
	if txns[2].PrimaryType != "DELETE" {
		t.Errorf("txn2 type: %s", txns[2].PrimaryType)
	}
}

// ──────────────────────────────────────────────
// 显式事务测试
// ──────────────────────────────────────────────

func TestExplicitTxn_BeginCommit(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_QUERY, "UPDATE users SET name='x'"),
		serverOK(20),
		clientPacket(30, mysql.COM_QUERY, "INSERT INTO log VALUES (1)"),
		serverOK(40),
		clientPacket(50, mysql.COM_QUERY, "COMMIT"),
		serverOK(60),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	if txn.Mode != TxnExplicit {
		t.Errorf("expected explicit mode, got %s", txn.Mode)
	}
	// 延迟 = COMMIT 响应时间 - BEGIN 发送时间 = 60 - 0 = 60ms
	if txn.LatencyMs != 60.0 {
		t.Errorf("expected latency 60.0ms (from BEGIN to COMMIT response), got %.2f", txn.LatencyMs)
	}
	if txn.StmtCount != 4 { // BEGIN, UPDATE, INSERT, COMMIT
		t.Errorf("expected 4 statements, got %d", txn.StmtCount)
	}
}

func TestExplicitTxn_Rollback(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_QUERY, "DELETE FROM users"),
		serverOK(20),
		clientPacket(30, mysql.COM_QUERY, "ROLLBACK"),
		serverOK(40),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	if txn.LatencyMs != 40.0 {
		t.Errorf("expected latency 40.0ms, got %.2f", txn.LatencyMs)
	}
}

func TestExplicitTxn_AutocommitInterleaved(t *testing.T) {
	// 显式事务 + 前后 autocommit
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(5),
		clientPacket(10, mysql.COM_QUERY, "BEGIN"),
		serverOK(11),
		clientPacket(20, mysql.COM_QUERY, "UPDATE users SET name='x'"),
		serverOK(30),
		clientPacket(40, mysql.COM_QUERY, "COMMIT"),
		serverOK(50),
		clientPacket(60, mysql.COM_QUERY, "SELECT 2"),
		serverOK(65),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 3 {
		t.Fatalf("expected 3 transactions, got %d", txnCount(txns))
	}
	if txns[0].Mode != TxnAutocommit {
		t.Errorf("txn0 expected autocommit, got %s", txns[0].Mode)
	}
	if txns[1].Mode != TxnExplicit {
		t.Errorf("txn1 expected explicit, got %s", txns[1].Mode)
	}
	if txns[2].Mode != TxnAutocommit {
		t.Errorf("txn2 expected autocommit, got %s", txns[2].Mode)
	}
}

// ──────────────────────────────────────────────
// Prepared Statements 测试
// ──────────────────────────────────────────────

func TestPreparedStatement_AutocommitPrepares(t *testing.T) {
	// PREPARE 和 EXECUTE 各自是一个独立的 autocommit 事务
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_STMT_PREPARE, "SELECT * FROM users WHERE id=?"),
		prepareOK(5, 42),
		clientExecute(10, 42),
		serverOK(15),
	}

	// 注意：目前 autocommit 路径不会填充 stmtIDMap（pre-existing bug），
	// 所以 EXECUTE 无法解析到预编译 SQL。此测试验证基本流程。
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 2 {
		t.Fatalf("expected 2 transactions (PREPARE + EXECUTE), got %d", txnCount(txns))
	}
	// txn0: PREPARE (1 个语句)
	if txns[0].StmtCount != 1 {
		t.Errorf("txn0: expected 1 statement (PREPARE), got %d", txns[0].StmtCount)
	}
	if txns[0].Statements[0].CmdType != mysql.COM_STMT_PREPARE {
		t.Errorf("txn0: expected COM_STMT_PREPARE")
	}
	// txn1: EXECUTE (1 个语句)
	if txns[1].StmtCount != 1 {
		t.Errorf("txn1: expected 1 statement (EXECUTE), got %d", txns[1].StmtCount)
	}
	if txns[1].Statements[0].CmdType != mysql.COM_STMT_EXECUTE {
		t.Errorf("txn1: expected COM_STMT_EXECUTE")
	}
}

func TestPreparedStatement_ExplicitTxn(t *testing.T) {
	// 在显式事务中使用 PREPARE + EXECUTE
	// 显式事务路径会填充 stmtIDMap，所以 EXECUTE 能正确解析 SQL
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_STMT_PREPARE, "SELECT * FROM users WHERE id=?"),
		prepareOK(15, 42),
		clientExecute(20, 42),
		serverOK(25),
		clientPacket(30, mysql.COM_QUERY, "COMMIT"),
		serverOK(35),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	// EXECUTE 应解析出预编译的 SQL
	if txn.Statements[2].CmdType == mysql.COM_STMT_EXECUTE && txn.Statements[2].SQL != "SELECT * FROM users WHERE id=?" {
		t.Errorf("expected EXECUTE to resolve to prepared SQL, got %q", txn.Statements[2].SQL)
	}
}

// ──────────────────────────────────────────────
// 边界场景测试
// ──────────────────────────────────────────────

func TestEmptyFlow(t *testing.T) {
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(nil)
	if txnCount(txns) != 0 {
		t.Errorf("expected 0 transactions for empty flow, got %d", txnCount(txns))
	}
}

func TestFlowWithNoCompleteTxn(t *testing.T) {
	// 只有客户端发送，没有服务端响应
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	// closeCurrentTxn 用最后一个包的时间戳关闭
	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction (closed by cleanup), got %d", txnCount(txns))
	}
	txn := txns[0]
	// 延迟 = 0，因为无响应时 EndTime 被设为 StartTime（实际是最后一个包的时间戳也是 StartTime）
	if txn.LatencyMs != 0.0 {
		t.Errorf("expected latency 0 for unresponded query, got %.2f", txn.LatencyMs)
	}
}

func TestFlowWithOnlyServerPackets(t *testing.T) {
	// 只有服务端的包，没有客户端请求
	packets := []TaggedPacket{
		serverOK(0),
		serverOK(5),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 0 {
		t.Errorf("expected 0 transactions (no client packets), got %d", txnCount(txns))
	}
}

func TestExplicitTxn_NoCommitAtEnd(t *testing.T) {
	// BEGIN 后发送 SQL 但没及时收到 COMMIT 响应就结束
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_QUERY, "UPDATE users SET name='x'"),
		serverOK(20),
		// 没有 COMMIT，流结束 → closeCurrentTxn 触发
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction (closed by cleanup), got %d", txnCount(txns))
	}
	if txns[0].Mode != TxnExplicit {
		t.Errorf("expected explicit mode")
	}
}

func TestExplicitTxn_CommitWithoutResponse(t *testing.T) {
	// 发送 COMMIT 但没收到响应就结束
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_QUERY, "UPDATE users"),
		serverOK(20),
		clientPacket(30, mysql.COM_QUERY, "COMMIT"),
		// 没有 COMMIT 响应 → closeCurrentTxn 触发
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
}

// ──────────────────────────────────────────────
// 签名计算测试
// ──────────────────────────────────────────────

func TestComputeSignature_WithTables(t *testing.T) {
	stmts := []Statement{
		{SQL: "SELECT * FROM users", Tables: []string{"users"}},
		{SQL: "INSERT INTO orders VALUES (1)", Tables: []string{"orders"}},
	}
	sig := computeSignature(stmts)
	expected := "users:SELECT,orders:INSERT"
	if sig != expected {
		t.Errorf("expected signature %q, got %q", expected, sig)
	}
}

func TestComputeSignature_SkipsBeginCommit(t *testing.T) {
	stmts := []Statement{
		{SQL: "BEGIN"},
		{SQL: "UPDATE users SET name='x'", Tables: []string{"users"}},
		{SQL: "COMMIT"},
	}
	sig := computeSignature(stmts)
	expected := "users:UPDATE"
	if sig != expected {
		t.Errorf("expected signature %q, got %q", expected, sig)
	}
}

func TestComputeSignature_Empty(t *testing.T) {
	sig := computeSignature(nil)
	if sig != "" {
		t.Errorf("expected empty signature, got %q", sig)
	}
	sig = computeSignature([]Statement{})
	if sig != "" {
		t.Errorf("expected empty signature, got %q", sig)
	}
}

func TestComputeSignature_OnlyBeginCommit(t *testing.T) {
	stmts := []Statement{
		{SQL: "BEGIN"},
		{SQL: "COMMIT"},
	}
	sig := computeSignature(stmts)
	if sig != "" {
		t.Errorf("expected empty signature (BEGIN/COMMIT filtered), got %q", sig)
	}
}

func TestComputeSignature_UnknownTable(t *testing.T) {
	stmts := []Statement{
		{SQL: "SELECT 1", Tables: []string{}},
	}
	sig := computeSignature(stmts)
	if sig != "(unknown):SELECT" {
		t.Errorf("expected '(unknown):SELECT', got %q", sig)
	}
}

func TestComputeSignature_MultipleTables(t *testing.T) {
	stmts := []Statement{
		{SQL: "SELECT u.name, o.total FROM users u JOIN orders o", Tables: []string{"users", "orders"}},
	}
	sig := computeSignature(stmts)
	expected := "users:SELECT,orders:SELECT"
	if sig != expected {
		t.Errorf("expected signature %q, got %q", expected, sig)
	}
}

// ──────────────────────────────────────────────
// 多语句响应匹配测试（含中间结果集包）
// ──────────────────────────────────────────────

func TestExplicitTxn_MultiStmtTiming(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(5, mysql.COM_QUERY, "SELECT * FROM users"),
		// 服务端返回结果集（多个包）, 最后是 OK
		serverResultSet(8),
		serverOK(10),
		clientPacket(15, mysql.COM_QUERY, "COMMIT"),
		serverOK(20),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	if txn.Statements[1].ResponseTime.IsZero() {
		t.Errorf("stmt1 (SELECT) should have ResponseTime set")
	}
	if txn.Statements[2].SQL != "COMMIT" || txn.Statements[2].ResponseTime.IsZero() {
		t.Errorf("stmt2 (COMMIT) should have ResponseTime set")
	}
}

// ──────────────────────────────────────────────
// 事务 FlowOrder 递增测试
// ──────────────────────────────────────────────

func TestFlowOrderIncrement(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(5),
		clientPacket(10, mysql.COM_QUERY, "SELECT 2"),
		serverOK(15),
		clientPacket(20, mysql.COM_QUERY, "SELECT 3"),
		serverOK(25),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 3 {
		t.Fatalf("expected 3 transactions, got %d", txnCount(txns))
	}
	if txns[0].FlowOrder != 1 {
		t.Errorf("txn0 FlowOrder: %d (expected 1)", txns[0].FlowOrder)
	}
	if txns[1].FlowOrder != 2 {
		t.Errorf("txn1 FlowOrder: %d (expected 2)", txns[1].FlowOrder)
	}
	if txns[2].FlowOrder != 3 {
		t.Errorf("txn2 FlowOrder: %d (expected 3)", txns[2].FlowOrder)
	}
}

// ──────────────────────────────────────────────
// SET/PING/QUIT 命令测试
// ──────────────────────────────────────────────

func TestSetCommand_WithinExplicitTxn(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "BEGIN"),
		serverOK(1),
		clientPacket(10, mysql.COM_QUERY, "SET @a = 1"),
		serverOK(15), // SET 的响应被 awaitingNonStmtResp 消耗
		clientPacket(20, mysql.COM_QUERY, "UPDATE users SET name='x'"),
		serverOK(30),
		clientPacket(40, mysql.COM_QUERY, "COMMIT"),
		serverOK(50),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 1 {
		t.Fatalf("expected 1 transaction, got %d", txnCount(txns))
	}
	txn := txns[0]
	// SET 不计入 stmtCount 但也不应破坏响应匹配
	// 语句：BEGIN, SET(不计入stmtCount...不对，SET 在 handleClientPacket 有单独的 case)
	// 查看代码：SET 落在 `else if sqlType == "SET"` 分支，awaitingNonStmtResp = true
	// 但 SET 仍然是 Statement 列表的一部分吗？查看 handleClientPacket
	// SET 走的是 `else if sqlType == "SET"` 分支，不会 append 到 currentTxn.Statements
	// 所以 StmtCount 应该 = 3 (BEGIN, UPDATE, COMMIT) 或 = 3 + 1(BEGIN)
	// 实际上 BEGIN 和 COMMIT 被添加为 Statement，UPDATE 也在 Statement 中
	// 所以 stmtCount = 3
	if txn.StmtCount != 3 {
		t.Errorf("expected 3 statements (BEGIN, UPDATE, COMMIT), got %d", txn.StmtCount)
	}
}

func TestPingCommand(t *testing.T) {
	packets := []TaggedPacket{
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(5),
		clientPacket(10, mysql.COM_PING, ""),
		// PING 没有响应 OK
		clientPacket(20, mysql.COM_QUERY, "SELECT 2"),
		serverOK(25),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 2 {
		t.Fatalf("expected 2 transactions (PING doesn't create one), got %d", txnCount(txns))
	}
}

// ──────────────────────────────────────────────
// 乱序包处理测试
// ──────────────────────────────────────────────

func TestOutOfOrderPackets(t *testing.T) {
	// 包按发送时间乱序，ProcessFlow 应重新排序
	packets := []TaggedPacket{
		clientPacket(10, mysql.COM_QUERY, "SELECT 2"),
		clientPacket(0, mysql.COM_QUERY, "SELECT 1"),
		serverOK(15),
		serverOK(5),
	}
	tracker := NewTracker("10.0.1.1", 100)
	txns := tracker.ProcessFlow(packets)

	if txnCount(txns) != 2 {
		t.Fatalf("expected 2 transactions, got %d", txnCount(txns))
	}
	if txns[0].LatencyMs != 5.0 {
		t.Errorf("txn0 latency: expected 5.0, got %.2f", txns[0].LatencyMs)
	}
	if txns[1].LatencyMs != 5.0 {
		t.Errorf("txn1 latency: expected 5.0, got %.2f", txns[1].LatencyMs)
	}
}
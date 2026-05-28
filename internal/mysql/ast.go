package mysql

import (
	"strings"

	"github.com/pingcap/tidb/parser"
	"github.com/pingcap/tidb/parser/ast"
	_ "github.com/pingcap/tidb/parser/test_driver"
)

// StmtInfo holds parsed SQL statement metadata
type StmtInfo struct {
	StmtType string   // SELECT, INSERT, UPDATE, DELETE, etc.
	Tables   []string // table names referenced in the statement
}

// ExtractTables extracts table names from a SQL statement using AST parsing.
// Returns deduplicated, lowercased table names in order of first occurrence.
// Falls back to keyword-based extraction if AST parsing fails.
func ExtractTables(sql string) []string {
	info := ParseSQL(sql)
	return info.Tables
}

// ParseSQL parses a SQL statement and extracts metadata
func ParseSQL(sql string) *StmtInfo {
	p := parser.New()
	stmts, _, err := p.Parse(sql, "", "")
	if err != nil || len(stmts) == 0 {
		return fallbackExtract(sql)
	}

	info := &StmtInfo{}
	seen := make(map[string]bool)

	for _, stmt := range stmts {
		if info.StmtType == "" {
			info.StmtType = stmtType(stmt)
		}
		collectTables(stmt, info.Tables, seen, &info.Tables)
	}

	// Deduplicate preserving order
	info.Tables = dedup(info.Tables)
	return info
}

func stmtType(node ast.StmtNode) string {
	switch node.(type) {
	case *ast.SelectStmt:
		return "SELECT"
	case *ast.InsertStmt:
		return "INSERT"
	case *ast.UpdateStmt:
		return "UPDATE"
	case *ast.DeleteStmt:
		return "DELETE"
	case *ast.SetStmt:
		return "SET"
	case *ast.BeginStmt:
		return "BEGIN"
	case *ast.CommitStmt:
		return "COMMIT"
	case *ast.RollbackStmt:
		return "ROLLBACK"
	case *ast.CreateDatabaseStmt, *ast.CreateTableStmt, *ast.CreateIndexStmt:
		return "CREATE"
	case *ast.DropDatabaseStmt, *ast.DropTableStmt, *ast.DropIndexStmt:
		return "DROP"
	case *ast.AlterTableStmt:
		return "ALTER"
	case *ast.TruncateTableStmt:
		return "TRUNCATE"
	case *ast.ShowStmt:
		return "SHOW"
	case *ast.ExplainStmt:
		return "EXPLAIN"
	case *ast.PrepareStmt:
		return "PREPARE"
	case *ast.ExecuteStmt:
		return "EXECUTE"
	case *ast.DeallocateStmt:
		return "DEALLOCATE"
	case *ast.AnalyzeTableStmt:
		return "ANALYZE"
	case *ast.GrantStmt:
		return "GRANT"
	case *ast.RevokeStmt:
		return "REVOKE"
	default:
		return "OTHER"
	}
}

// collectTables walks the AST and collects table names
func collectTables(node ast.Node, tables []string, seen map[string]bool, result *[]string) {
	switch n := node.(type) {
	case *ast.SelectStmt:
		if n.From != nil {
			collectJoinNode(n.From.TableRefs, seen, result)
		}
	case *ast.InsertStmt:
		if n.Table != nil {
			collectJoinNode(n.Table.TableRefs, seen, result)
		}
	case *ast.UpdateStmt:
		if n.TableRefs != nil {
			collectJoinNode(n.TableRefs.TableRefs, seen, result)
		}
	case *ast.DeleteStmt:
		if n.TableRefs != nil {
			collectJoinNode(n.TableRefs.TableRefs, seen, result)
		}
	case *ast.TruncateTableStmt:
		if n.Table != nil {
			addTable(n.Table, seen, result)
		}
	case *ast.CreateTableStmt:
		if n.Table != nil {
			addTable(n.Table, seen, result)
		}
	case *ast.DropTableStmt:
		for _, t := range n.Tables {
			addTable(t, seen, result)
		}
	case *ast.AlterTableStmt:
		if n.Table != nil {
			addTable(n.Table, seen, result)
		}
	case *ast.CreateIndexStmt:
		if n.Table != nil {
			addTable(n.Table, seen, result)
		}
	case *ast.AnalyzeTableStmt:
		for _, t := range n.TableNames {
			addTable(t, seen, result)
		}
	case *ast.ShowStmt:
		if n.Table != nil {
			addTable(n.Table, seen, result)
		}
	case *ast.PrepareStmt:
		// Prepare: PREPARE stmt FROM "SQL" — the SQL is in the variable, skip
	case *ast.ExecuteStmt:
		// Execute: EXECUTE stmt USING ... — table info is in the prepared statement, skip
	}
}

// collectTableRefs walks a TableRefs node and extracts all table names (including JOINs)
func collectTableRefs(node *ast.TableRefsClause, seen map[string]bool, result *[]string) {
	if node == nil || node.TableRefs == nil {
		return
	}
	collectJoinNode(node.TableRefs, seen, result)
}

func collectJoinNode(node ast.ResultSetNode, seen map[string]bool, result *[]string) {
	switch n := node.(type) {
	case *ast.TableSource:
		if tn, ok := n.Source.(*ast.TableName); ok {
			addTable(tn, seen, result)
		}
	case *ast.Join:
		if n.Left != nil {
			collectJoinNode(n.Left, seen, result)
		}
		if n.Right != nil {
			collectJoinNode(n.Right, seen, result)
		}
	}
}

func addTable(tn *ast.TableName, seen map[string]bool, result *[]string) {
	if tn == nil {
		return
	}
	name := normalizeTableName(tn.Schema.String(), tn.Name.String())
	if name == "" || seen[name] {
		return
	}
	seen[name] = true
	*result = append(*result, name)
}

func normalizeTableName(schema, name string) string {
	s := strings.ToLower(name)
	if s == "" {
		return ""
	}
	// Reject SQL keywords that are not table names
	switch s {
	case "select", "from", "where", "join", "on", "inner", "left", "right",
		"outer", "cross", "set", "values", "into", "group", "order", "by",
		"having", "limit", "offset", "union", "all", "as", "and", "or",
		"not", "in", "is", "null", "like", "between", "case", "when",
		"then", "else", "end", "distinct", "insert", "update", "delete",
		"create", "alter", "drop", "table", "index", "database":
		return ""
	}
	return s
}

func dedup(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// fallbackExtract provides basic table extraction when AST parsing fails
func fallbackExtract(sql string) *StmtInfo {
	sqlType := ClassifySQL(sql)
	return &StmtInfo{
		StmtType: sqlType,
		Tables:   regexExtractTables(sql, sqlType),
	}
}

// regexExtractTables is a simple fallback for table extraction using string matching
func regexExtractTables(sql, sqlType string) []string {
	upper := strings.ToUpper(strings.TrimSpace(sql))
	var tables []string
	seen := make(map[string]bool)

	add := func(raw string) {
		name := normalizeTableName("", strings.TrimSpace(raw))
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		tables = append(tables, name)
	}

	switch sqlType {
	case "UPDATE":
		// UPDATE tablename SET ...
		rest := sql[len("update"):]
		if idx := indexAfterWhitespace(rest); idx > 0 {
			add(rest[:idx])
		}
	case "INSERT":
		// INSERT INTO tablename ...
		if strings.HasPrefix(upper, "INSERT INTO") {
			rest := sql[len("INSERT INTO"):]
			if idx := indexAfterWhitespace(rest); idx > 0 {
				add(rest[:idx])
			}
		}
	case "DELETE":
		// DELETE FROM tablename ...
		if strings.HasPrefix(upper, "DELETE FROM") {
			rest := sql[len("DELETE FROM"):]
			if idx := indexAfterWhitespace(rest); idx > 0 {
				add(rest[:idx])
			}
		}
	case "SELECT":
		// SELECT ... FROM tablename ...
		if idx := strings.Index(upper, " FROM "); idx >= 0 {
			rest := sql[idx+6:]
			if end := tableEnd(rest); end > 0 {
				add(rest[:end])
			}
		}
	}

	return tables
}

func indexAfterWhitespace(s string) int {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
		i++
	}
	j := i
	for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '(' {
		j++
	}
	return j - i
}

func tableEnd(s string) int {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '`') {
		i++
	}
	if i >= len(s) {
		return 0
	}
	j := i
	for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != ',' && s[j] != '(' {
		j++
	}
	return j - i
}

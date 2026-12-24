package pii

import (
	"strings"
	"unicode"
)

// MatchInput is one audit statement checked against PII inventory.
type MatchInput struct {
	Action     string
	Statement  string
	Object     string
	ObjectType string
}

// MatchResult lists PII columns touched by a statement (best effort).
type MatchResult struct {
	Matched    bool
	Columns    []Column
	TableHints []string
}

// MatchStatement returns PII columns the statement likely accessed.
func MatchStatement(in MatchInput, inv Inventory) MatchResult {
	if !inv.Available() {
		return MatchResult{}
	}
	stmt := strings.TrimSpace(in.Statement)
	if stmt == "" {
		return MatchResult{}
	}
	if !looksLikeDataAccess(in.Action, stmt) {
		return MatchResult{}
	}

	sql := strings.ToUpper(stripSQLNoise(stmt))
	objectRel := parseRelation(in.Object)
	scopeToObject := objectRel.Table != "" && objectIsTable(in.ObjectType)
	if scopeToObject && !inventoryHasRelation(inv, objectRel) {
		// This audit row is about a non-inventoried table. Do not inherit PII
		// matches from other relations mentioned in a JOIN or subquery.
		return MatchResult{}
	}

	starRels := starExpandedTables(sql)
	copyRel := copyTargetRelation(sql)

	var matched []Column
	seenCol := map[string]struct{}{}
	tablesHit := map[string]struct{}{}

	for _, c := range inv.Columns {
		invRel := parseRelation(c.Table)
		if invRel.Table == "" {
			continue
		}
		if scopeToObject && !relationsMatch(invRel, objectRel) {
			continue
		}
		tableHit := relationReferenced(sql, invRel, inv) || (objectRel.Table != "" && relationsMatch(invRel, objectRel))
		if !tableHit {
			continue
		}
		hitKey := relationMapKey(invRel)
		tablesHit[hitKey] = struct{}{}
		allColumns := starHitsRelation(starRels, invRel) || (copyRel.Table != "" && relationsMatch(invRel, copyRel))
		if !allColumns && !identifierReferenced(sql, c.Column) {
			continue
		}
		key := hitKey + "." + strings.ToUpper(strings.TrimSpace(c.Column))
		if _, ok := seenCol[key]; ok {
			continue
		}
		seenCol[key] = struct{}{}
		matched = append(matched, c)
	}
	if len(matched) == 0 {
		return MatchResult{}
	}
	var hints []string
	for t := range tablesHit {
		hints = append(hints, t)
	}
	return MatchResult{Matched: true, Columns: matched, TableHints: hints}
}

func looksLikeDataAccess(action, stmt string) bool {
	a := strings.ToUpper(strings.TrimSpace(action))
	if strings.Contains(a, "READ") || strings.Contains(a, "SELECT") || a == "DML" {
		return true
	}
	s := strings.ToUpper(strings.TrimSpace(stmt))
	return strings.HasPrefix(s, "SELECT") ||
		strings.HasPrefix(s, "WITH") ||
		strings.HasPrefix(s, "COPY") ||
		strings.HasPrefix(s, "UPDATE") ||
		strings.Contains(s, " RETURNING ")
}

type relationRef struct {
	Schema string
	Table  string
}

func parseRelation(name string) relationRef {
	name = strings.TrimSpace(name)
	if name == "" {
		return relationRef{}
	}
	name = strings.ReplaceAll(name, `"`, "")
	parts := strings.Split(name, ".")
	for i := range parts {
		parts[i] = strings.ToUpper(strings.TrimSpace(parts[i]))
	}
	switch len(parts) {
	case 0:
		return relationRef{}
	case 1:
		return relationRef{Table: parts[0]}
	default:
		return relationRef{Schema: parts[len(parts)-2], Table: parts[len(parts)-1]}
	}
}

func relationMapKey(rel relationRef) string {
	if rel.Schema == "" {
		return rel.Table
	}
	return rel.Schema + "." + rel.Table
}

func relationsMatch(a, b relationRef) bool {
	if a.Table == "" || b.Table == "" || a.Table != b.Table {
		return false
	}
	if a.Schema != "" && b.Schema != "" {
		return a.Schema == b.Schema
	}
	return true
}

func normalizeTableKey(table string) string {
	return parseRelation(table).Table
}

func inventoryHasRelation(inv Inventory, rel relationRef) bool {
	for _, c := range inv.Columns {
		if relationsMatch(parseRelation(c.Table), rel) {
			// If the audit object is schema-qualified, require the inventory
			// schema to match. relationsMatch already enforces that when both
			// sides carry a schema.
			return true
		}
	}
	return false
}

func inventoryTableSchemaCount(inv Inventory, table string) int {
	seen := map[string]struct{}{}
	for _, c := range inv.Columns {
		rel := parseRelation(c.Table)
		if rel.Table != table {
			continue
		}
		seen[rel.Schema] = struct{}{}
	}
	return len(seen)
}

func relationReferenced(sql string, invRel relationRef, inv Inventory) bool {
	if invRel.Table == "" {
		return false
	}
	if invRel.Schema != "" && qualifiedRelationReferenced(sql, invRel) {
		return true
	}
	if !identifierReferenced(sql, invRel.Table) {
		return false
	}
	if invRel.Schema != "" && hasConflictingQualifiedTable(sql, invRel) {
		return false
	}
	if invRel.Schema != "" && inventoryTableSchemaCount(inv, invRel.Table) > 1 && !qualifiedRelationReferenced(sql, invRel) {
		return false
	}
	return true
}

func qualifiedRelationReferenced(sql string, rel relationRef) bool {
	if rel.Schema == "" || rel.Table == "" {
		return false
	}
	n := len(sql)
	for i := 0; i < n; i++ {
		if i > 0 && (isIdentChar(rune(sql[i-1])) || sql[i-1] == '"') {
			continue
		}
		schema, next, ok := readIdent(sql, i)
		if !ok || schema != rel.Schema {
			continue
		}
		j := skipSpace(sql, next)
		if j >= n || sql[j] != '.' {
			continue
		}
		table, _, ok := readIdent(sql, j+1)
		if ok && table == rel.Table {
			return true
		}
	}
	return false
}

func hasConflictingQualifiedTable(sql string, rel relationRef) bool {
	n := len(sql)
	for i := 0; i < n; i++ {
		if i > 0 && (isIdentChar(rune(sql[i-1])) || sql[i-1] == '"') {
			continue
		}
		schema, next, ok := readIdent(sql, i)
		if !ok {
			continue
		}
		j := skipSpace(sql, next)
		if j >= n || sql[j] != '.' {
			continue
		}
		table, _, ok := readIdent(sql, j+1)
		if ok && table == rel.Table && schema != rel.Schema {
			return true
		}
	}
	return false
}

func objectIsTable(objectType string) bool {
	t := strings.ToUpper(strings.TrimSpace(objectType))
	return t == "" || t == "TABLE"
}

func identifierReferenced(upperStmt, ident string) bool {
	ident = strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(ident, `"`, "")))
	if ident == "" || upperStmt == "" {
		return false
	}
	n := len(upperStmt)
	m := len(ident)
	for i := 0; i+m <= n; i++ {
		if upperStmt[i:i+m] != ident {
			continue
		}
		if i > 0 && isIdentChar(rune(upperStmt[i-1])) {
			continue
		}
		end := i + m
		if end < n && isIdentChar(rune(upperStmt[end])) {
			continue
		}
		return true
	}
	return false
}

func isIdentChar(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// stripSQLNoise removes comments and string literals so values such as
// 'users' or 'email' are not treated as accessed identifiers.
func stripSQLNoise(stmt string) string {
	var b strings.Builder
	b.Grow(len(stmt))
	i := 0
	for i < len(stmt) {
		if i+1 < len(stmt) && stmt[i] == '-' && stmt[i+1] == '-' {
			i += 2
			for i < len(stmt) && stmt[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if i+1 < len(stmt) && stmt[i] == '/' && stmt[i+1] == '*' {
			i += 2
			for i+1 < len(stmt) && (stmt[i] != '*' || stmt[i+1] != '/') {
				i++
			}
			if i+1 < len(stmt) {
				i += 2
			} else {
				i = len(stmt)
			}
			b.WriteByte(' ')
			continue
		}
		if stmt[i] == '\'' {
			i++
			for i < len(stmt) {
				if stmt[i] == '\'' {
					if i+1 < len(stmt) && stmt[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if stmt[i] == '$' {
			if tag, ok := dollarQuoteTag(stmt, i); ok {
				i += len(tag)
				if end := strings.Index(stmt[i:], tag); end >= 0 {
					i += end + len(tag)
				} else {
					i = len(stmt)
				}
				b.WriteByte(' ')
				continue
			}
		}
		if stmt[i] == '"' {
			b.WriteByte(stmt[i])
			i++
			for i < len(stmt) {
				b.WriteByte(stmt[i])
				if stmt[i] == '"' {
					if i+1 < len(stmt) && stmt[i+1] == '"' {
						b.WriteByte(stmt[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		b.WriteByte(stmt[i])
		i++
	}
	return b.String()
}

func dollarQuoteTag(stmt string, i int) (string, bool) {
	if i >= len(stmt) || stmt[i] != '$' {
		return "", false
	}
	j := i + 1
	for j < len(stmt) && (stmt[j] == '_' || unicode.IsLetter(rune(stmt[j])) || unicode.IsDigit(rune(stmt[j]))) {
		j++
	}
	if j < len(stmt) && stmt[j] == '$' {
		return stmt[i : j+1], true
	}
	return "", false
}

type fromRel struct {
	schema string
	table  string
	alias  string
}

func (r fromRel) relation() relationRef {
	return relationRef{Schema: r.schema, Table: r.table}
}

// starExpandedTables returns relations whose columns are included by SELECT *
// or qualifier.* in the same SELECT/FROM clause.
func starExpandedTables(sql string) []relationRef {
	var out []relationRef
	seen := map[string]struct{}{}
	add := func(rel relationRef) {
		key := relationMapKey(rel)
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, rel)
	}
	for i := 0; i < len(sql); i++ {
		if !keywordAt(sql, i, "SELECT") {
			continue
		}
		rels, bareStar, quals := parseSelectStar(sql, i)
		if !bareStar && len(quals) == 0 {
			continue
		}
		for _, rel := range rels {
			if bareStar {
				add(rel.relation())
				continue
			}
			for _, q := range quals {
				qualRel := parseRelation(q)
				if relationsMatch(qualRel, rel.relation()) || (rel.alias != "" && q == rel.alias) {
					add(rel.relation())
				}
			}
		}
	}
	return out
}

func starHitsRelation(starRels []relationRef, invRel relationRef) bool {
	for _, rel := range starRels {
		if relationsMatch(invRel, rel) {
			return true
		}
	}
	return false
}

func parseSelectStar(sql string, selectAt int) (rels []fromRel, bareStar bool, quals []string) {
	i := selectAt + len("SELECT")
	i = skipSpace(sql, i)
	if keywordAt(sql, i, "ALL") {
		i = skipSpace(sql, i+len("ALL"))
	} else if keywordAt(sql, i, "DISTINCT") {
		i = skipSpace(sql, i+len("DISTINCT"))
	}
	listStart := i
	fromAt := findKeywordAtDepth0(sql, i, "FROM")
	if fromAt < 0 {
		return nil, false, nil
	}
	bareStar, quals = selectListStars(sql[listStart:fromAt])
	rels = parseFromClause(sql, fromAt+len("FROM"))
	return rels, bareStar, quals
}

func selectListStars(list string) (bareStar bool, quals []string) {
	for _, item := range splitTopLevel(list, ',') {
		item = strings.TrimSpace(item)
		if item == "*" {
			bareStar = true
			continue
		}
		if strings.HasSuffix(item, ".*") {
			qual := strings.TrimSpace(strings.TrimSuffix(item, ".*"))
			qual = strings.ReplaceAll(qual, `"`, "")
			if qual != "" && !strings.Contains(qual, "(") {
				quals = append(quals, qual)
			}
		}
	}
	return bareStar, quals
}

func parseFromClause(sql string, i int) []fromRel {
	var rels []fromRel
	i = skipSpace(sql, i)
	for i < len(sql) {
		if keywordAt(sql, i, "ONLY") {
			i = skipSpace(sql, i+len("ONLY"))
		}
		if keywordAt(sql, i, "LATERAL") {
			i = skipSpace(sql, i+len("LATERAL"))
		}
		if i < len(sql) && sql[i] == '(' {
			i = skipBalanced(sql, i)
			i = skipSpace(sql, i)
			alias, next := readAlias(sql, i)
			_ = alias
			i = next
		} else {
			rel, next, ok := readQualifiedRelation(sql, i)
			if !ok {
				break
			}
			i = skipSpace(sql, next)
			alias, next := readAlias(sql, i)
			i = next
			if rel.Table != "" {
				rels = append(rels, fromRel{schema: rel.Schema, table: rel.Table, alias: alias})
			}
		}
		i = skipSpace(sql, i)
		if i < len(sql) && sql[i] == ',' {
			i = skipSpace(sql, i+1)
			continue
		}
		if joinAt, joinLen := joinKeywordAt(sql, i); joinAt {
			i = skipSpace(sql, i+joinLen)
			continue
		}
		if keywordAt(sql, i, "ON") {
			i = skipUntilJoinOrEnd(sql, i+len("ON"))
			i = skipSpace(sql, i)
			if joinAt, joinLen := joinKeywordAt(sql, i); joinAt {
				i = skipSpace(sql, i+joinLen)
				continue
			}
			break
		}
		if keywordAt(sql, i, "USING") {
			i = skipUntilJoinOrEnd(sql, i+len("USING"))
			i = skipSpace(sql, i)
			if joinAt, joinLen := joinKeywordAt(sql, i); joinAt {
				i = skipSpace(sql, i+joinLen)
				continue
			}
			break
		}
		break
	}
	return rels
}

func copyTargetRelation(sql string) relationRef {
	s := strings.TrimSpace(sql)
	if !strings.HasPrefix(s, "COPY") {
		return relationRef{}
	}
	i := skipSpace(s, len("COPY"))
	rel, _, ok := readQualifiedRelation(s, i)
	if !ok {
		return relationRef{}
	}
	return rel
}

func keywordAt(sql string, i int, kw string) bool {
	if i < 0 || i+len(kw) > len(sql) {
		return false
	}
	if sql[i:i+len(kw)] != kw {
		return false
	}
	if i > 0 && isIdentChar(rune(sql[i-1])) {
		return false
	}
	end := i + len(kw)
	if end < len(sql) && isIdentChar(rune(sql[end])) {
		return false
	}
	return true
}

func skipSpace(sql string, i int) int {
	for i < len(sql) && unicode.IsSpace(rune(sql[i])) {
		i++
	}
	return i
}

func findKeywordAtDepth0(sql string, i int, kw string) int {
	depth := 0
	for i < len(sql) {
		switch sql[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			} else {
				return -1
			}
		case '"':
			i = skipQuoted(sql, i)
			continue
		}
		if depth == 0 && keywordAt(sql, i, kw) {
			return i
		}
		i++
	}
	return -1
}

func skipQuoted(sql string, i int) int {
	if i >= len(sql) || sql[i] != '"' {
		return i + 1
	}
	i++
	for i < len(sql) {
		if sql[i] == '"' {
			if i+1 < len(sql) && sql[i+1] == '"' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

func skipBalanced(sql string, i int) int {
	if i >= len(sql) || sql[i] != '(' {
		return i
	}
	depth := 0
	for i < len(sql) {
		switch sql[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '"':
			i = skipQuoted(sql, i)
			continue
		}
		i++
	}
	return i
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '"':
			i = skipQuoted(s, i) - 1
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func readQualifiedRelation(sql string, i int) (relationRef, int, bool) {
	i = skipSpace(sql, i)
	first, next, ok := readIdent(sql, i)
	if !ok {
		return relationRef{}, i, false
	}
	parts := []string{first}
	i = next
	for {
		j := skipSpace(sql, i)
		if j < len(sql) && sql[j] == '.' {
			part, n, ok := readIdent(sql, skipSpace(sql, j+1))
			if !ok {
				break
			}
			parts = append(parts, part)
			i = n
			continue
		}
		break
	}
	switch len(parts) {
	case 1:
		return relationRef{Table: parts[0]}, i, true
	default:
		return relationRef{Schema: parts[len(parts)-2], Table: parts[len(parts)-1]}, i, true
	}
}

func readIdent(sql string, i int) (string, int, bool) {
	i = skipSpace(sql, i)
	if i >= len(sql) {
		return "", i, false
	}
	if sql[i] == '"' {
		j := skipQuoted(sql, i)
		raw := strings.ReplaceAll(sql[i:j], `"`, "")
		return raw, j, raw != ""
	}
	if !isIdentChar(rune(sql[i])) || unicode.IsDigit(rune(sql[i])) {
		return "", i, false
	}
	j := i + 1
	for j < len(sql) && isIdentChar(rune(sql[j])) {
		j++
	}
	return sql[i:j], j, true
}

func readAlias(sql string, i int) (string, int) {
	i = skipSpace(sql, i)
	if keywordAt(sql, i, "AS") {
		i = skipSpace(sql, i+len("AS"))
		alias, next, ok := readIdent(sql, i)
		if ok && !isFromStopAlias(alias) {
			return alias, next
		}
		return "", i
	}
	alias, next, ok := readIdent(sql, i)
	if !ok || isFromStopAlias(alias) {
		return "", i
	}
	return alias, next
}

func isFromStopAlias(alias string) bool {
	switch alias {
	case "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "FETCH",
		"UNION", "INTERSECT", "EXCEPT", "WINDOW", "FOR", "RETURNING",
		"JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "OUTER",
		"ON", "USING", "SET", "FROM":
		return true
	default:
		return false
	}
}

func joinKeywordAt(sql string, i int) (bool, int) {
	i0 := i
	switch {
	case keywordAt(sql, i, "JOIN"):
		return true, len("JOIN")
	case keywordAt(sql, i, "INNER"):
		i = skipSpace(sql, i+len("INNER"))
		if keywordAt(sql, i, "JOIN") {
			return true, (i + len("JOIN")) - i0
		}
	case keywordAt(sql, i, "LEFT"), keywordAt(sql, i, "RIGHT"), keywordAt(sql, i, "FULL"):
		n := len("LEFT")
		if keywordAt(sql, i, "RIGHT") {
			n = len("RIGHT")
		} else if keywordAt(sql, i, "FULL") {
			n = len("FULL")
		}
		i = skipSpace(sql, i+n)
		if keywordAt(sql, i, "OUTER") {
			i = skipSpace(sql, i+len("OUTER"))
		}
		if keywordAt(sql, i, "JOIN") {
			return true, (i + len("JOIN")) - i0
		}
	case keywordAt(sql, i, "CROSS"):
		i = skipSpace(sql, i+len("CROSS"))
		if keywordAt(sql, i, "JOIN") {
			return true, (i + len("JOIN")) - i0
		}
	}
	return false, 0
}

func skipUntilJoinOrEnd(sql string, i int) int {
	depth := 0
	for i < len(sql) {
		switch sql[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			} else {
				return i
			}
		case '"':
			i = skipQuoted(sql, i)
			continue
		}
		if depth == 0 {
			if ok, _ := joinKeywordAt(sql, i); ok {
				return i
			}
			if keywordAt(sql, i, "WHERE") || keywordAt(sql, i, "GROUP") ||
				keywordAt(sql, i, "HAVING") || keywordAt(sql, i, "ORDER") ||
				keywordAt(sql, i, "LIMIT") || keywordAt(sql, i, "UNION") {
				return i
			}
		}
		i++
	}
	return i
}

// FormatColumnsForStorage joins matched PII columns for SQLite/dashboard.
func FormatColumnsForStorage(cols []Column) string {
	if len(cols) == 0 {
		return ""
	}
	seen := map[string]struct{}{}
	var parts []string
	for _, c := range cols {
		key := c.Table + "." + c.Column
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		parts = append(parts, key)
	}
	return strings.Join(parts, ", ")
}

// PrimaryObject returns the best object/table string for dashboard Object column.
func PrimaryObject(existingObject string, result MatchResult) string {
	if o := strings.TrimSpace(existingObject); o != "" {
		return o
	}
	if len(result.TableHints) > 0 {
		return result.TableHints[0]
	}
	if len(result.Columns) > 0 {
		return result.Columns[0].Table
	}
	return ""
}

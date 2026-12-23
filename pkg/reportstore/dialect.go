package reportstore

import (
	"database/sql"
	"reflect"
	"strconv"
	"strings"
)

func isPostgresDB(db *sql.DB) bool {
	if db == nil {
		return false
	}
	t := reflect.TypeOf(db.Driver())
	if t == nil {
		return false
	}
	s := strings.ToLower(t.String())
	return strings.Contains(s, "pq") || strings.Contains(s, "pgx") || strings.Contains(s, "postgres")
}

// rebindQuery converts SQLite `?` placeholders to PostgreSQL `$1, $2, ...`
// when db uses a PostgreSQL driver. For SQLite it returns query unchanged.
func rebindQuery(db *sql.DB, query string) string {
	if !isPostgresDB(db) {
		return query
	}
	return rebindDollar(query)
}

func rebindDollar(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 16)
	n := 1
	inSingle := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if ch == '?' && !inSingle {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			n++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

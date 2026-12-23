package sync

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

const (
	superuserSQL = `
		SELECT rolname FROM pg_roles WHERE rolsuper = true
	`
	roleMembershipSQL = `
		SELECT m.rolname AS member, r.rolname AS role_name
		FROM pg_auth_members am
		JOIN pg_roles m ON am.member = m.oid
		JOIN pg_roles r ON am.roleid = r.oid
	`
)

// LoadPrivilegedContext queries pg_roles and pg_auth_members for classification.
func LoadPrivilegedContext(ctx context.Context, db *sql.DB, configuredUsers, configuredRoles []string) (analyze.PrivilegedContext, error) {
	out := analyze.PrivilegedContext{}
	if db == nil {
		return out, fmt.Errorf("database is required")
	}

	rows, err := db.QueryContext(ctx, superuserSQL)
	if err != nil {
		return out, fmt.Errorf("query superusers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var superusers []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return out, err
		}
		superusers = append(superusers, name)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}

	membership := map[string][]string{}
	memRows, err := db.QueryContext(ctx, roleMembershipSQL)
	if err != nil {
		return out, fmt.Errorf("query role membership: %w", err)
	}
	defer func() { _ = memRows.Close() }()
	for memRows.Next() {
		var member, role string
		if err := memRows.Scan(&member, &role); err != nil {
			return out, err
		}
		member = strings.TrimSpace(member)
		role = strings.TrimSpace(role)
		if member == "" || role == "" {
			continue
		}
		membership[member] = append(membership[member], role)
	}
	if err := memRows.Err(); err != nil {
		return out, err
	}

	out = analyze.PrivilegedContext{
		SuperuserUsers:     analyze.BuildSuperuserSet(superusers),
		ConfiguredUsers:    configuredUsers,
		ConfiguredRoles:    configuredRoles,
		UserRoleMembership: membership,
	}
	return out, nil
}

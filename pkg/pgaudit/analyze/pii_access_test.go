package analyze

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/pii"
)

func TestApplyPiiAccessMarksReadOnInventoryColumn(t *testing.T) {
	ev := &pgaudit.PgauditEvent{
		Action:    "READ",
		Statement: `SELECT email FROM public.customers`,
	}
	inv := pii.Inventory{Columns: []pii.Column{{Table: "public.customers", Column: "email"}}}
	ApplyPiiAccess(ev, inv)
	if !ev.IsPiiAccess || ev.PiiColumns == "" {
		t.Fatalf("event=%+v", ev)
	}
	if !ShouldPersist(*ev) {
		t.Fatal("PII access must be persisted even when not privileged/role/schema")
	}
	if IsReportable(*ev) {
		t.Fatal("PII-only SELECT must not count as classic reportable")
	}
}

func TestApplyPiiAccessNoOpWithoutInventory(t *testing.T) {
	ev := &pgaudit.PgauditEvent{Statement: `SELECT ssn FROM people`}
	ApplyPiiAccess(ev, pii.Inventory{})
	if ev.IsPiiAccess {
		t.Fatal("empty inventory must not mark PII")
	}
}

func TestApplyPiiAccessIgnoresNonPiiObjectOnJoin(t *testing.T) {
	inv := pii.Inventory{Columns: []pii.Column{{Table: "public.users", Column: "email"}}}
	ev := &pgaudit.PgauditEvent{
		Action:     "SELECT",
		ObjectType: "TABLE",
		Object:     "public.orders",
		Statement:  `SELECT o.id, u.email FROM public.orders o JOIN public.users u ON u.id = o.user_id`,
	}
	ApplyPiiAccess(ev, inv)
	if ev.IsPiiAccess {
		t.Fatalf("orders audit row must not be marked PII: %+v", ev)
	}
}

func TestApplyPiiAccessDoesNotCrossSchemas(t *testing.T) {
	inv := pii.Inventory{Columns: []pii.Column{{
		Table:  `"sales"."customers"`,
		Column: "email",
	}}}
	piiEv := &pgaudit.PgauditEvent{
		Action:     "SELECT",
		ObjectType: "TABLE",
		Object:     "sales.customers",
		Statement:  `SELECT email FROM sales.customers WHERE id = 1`,
	}
	ApplyPiiAccess(piiEv, inv)
	if !piiEv.IsPiiAccess {
		t.Fatalf("sales.customers email should be PII: %+v", piiEv)
	}

	other := &pgaudit.PgauditEvent{
		Action:     "SELECT",
		ObjectType: "TABLE",
		Object:     "staging.customers",
		Statement:  `SELECT email FROM staging.customers WHERE id = 1`,
	}
	ApplyPiiAccess(other, inv)
	if other.IsPiiAccess {
		t.Fatalf("staging.customers must not inherit sales PII inventory: %+v", other)
	}
}

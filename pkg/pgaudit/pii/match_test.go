package pii

import "testing"

func TestMatchStatementSelectColumn(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Action:    "read",
		Statement: `SELECT email, name FROM public.users WHERE id = 1`,
	}, inv)
	if !res.Matched || len(res.Columns) != 1 || res.Columns[0].Column != "email" {
		t.Fatalf("match=%+v", res)
	}
}

func TestMatchStatementSelectStar(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "customers", Column: "phone"}}}
	res := MatchStatement(MatchInput{
		Statement: `SELECT * FROM customers`,
	}, inv)
	if !res.Matched || len(res.Columns) != 1 {
		t.Fatalf("match=%+v", res)
	}
}

func TestMatchStatementSkipsDDL(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Action:    "create table",
		Statement: `CREATE TABLE users (email text)`,
	}, inv)
	if res.Matched {
		t.Fatal("DDL should not match PII access")
	}
}

func TestMatchStatementQuotedInventoryNames(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: `"public"."users"`, Column: "email"}}}
	res := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     `"public"."users"`,
		ObjectType: "TABLE",
		Statement:  `SELECT "email" FROM "public"."users"`,
	}, inv)
	if !res.Matched || len(res.Columns) != 1 {
		t.Fatalf("match=%+v", res)
	}
}

func TestMatchStatementDoesNotFlagNonPiiQueries(t *testing.T) {
	inv := Inventory{Columns: []Column{
		{Table: `"public"."product_transactions"`, Column: "email"},
		{Table: `"public"."transactions"`, Column: "email"},
		{Table: `"public"."users"`, Column: "email"},
		{Table: `"public"."users"`, Column: "username"},
		{Table: `"public"."billing"`, Column: "city"},
		{Table: `"public"."billing"`, Column: "country"},
	}}

	cases := []MatchInput{
		{Action: "SELECT", Object: "public.users", ObjectType: "TABLE", Statement: `SELECT id FROM public.users WHERE id = 1`},
		{Action: "SELECT", Object: "public.users", ObjectType: "TABLE", Statement: `SELECT COUNT(*) FROM public.users`},
		{Action: "SELECT", Object: "public.product_transactions", ObjectType: "TABLE", Statement: `SELECT id, amount FROM public.product_transactions`},
		{Action: "SELECT", Object: "public.billing_history", ObjectType: "TABLE", Statement: `SELECT city FROM public.billing_history`},
		{Action: "SELECT", Object: "public.user_sessions", ObjectType: "TABLE", Statement: `SELECT email FROM public.user_sessions`},
		{Action: "SELECT", Object: "public.orders", ObjectType: "TABLE", Statement: `SELECT * FROM public.orders`},
		{Action: "SELECT", Object: "public.orders", ObjectType: "TABLE", Statement: `SELECT o.id, u.email FROM public.orders o JOIN public.users u ON u.id = o.user_id`},
		{Action: "SELECT", Object: "information_schema.columns", ObjectType: "TABLE", Statement: `SELECT column_name FROM information_schema.columns WHERE table_name = 'users'`},
		{Action: "SELECT", Object: "pg_attribute", ObjectType: "TABLE", Statement: `SELECT attname FROM pg_attribute WHERE attrelid = 'users'::regclass AND attname = 'email'`},
		{Action: "SELECT", Object: "public.users", ObjectType: "TABLE", Statement: `SELECT id FROM public.users WHERE status = 'email'`},
		{Action: "UPDATE", Object: "public.users", ObjectType: "TABLE", Statement: `UPDATE public.users SET last_login = now() WHERE id = 1`},
		{Action: "SELECT", Statement: `SELECT id, total FROM public.orders`},
		{Action: "SELECT", Statement: `SELECT * FROM public.orders WHERE user_id IN (SELECT id FROM public.users)`},
		{Action: "SELECT", Object: "public.users", ObjectType: "TABLE", Statement: `SELECT * FROM public.orders WHERE user_id IN (SELECT id FROM public.users)`},
		{Action: "SELECT", Statement: `SELECT o.* FROM public.orders o JOIN public.users u ON u.id = o.user_id`},
		{Action: "SELECT", Object: "public.users", ObjectType: "TABLE", Statement: `SELECT id FROM public.users -- email`},
		{Action: "SELECT", Statement: `SELECT id FROM public.orders WHERE note = $$email users$$`},
	}
	for _, in := range cases {
		res := MatchStatement(in, inv)
		if res.Matched {
			t.Errorf("non-PII query flagged: object=%q stmt=%q cols=%+v", in.Object, in.Statement, res.Columns)
		}
	}
}

func TestMatchStatementProductTransactionsDoesNotMatchTransactions(t *testing.T) {
	inv := Inventory{Columns: []Column{
		{Table: "public.product_transactions", Column: "email"},
		{Table: "public.transactions", Column: "email"},
	}}
	res := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     "public.product_transactions",
		ObjectType: "TABLE",
		Statement:  `SELECT email FROM public.product_transactions`,
	}, inv)
	if !res.Matched || len(res.Columns) != 1 || normalizeTableKey(res.Columns[0].Table) != "PRODUCT_TRANSACTIONS" {
		t.Fatalf("match=%+v", res)
	}
}

func TestMatchStatementJoinPiiTableStillMatches(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     "public.users",
		ObjectType: "TABLE",
		Statement:  `SELECT o.id, u.email FROM public.orders o JOIN public.users u ON u.id = o.user_id`,
	}, inv)
	if !res.Matched || len(res.Columns) != 1 {
		t.Fatalf("match=%+v", res)
	}
}

func TestMatchStatementSelectStarJoin(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Statement: `SELECT * FROM public.orders JOIN public.users ON public.users.id = public.orders.user_id`,
	}, inv)
	if !res.Matched {
		t.Fatalf("SELECT * join should match PII table, got %+v", res)
	}
}

func TestMatchStatementSelectStarAlias(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Statement: `SELECT u.* FROM public.orders o JOIN public.users u ON u.id = o.user_id`,
	}, inv)
	if !res.Matched {
		t.Fatalf("alias.* on PII table should match, got %+v", res)
	}
}

func TestMatchStatementCopyTable(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Action:     "COPY",
		Object:     "public.users",
		ObjectType: "TABLE",
		Statement:  `COPY public.users TO STDOUT`,
	}, inv)
	if !res.Matched {
		t.Fatalf("COPY of PII table should match, got %+v", res)
	}
}

func TestMatchStatementWithSelect(t *testing.T) {
	inv := Inventory{Columns: []Column{{Table: "public.users", Column: "email"}}}
	res := MatchStatement(MatchInput{
		Statement: `WITH src AS (SELECT id FROM public.orders) SELECT email FROM public.users`,
	}, inv)
	if !res.Matched {
		t.Fatalf("WITH/SELECT of PII column should match, got %+v", res)
	}
}

func TestMatchStatementSameTableNameDifferentSchema(t *testing.T) {
	inv := Inventory{Columns: []Column{{
		Table:  `"pga_retest_pii"."contact_records"`,
		Column: "email",
	}}}

	pii := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     "pga_retest_pii.contact_records",
		ObjectType: "TABLE",
		Statement:  `SELECT email FROM pga_retest_pii.contact_records WHERE contact_id = 1`,
	}, inv)
	if !pii.Matched || len(pii.Columns) != 1 {
		t.Fatalf("pii schema query should match, got %+v", pii)
	}

	nonpii := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     "pga_retest_nonpii.contact_records",
		ObjectType: "TABLE",
		Statement:  `SELECT email FROM pga_retest_nonpii.contact_records WHERE contact_id = 1`,
	}, inv)
	if nonpii.Matched {
		t.Fatalf("non-pii schema query must not match pii inventory, got %+v", nonpii)
	}

	nonpiiStar := MatchStatement(MatchInput{
		Action:     "SELECT",
		Object:     "pga_retest_nonpii.contact_records",
		ObjectType: "TABLE",
		Statement:  `SELECT * FROM pga_retest_nonpii.contact_records`,
	}, inv)
	if nonpiiStar.Matched {
		t.Fatalf("SELECT * on non-pii schema must not match, got %+v", nonpiiStar)
	}

	nonpiiNoObject := MatchStatement(MatchInput{
		Action:    "SELECT",
		Statement: `SELECT email FROM pga_retest_nonpii.contact_records WHERE contact_id = 1`,
	}, inv)
	if nonpiiNoObject.Matched {
		t.Fatalf("schema-qualified non-pii query must not match without object, got %+v", nonpiiNoObject)
	}
}

func TestMatchStatementSchemaCollisionIsGeneric(t *testing.T) {
	inv := Inventory{Columns: []Column{
		{Table: `"hr"."employees"`, Column: "phone"},
		{Table: `"finance"."accounts"`, Column: "iban"},
	}}

	cases := []struct {
		name    string
		in      MatchInput
		wantPII bool
	}{
		{
			name: "hr employees phone is pii",
			in: MatchInput{
				Action: "SELECT", Object: "hr.employees", ObjectType: "TABLE",
				Statement: `SELECT phone FROM hr.employees WHERE id = 7`,
			},
			wantPII: true,
		},
		{
			name: "archive employees phone is not hr pii",
			in: MatchInput{
				Action: "SELECT", Object: "archive.employees", ObjectType: "TABLE",
				Statement: `SELECT phone FROM archive.employees WHERE id = 7`,
			},
			wantPII: false,
		},
		{
			name: "quoted archive employees",
			in: MatchInput{
				Action: "SELECT", Object: `"archive"."employees"`, ObjectType: "TABLE",
				Statement: `SELECT "phone" FROM "archive"."employees"`,
			},
			wantPII: false,
		},
		{
			name: "finance accounts iban is pii",
			in: MatchInput{
				Action: "SELECT", Object: "finance.accounts", ObjectType: "TABLE",
				Statement: `SELECT iban FROM finance.accounts`,
			},
			wantPII: true,
		},
		{
			name: "ops accounts iban is not finance pii",
			in: MatchInput{
				Action: "SELECT", Object: "ops.accounts", ObjectType: "TABLE",
				Statement: `SELECT iban FROM ops.accounts`,
			},
			wantPII: false,
		},
		{
			name: "star on archive employees",
			in: MatchInput{
				Action: "SELECT", Object: "archive.employees", ObjectType: "TABLE",
				Statement: `SELECT * FROM archive.employees`,
			},
			wantPII: false,
		},
	}
	for _, tc := range cases {
		res := MatchStatement(tc.in, inv)
		if res.Matched != tc.wantPII {
			t.Errorf("%s: matched=%v want %v cols=%+v", tc.name, res.Matched, tc.wantPII, res.Columns)
		}
	}
}

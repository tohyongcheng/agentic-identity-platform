package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// FakeQuerier is an in-memory RowQuerier for tests. It records every
// statement (query + args) and answers from tables held in memory,
// keyed by table name. It is NOT a Postgres — it does not parse SQL
// beyond the table name in the FROM/INTO clause and the WHERE
// tenant_id / id filters the store code emits. Its job is to verify
// statement text, argument binding, tenant scoping and row mapping
// without a live Postgres. A live-Postgres conformance test is in
// postgres_conformance_test.go (skipped without DATABASE_URL).
type FakeQuerier struct {
	mu       sync.Mutex
	ExecLog  []string // "query | arg1,arg2"
	QueryLog []string
	// Tables: table name -> id -> row.
	Tables map[string]map[string]map[string]any
	// FailNext makes the next Exec/Query return this error (fault injection).
	FailNext error
}

func NewFakeQuerier() *FakeQuerier {
	return &FakeQuerier{Tables: map[string]map[string]map[string]any{}}
}

func (f *FakeQuerier) log(dst *[]string, query string, args []any) {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = fmt.Sprint(a)
	}
	*dst = append(*dst, query+" | "+strings.Join(parts, ","))
}

func (f *FakeQuerier) tableFor(query string) string {
	q := strings.ToLower(query)
	for _, t := range []string{"tenants", "teams", "users", "agents", "grants", "connections", "policies", "audit", "audit_anchors", "sessions", "leases", "approvals", "token_exceptions", "idempotency_keys", "daily_quotas", "quota_counts", "registry_tools", "registry_cards", "signal_replay", "signal_outbox", "dek_keys"} {
		if strings.Contains(q, "into "+t+" ") || strings.Contains(q, "into "+t+"(") || strings.Contains(q, "from "+t+" ") || strings.Contains(q, "from "+t+"\n") || strings.Contains(q, "update "+t+" ") || strings.Contains(q, "update "+t+"\n") {
			return t
		}
	}
	return ""
}

// fakeQuotaReserve emulates PostgresStore.quotaReserveSQL against the
// in-memory quota_counts table: args are (tenant, team, teamCap,
// tenantCap). It returns one row with tenant_calls / team_calls
// (nil when that leg did not run), mirroring the real statement:
// the tenant leg only runs when the team leg succeeded (or there is
// no team), and a cap check that fails leaves no partial increment.
func (f *FakeQuerier) fakeQuotaReserve(args []any) []map[string]any {
	tenant, _ := args[0].(string)
	team, _ := args[1].(string)
	teamCap := toInt(args[2])
	tenantCap := toInt(args[3])
	day := time.Now().UTC().Format("2006-01-02")
	if f.Tables["quota_counts"] == nil {
		f.Tables["quota_counts"] = map[string]map[string]any{}
	}
	get := func(teamID string) int {
		if r, ok := f.Tables["quota_counts"][tenant+"/"+teamID+"/"+day]; ok {
			return toInt(r["calls"])
		}
		return 0
	}
	put := func(teamID string, calls int) {
		f.Tables["quota_counts"][tenant+"/"+teamID+"/"+day] = map[string]any{
			"tenant_id": tenant, "team_id": teamID, "day": day, "calls": calls,
		}
	}
	var teamCalls any
	if team != "" {
		if teamCap <= 0 || get(team) < teamCap {
			put(team, get(team)+1)
			teamCalls = get(team)
		}
	}
	var tenantCalls any
	if team == "" || teamCalls != nil {
		if tenantCap <= 0 || get("") < tenantCap {
			put("", get("")+1)
			tenantCalls = get("")
		}
	}
	return []map[string]any{{"tenant_calls": tenantCalls, "team_calls": teamCalls}}
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}

// insertArgs maps INSERT column order to row values. The store code
// always inserts columns in the order listed in its SQL; FakeQuerier
// reconstructs the row from the column list in the statement.
func (f *FakeQuerier) Exec(ctx context.Context, query string, args ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log(&f.ExecLog, query, args)
	if f.FailNext != nil {
		err := f.FailNext
		f.FailNext = nil
		return err
	}
	// DDL (CREATE TABLE / INDEX): accept, no state.
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "CREATE") {
		return nil
	}
	// ALTER TABLE: accept, no state (columns are not modelled).
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "ALTER") {
		return nil
	}
	// Quota release: UPDATE quota_counts. This runs before the
	// tableFor early-return below because UPDATE statements carry
	// no INTO/FROM for tableFor to match. The team leg is emulated
	// by Query (UPDATE ... RETURNING); Exec handles the tenant leg
	// only, and only when a reservation actually existed (the team
	// leg already decremented the team row, or there is no team).
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "UPDATE") && strings.Contains(strings.ToLower(query), "quota_counts") {
		team := ""
		if len(args) > 1 {
			team, _ = args[1].(string)
		}
		released := team == ""
		if team != "" {
			// The team row was decremented by the Query leg; detect
			// it by comparing against the stored count is not
			// possible here, so release the tenant row only when
			// the team row is currently below the count the team
			// leg left — simpler: the tenant leg is only called
			// when the team leg returned a row, which the store
			// guarantees. Decrement the tenant row when it is
			// above zero.
			released = true
		}
		if released {
			for _, row := range f.Tables["quota_counts"] {
				if fmt.Sprint(row["tenant_id"]) == fmt.Sprint(args[0]) && fmt.Sprint(row["team_id"]) == "" && toInt(row["calls"]) > 0 {
					row["calls"] = toInt(row["calls"]) - 1
				}
			}
		}
		return nil
	}
	table := f.tableFor(query)
	if table == "" {
		return nil
	}
	// UPDATE: apply SET assignments to rows matching the WHERE
	// filters (v1.1 shared stores: daily_quotas, registry_cards,
	// signal_outbox).
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "UPDATE") {
		return f.applyUpdate(table, query, args)
	}
	// DELETE: remove rows matching the store's WHERE filters.
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "DELETE") {
		// Expired-rows prune (idempotency_keys, v1.2): DELETE ...
		// WHERE expires_at <= now(). The generic matcher cannot
		// parse now() (no placeholder), and an empty filter set
		// must not delete everything — delete only rows whose
		// expires_at is a time.Time in the past. A row whose
		// expires_at is not a time (e.g. an interval string from
		// the fake's INSERT) is treated as not expired.
		if strings.Contains(strings.ToLower(query), "expires_at") &&
			strings.Contains(strings.ToLower(query), "now()") {
			for id, row := range f.Tables[table] {
				if exp, ok := row["expires_at"].(time.Time); ok && exp.Before(time.Now()) {
					delete(f.Tables[table], id)
				}
			}
			return nil
		}
		// Cap prune (idempotency_keys, v1.2): DELETE ... WHERE key
		// IN (SELECT key ... ORDER BY created_at DESC, key DESC
		// OFFSET $1). The generic matcher below cannot parse
		// OFFSET, and an empty filter set must not delete
		// everything — emulate the cap: keep the newest N rows
		// (by key desc as the fake has no created_at) and delete
		// the rest.
		if strings.Contains(strings.ToLower(query), "offset") {
			cap := 0
			if len(args) > 0 {
				cap, _ = args[0].(int)
			}
			ids := make([]string, 0, len(f.Tables[table]))
			for id := range f.Tables[table] {
				ids = append(ids, id)
			}
			for i := 0; i < len(ids); i++ {
				for j := i + 1; j < len(ids); j++ {
					if ids[j] > ids[i] {
						ids[i], ids[j] = ids[j], ids[i]
					}
				}
			}
			for _, id := range ids[min(cap, len(ids)):] {
				delete(f.Tables[table], id)
			}
			return nil
		}
		for id, row := range f.Tables[table] {
			if f.rowMatchesDelete(row, query, args) {
				delete(f.Tables[table], id)
			}
		}
		return nil
	}
	if !strings.Contains(strings.ToUpper(query), "INSERT") {
		return nil
	}
	// Parse column list between first '(' and ')'.
	start := strings.Index(query, "(")
	end := strings.Index(query, ")")
	if start < 0 || end < 0 || end <= start {
		return fmt.Errorf("fake querier: cannot parse columns in %q", query)
	}
	cols := strings.Split(query[start+1:end], ",")
	if len(cols) != len(args) {
		return fmt.Errorf("fake querier: %d columns vs %d args", len(cols), len(args))
	}
	if f.Tables[table] == nil {
		f.Tables[table] = map[string]map[string]any{}
	}
	row := map[string]any{}
	for i, c := range cols {
		row[strings.TrimSpace(c)] = args[i]
	}
	id, _ := row["id"].(string)
	if id == "" && table == "quota_counts" {
		// quota_counts has no id column: key by tenant/team/day,
		// and honour ON CONFLICT DO UPDATE (increment) instead of
		// overwriting the row — otherwise a second reserve would
		// reset the counter to 1.
		id = fmt.Sprint(row["tenant_id"]) + "/" + fmt.Sprint(row["team_id"]) + "/" + fmt.Sprint(row["day"])
		if existing, ok := f.Tables[table][id]; ok && strings.Contains(strings.ToUpper(query), "ON CONFLICT") {
			existing["calls"] = toInt(existing["calls"]) + toInt(row["calls"])
			return nil
		}
	}
	if id == "" {
		// Tables keyed by tenant_id (audit_anchors) have no id column.
		id, _ = row["tenant_id"].(string)
	}
	if id == "" {
		// v1.1 shared tables: idempotency_keys (key), signal_replay
		// (jti), registry_cards (agent_id), daily_quotas (day|scope).
		if k, ok := row["key"].(string); ok && k != "" {
			id = k
		} else if j, ok := row["jti"].(string); ok && j != "" {
			id = j
		} else if a, ok := row["agent_id"].(string); ok && a != "" {
			id = a
		} else if d, ok := row["day"].(string); ok {
			id = d + "|" + fmt.Sprint(row["scope"])
		}
	}
	if id == "" {
		return fmt.Errorf("fake querier: insert without id")
	}
	// ON CONFLICT (key) DO NOTHING (idempotency_keys, v1.1/v1.2;
	// dek_keys, v1.4): first writer wins — a second insert for
	// the same key is a no-op instead of overwriting the first
	// response. For DEKs this is what makes concurrent creation
	// by two replicas safe in tests too.
	if strings.Contains(strings.ToUpper(query), "ON CONFLICT") &&
		strings.Contains(strings.ToUpper(query), "DO NOTHING") {
		if _, exists := f.Tables[table][id]; exists {
			return nil
		}
	}
	f.Tables[table][id] = row
	return nil
}

// whereFilter is one `col op $n` predicate parsed from a WHERE
// clause (v1.1: the shared-store queries bind several filters).
type whereFilter struct {
	col string
	op  string
	idx int // 1-based placeholder number
}

var whereRe = regexp.MustCompile(`([a-z_]+)\s*(=|<=|>=|<|>)\s*\$(\d+)`)

func parseWhere(query string) []whereFilter {
	var out []whereFilter
	for _, m := range whereRe.FindAllStringSubmatch(strings.ToLower(query), -1) {
		var idx int
		fmt.Sscanf(m[3], "%d", &idx)
		out = append(out, whereFilter{col: m[1], op: m[2], idx: idx})
	}
	return out
}

// rowMatchesWhere reports whether row satisfies every predicate.
// Equality compares with fmt.Sprint (covers string/bool/int);
// </<=/> compare time.Time values.
func rowMatchesWhere(row map[string]any, filters []whereFilter, args []any) bool {
	for _, flt := range filters {
		if flt.idx < 1 || flt.idx > len(args) {
			return false
		}
		want := args[flt.idx-1]
		got := row[flt.col]
		switch flt.op {
		case "=":
			if fmt.Sprint(got) != fmt.Sprint(want) {
				return false
			}
		case "<", "<=", ">", ">=":
			gt, ok1 := got.(time.Time)
			wt, ok2 := want.(time.Time)
			if !ok1 || !ok2 {
				return false
			}
			switch flt.op {
			case "<":
				if !gt.Before(wt) {
					return false
				}
			case "<=":
				if gt.After(wt) {
					return false
				}
			case ">":
				if !gt.After(wt) {
					return false
				}
			case ">=":
				if gt.Before(wt) {
					return false
				}
			}
		}
	}
	return true
}

// applyUpdate applies `UPDATE table SET col=$n,... WHERE ...` to
// the fake table. SET assignments may reference a placeholder or,
// for count arithmetic the store code does in Go, a literal value
// passed as an argument.
func (f *FakeQuerier) applyUpdate(table, query string, args []any) error {
	lower := strings.ToLower(query)
	setIdx := strings.Index(lower, " set ")
	whereIdx := strings.Index(lower, " where ")
	if setIdx < 0 {
		return fmt.Errorf("fake querier: UPDATE without SET in %q", query)
	}
	setPart := query[setIdx+5:]
	if whereIdx >= 0 {
		setPart = query[setIdx+5 : whereIdx]
	}
	var assigns []whereFilter
	for _, part := range strings.Split(setPart, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		col := strings.TrimSpace(kv[0])
		rhs := strings.TrimSpace(kv[1])
		if strings.HasPrefix(rhs, "$") {
			var idx int
			fmt.Sscanf(rhs[1:], "%d", &idx)
			assigns = append(assigns, whereFilter{col: col, op: "=", idx: idx})
			continue
		}
		// Literal assignment (e.g. revoked=TRUE).
		switch strings.ToUpper(rhs) {
		case "TRUE":
			assigns = append(assigns, whereFilter{col: col, op: "lit", idx: 0})
		case "FALSE":
			assigns = append(assigns, whereFilter{col: col, op: "litfalse", idx: 0})
		}
	}
	var filters []whereFilter
	if whereIdx >= 0 {
		filters = parseWhere(query[whereIdx:])
	}
	for _, row := range f.Tables[table] {
		if !rowMatchesWhere(row, filters, args) {
			continue
		}
		for _, a := range assigns {
			switch a.op {
			case "lit":
				row[a.col] = true
			case "litfalse":
				row[a.col] = false
			default:
				if a.idx >= 1 && a.idx <= len(args) {
					row[a.col] = args[a.idx-1]
				}
			}
		}
	}
	return nil
}

// rowMatchesDelete applies the DELETE filters the store emits:
// tenant_id=$1, and ts < $2 for audit retention pruning, plus the
// v1.1 shared-store deletes (key=$1, expires_at < $1, id=$1).
func (f *FakeQuerier) rowMatchesDelete(row map[string]any, query string, args []any) bool {
	return rowMatchesWhere(row, parseWhere(query), args)
}

func (f *FakeQuerier) filterRows(table string, query string, args []any) []map[string]any {
	rows := []map[string]any{}
	tbl := f.Tables[table]
	if tbl == nil {
		return rows
	}
	// The store code binds filters in order: tenant_id first (if any),
	// then id/email/subject/agent_id, then LIMIT. Reconstruct by
	// scanning the WHERE clause for the parameter positions.
	q := strings.ToLower(query)
	// Collect ids in sorted order for determinism, then filter.
	ids := make([]string, 0, len(tbl))
	for id := range tbl {
		ids = append(ids, id)
	}
	// sort
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			if ids[j] < ids[i] {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}
	// Determine filter values by placeholder index.
	// $1 is the first filter arg in the store's queries.
	arg := func(n int) any {
		if n-1 >= 0 && n-1 < len(args) {
			return args[n-1]
		}
		return nil
	}
	_ = arg
	for _, id := range ids {
		row := tbl[id]
		if f.rowMatches(row, q, args) {
			rows = append(rows, row)
		}
	}
	// LIMIT handling: last arg when query contains LIMIT. For
	// audit (ORDER BY seq DESC) the limit applies after the
	// newest-first reversal, which Query does below.
	if strings.Contains(q, "order by seq desc") || strings.Contains(q, "order by chain_seq desc") {
		return rows
	}
	if strings.Contains(q, "limit") && len(args) > 0 {
		if n, ok := args[len(args)-1].(int); ok && len(rows) > n {
			rows = rows[:n]
		}
	}
	return rows
}

// rowMatches applies the WHERE filters the store emits, parsed
// generically as `col op $n` predicates (tenant_id, id, email,
// subject, agent_id, day/scope, key, revoked, ...). It matches by
// placeholder order: the store's queries bind filters in order.
func (f *FakeQuerier) rowMatches(row map[string]any, q string, args []any) bool {
	if len(args) == 0 {
		return true
	}
	// expires_at vs now() (idempotency_keys, v1.2): the SQL
	// carries `expires_at > now()` / `expires_at <= now()` with
	// no placeholder, so the generic matcher cannot parse it.
	// Evaluate it here against time.Time values; a row whose
	// expires_at is not a time (e.g. an interval string from
	// the fake's INSERT) is treated as not expired.
	if strings.Contains(q, "expires_at > now()") {
		if exp, ok := row["expires_at"].(time.Time); ok && !exp.After(time.Now()) {
			return false
		}
	}
	if strings.Contains(q, "expires_at <= now()") {
		if exp, ok := row["expires_at"].(time.Time); ok && exp.After(time.Now()) {
			return false
		}
	}
	// team_id IN ('', $2) (quota counts, v1.2): only the tenant row
	// and the requested team's row match. The generic matcher
	// below cannot parse IN, so handle it here.
	if strings.Contains(strings.ToLower(q), "team_id in") {
		team := ""
		if len(args) > 1 {
			team, _ = args[1].(string)
		}
		tid := fmt.Sprint(row["team_id"])
		if tid != "" && tid != team {
			return false
		}
	}
	return rowMatchesWhere(row, parseWhere(q), args)
}

func (f *FakeQuerier) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log(&f.QueryLog, query, args)
	if f.FailNext != nil {
		err := f.FailNext
		f.FailNext = nil
		return nil, err
	}
	// Quota reserve is a single CTE statement, not a plain table
	// query — emulate it directly (see fakeQuotaReserve).
	if strings.Contains(strings.ToLower(query), "quota_counts") && strings.Contains(strings.ToLower(query), "pg_advisory_xact_lock") {
		return f.fakeQuotaReserve(args), nil
	}
	// Quota release team leg: UPDATE ... RETURNING. Decrement the
	// team row when it is above zero and return it; empty otherwise.
	if strings.Contains(strings.ToLower(query), "quota_counts") && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "UPDATE") {
		tenant, _ := args[0].(string)
		team, _ := args[1].(string)
		day := time.Now().UTC().Format("2006-01-02")
		key := tenant + "/" + team + "/" + day
		if row, ok := f.Tables["quota_counts"][key]; ok && toInt(row["calls"]) > 0 {
			row["calls"] = toInt(row["calls"]) - 1
			return []map[string]any{{"calls": row["calls"]}}, nil
		}
		return nil, nil
	}
	table := f.tableFor(query)
	if table == "" {
		return nil, fmt.Errorf("fake querier: unknown table in %q", query)
	}
	rows := f.filterRows(table, query, args)
	if strings.Contains(strings.ToLower(query), "order by seq desc") || strings.Contains(strings.ToLower(query), "order by chain_seq desc") {
		// Reverse to emulate newest-first audit ordering.
		for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
			rows[i], rows[j] = rows[j], rows[i]
		}
		if len(args) > 0 {
			if n, ok := args[len(args)-1].(int); ok && len(rows) > n {
				rows = rows[:n]
			}
		}
	}
	return rows, nil
}

func (f *FakeQuerier) QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error) {
	rows, err := f.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

// fakeTx is the test double for Tx (v1.0). Exec delegates to the
// fake querier (so statements are recorded and INSERTs land in the
// tables); Commit/Rollback are no-ops — the fake has no real
// transaction isolation, which the tests do not rely on. Query and
// QueryRow delegate too, so AuditAppendErr can read the chain head
// inside the tx (v1.1) in tests.
type fakeTx struct{ f *FakeQuerier }

func (t *fakeTx) Exec(ctx context.Context, query string, args ...any) error {
	return t.f.Exec(ctx, query, args...)
}
func (t *fakeTx) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	return t.f.Query(ctx, query, args...)
}
func (t *fakeTx) QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error) {
	return t.f.QueryRow(ctx, query, args...)
}
func (t *fakeTx) Commit() error   { return nil }
func (t *fakeTx) Rollback() error { return nil }

// BeginTx makes FakeQuerier a TxQuerier so AuditAppendErr exercises
// the advisory-lock path in tests.
func (f *FakeQuerier) BeginTx(ctx context.Context) (Tx, error) { return &fakeTx{f: f}, nil }

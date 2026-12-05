package store

import (
	"errors"
	"sort"
)

// Store methods on the in-memory DB. Each Put stores the pointer (as
// the v0.1 map code did) and is safe for concurrent use via the DB
// mutex. Callers that mutate a returned object must call Put again to
// persist the change to a durable backend (Postgres); for the file DB
// the pointer aliasing makes the mutation visible immediately, but
// relying on that is a bug — always Put after mutating.

func errNil(kind string) error { return errors.New(kind + " must not be nil") }

func sortedIDs[T any](m map[string]T, get func(T) string) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	_ = get
	sort.Strings(ids)
	return ids
}

func (db *DB) PutTenant(t *Tenant) error {
	if t == nil || t.ID == "" {
		return errNil("tenant")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Tenants[t.ID] = t
	return nil
}

func (db *DB) Tenant(id string) (*Tenant, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	t, ok := db.Tenants[id]
	return t, ok
}

func (db *DB) ListTenants() []*Tenant {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Tenant
	for _, id := range sortedIDs(db.Tenants, func(t *Tenant) string { return t.ID }) {
		out = append(out, db.Tenants[id])
	}
	return out
}

func (db *DB) PutTeam(t *Team) error {
	if t == nil || t.ID == "" {
		return errNil("team")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Teams[t.ID] = t
	return nil
}

func (db *DB) Team(id string) (*Team, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	t, ok := db.Teams[id]
	return t, ok
}

func (db *DB) ListTeams(tenantID string) []*Team {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Team
	for _, id := range sortedIDs(db.Teams, func(t *Team) string { return t.ID }) {
		if tenantID == "" || db.Teams[id].TenantID == tenantID {
			out = append(out, db.Teams[id])
		}
	}
	return out
}

func (db *DB) PutUser(u *User) error {
	if u == nil || u.ID == "" {
		return errNil("user")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Users[u.ID] = u
	return nil
}

func (db *DB) User(id string) (*User, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	u, ok := db.Users[id]
	return u, ok
}

func (db *DB) UserByEmail(tenantID, email string) (*User, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	for _, id := range sortedIDs(db.Users, func(u *User) string { return u.ID }) {
		u := db.Users[id]
		if u.Email == email && (tenantID == "" || u.TenantID == tenantID) {
			return u, true
		}
	}
	return nil, false
}

func (db *DB) UserBySubject(tenantID, subject string) (*User, bool) {
	if subject == "" {
		return nil, false
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	for _, id := range sortedIDs(db.Users, func(u *User) string { return u.ID }) {
		u := db.Users[id]
		if u.Subject == subject && (tenantID == "" || u.TenantID == tenantID) {
			return u, true
		}
	}
	return nil, false
}

func (db *DB) ListUsers(tenantID string) []*User {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*User
	for _, id := range sortedIDs(db.Users, func(u *User) string { return u.ID }) {
		if tenantID == "" || db.Users[id].TenantID == tenantID {
			out = append(out, db.Users[id])
		}
	}
	return out
}

func (db *DB) PutAgent(a *Agent) error {
	if a == nil || a.ID == "" {
		return errNil("agent")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Agents[a.ID] = a
	return nil
}

func (db *DB) Agent(id string) (*Agent, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	a, ok := db.Agents[id]
	return a, ok
}

func (db *DB) ListAgents(tenantID string) []*Agent {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Agent
	for _, id := range sortedIDs(db.Agents, func(a *Agent) string { return a.ID }) {
		if tenantID == "" || db.Agents[id].TenantID == tenantID {
			out = append(out, db.Agents[id])
		}
	}
	return out
}

func (db *DB) PutGrant(g *Grant) error {
	if g == nil || g.ID == "" {
		return errNil("grant")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Grants[g.ID] = g
	return nil
}

func (db *DB) Grant(id string) (*Grant, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	g, ok := db.Grants[id]
	return g, ok
}

func (db *DB) ListGrants(tenantID string) []*Grant {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Grant
	for _, id := range sortedIDs(db.Grants, func(g *Grant) string { return g.ID }) {
		if tenantID == "" || db.Grants[id].TenantID == tenantID {
			out = append(out, db.Grants[id])
		}
	}
	return out
}

func (db *DB) GrantsByAgent(agentID string) []*Grant {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Grant
	for _, id := range sortedIDs(db.Grants, func(g *Grant) string { return g.ID }) {
		if db.Grants[id].AgentID == agentID {
			out = append(out, db.Grants[id])
		}
	}
	return out
}

func (db *DB) PutConnection(c *Connection) error {
	if c == nil || c.ID == "" {
		return errNil("connection")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Connections[c.ID] = c
	return nil
}

func (db *DB) Connection(id string) (*Connection, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	c, ok := db.Connections[id]
	return c, ok
}

func (db *DB) ListConnections(tenantID string) []*Connection {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Connection
	for _, id := range sortedIDs(db.Connections, func(c *Connection) string { return c.ID }) {
		if tenantID == "" || db.Connections[id].TenantID == tenantID {
			out = append(out, db.Connections[id])
		}
	}
	return out
}

func (db *DB) PutPolicy(p *Policy) error {
	if p == nil || p.ID == "" {
		return errNil("policy")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Policies[p.ID] = p
	return nil
}

func (db *DB) Policy(id string) (*Policy, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	p, ok := db.Policies[id]
	return p, ok
}

func (db *DB) ListPolicies(tenantID string) []*Policy {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Policy
	for _, id := range sortedIDs(db.Policies, func(p *Policy) string { return p.ID }) {
		if tenantID == "" || db.Policies[id].TenantID == tenantID {
			out = append(out, db.Policies[id])
		}
	}
	return out
}

func (db *DB) PutApproval(a *Approval) error {
	if a == nil || a.ID == "" {
		return errNil("approval")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.Approvals == nil {
		db.Approvals = map[string]*Approval{}
	}
	db.Approvals[a.ID] = a
	return nil
}

func (db *DB) Approval(id string) (*Approval, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	a, ok := db.Approvals[id]
	return a, ok
}

func (db *DB) ListApprovals(tenantID string) []*Approval {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Approval
	for _, id := range sortedIDs(db.Approvals, func(a *Approval) string { return a.ID }) {
		if tenantID == "" || db.Approvals[id].TenantID == tenantID {
			out = append(out, db.Approvals[id])
		}
	}
	return out
}

func (db *DB) PutTokenException(e *TokenException) error {
	if e == nil || e.ID == "" {
		return errNil("token exception")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.TokenExceptions == nil {
		db.TokenExceptions = map[string]*TokenException{}
	}
	db.TokenExceptions[e.ID] = e
	return nil
}

func (db *DB) TokenException(id string) (*TokenException, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	e, ok := db.TokenExceptions[id]
	return e, ok
}

func (db *DB) ListTokenExceptions(tenantID string) []*TokenException {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*TokenException
	for _, id := range sortedIDs(db.TokenExceptions, func(e *TokenException) string { return e.ID }) {
		if tenantID == "" || db.TokenExceptions[id].TenantID == tenantID {
			out = append(out, db.TokenExceptions[id])
		}
	}
	return out
}

func (db *DB) PutSession(s *Session) error {
	if s == nil || s.ID == "" {
		return errNil("session")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Sessions[s.ID] = s
	return nil
}

func (db *DB) Session(id string) (*Session, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	s, ok := db.Sessions[id]
	return s, ok
}

func (db *DB) ListSessions(tenantID string) []*Session {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*Session
	for _, id := range sortedIDs(db.Sessions, func(s *Session) string { return s.ID }) {
		if tenantID == "" || db.Sessions[id].TenantID == tenantID {
			out = append(out, db.Sessions[id])
		}
	}
	return out
}

func (db *DB) PutLease(l *Lease) error {
	if l == nil || l.ID == "" {
		return errNil("lease")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Leases[l.ID] = l
	return nil
}

func (db *DB) Lease(id string) (*Lease, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	l, ok := db.Leases[id]
	if !ok {
		return nil, false
	}
	// Return a copy without the value: the lease value is shown once
	// at mint time and must never be readable back afterwards.
	cp := *l
	cp.Value = ""
	return &cp, true
}

// Package store: daily call quotas (v1.2, spec §7).
//
// The v1.0 quota implementation was check-then-record in the broker:
// it read in-process counters, decided, minted, then incremented.
// Two exchanges racing at the cap boundary could both pass the check
// and both mint, overrunning the cap by the number of exchanges in
// flight. QuotaReserve closes that race: one atomic operation that
// increments only when both caps still allow it.
//
//   - Postgres: a short transaction that takes a per-tenant
//     advisory lock, reads both counters inside the transaction
//     and conditionally upserts (see QuotaReserve in
//     postgres.go). A single-statement CTE form is kept only as
//     the fallback for queriers without transactions — it cannot
//     atomically gate two counters (verified live: the team
//     counter over-counted to 12–13 at a tenant cap of 10).
//   - In-memory DB: the same semantics under one mutex.
//
// Counts reset at UTC midnight. They are not persisted across a
// restart (fail-open on quota only — every other decision still fails
// closed), which is the same behaviour v1.0 documented.
package store

import "time"

// quotaDay returns today's UTC date key.
func quotaDay() string { return time.Now().UTC().Format("2006-01-02") }

// quotaCountsLocked reads the counts for the given UTC day.
// Caller must hold d.mu.
func (d *DB) quotaCountsLocked(day, tenantID, teamID string) (teamCalls, tenantCalls int) {
	if d.quotaDay != day {
		return 0, 0
	}
	if teamID != "" {
		teamCalls = d.quotaTeam[tenantID+"/"+teamID]
	}
	tenantCalls = d.quotaTenant[tenantID]
	return teamCalls, tenantCalls
}

// quotaResetLocked clears the counters when the UTC day has rolled
// over. Caller must hold d.mu.
func (d *DB) quotaResetLocked(day string) {
	if d.quotaDay == day {
		return
	}
	d.quotaDay = day
	d.quotaTeam = map[string]int{}
	d.quotaTenant = map[string]int{}
}

// QuotaCounts returns today's successful-exchange counts for the
// agent's team and tenant. teamID "" counts under the tenant key
// only.
func (d *DB) QuotaCounts(tenantID, teamID string) (teamCalls, tenantCalls int) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.quotaCountsLocked(quotaDay(), tenantID, teamID)
}

// QuotaReserve atomically reserves one call against the daily caps.
// teamCap/tenantCap <= 0 means unlimited for that scope. It returns
// ok=false when a cap is already reached, in which case nothing was
// reserved.
func (d *DB) QuotaReserve(tenantID, teamID string, teamCap, tenantCap int) (teamCalls, tenantCalls int, ok bool, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.quotaResetLocked(quotaDay())
	teamCalls, tenantCalls = d.quotaCountsLocked(quotaDay(), tenantID, teamID)
	if teamID != "" && teamCap > 0 && teamCalls >= teamCap {
		return teamCalls, tenantCalls, false, nil
	}
	if tenantCap > 0 && tenantCalls >= tenantCap {
		return teamCalls, tenantCalls, false, nil
	}
	if d.quotaTeam == nil {
		d.quotaTeam = map[string]int{}
	}
	if d.quotaTenant == nil {
		d.quotaTenant = map[string]int{}
	}
	if teamID != "" {
		d.quotaTeam[tenantID+"/"+teamID]++
		teamCalls++
	}
	d.quotaTenant[tenantID]++
	tenantCalls++
	return teamCalls, tenantCalls, true, nil
}

// QuotaRelease undoes one reservation (mint failure after a reserve).
// It never drives a count below zero.
func (d *DB) QuotaRelease(tenantID, teamID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.quotaDay != quotaDay() {
		return
	}
	// Undo the tenant count only when a reservation actually
	// existed to undo: a release for a team whose count is
	// already zero must not eat a different team's tenant slot.
	released := teamID == ""
	if teamID != "" {
		if n := d.quotaTeam[tenantID+"/"+teamID]; n > 0 {
			d.quotaTeam[tenantID+"/"+teamID] = n - 1
			released = true
		}
	}
	if released {
		if n := d.quotaTenant[tenantID]; n > 0 {
			d.quotaTenant[tenantID] = n - 1
		}
	}
}

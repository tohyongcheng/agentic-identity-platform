package vault

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

// memDEKStore is an in-memory DEKStore for tests, with the same
// insert-if-absent semantics as the Postgres store: a second insert
// for the same (tenant, team, version) is a no-op success.
type memDEKStore struct {
	mu   sync.Mutex
	rows map[string]StoredDEK
	fail error // when set, every call fails (fault injection)
}

func newMemDEKStore() *memDEKStore { return &memDEKStore{rows: map[string]StoredDEK{}} }

func (s *memDEKStore) key(d StoredDEK) string {
	return fmt.Sprintf("%s|%s|%d", d.TenantID, d.TeamID, d.Version)
}

func (s *memDEKStore) LoadDEKs(tenantID, teamID string) ([]StoredDEK, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	var out []StoredDEK
	for _, d := range s.rows {
		if d.TenantID == tenantID && d.TeamID == teamID {
			out = append(out, d)
		}
	}
	return sortDEKs(out), nil
}

func (s *memDEKStore) LoadAllDEKs() ([]StoredDEK, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	var out []StoredDEK
	for _, d := range s.rows {
		out = append(out, d)
	}
	return sortDEKs(out), nil
}

func (s *memDEKStore) InsertDEK(d StoredDEK) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	if _, ok := s.rows[s.key(d)]; ok {
		return nil // insert-if-absent: existing row wins
	}
	s.rows[s.key(d)] = d
	return nil
}

func (s *memDEKStore) UpdateDEK(d StoredDEK) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.rows[s.key(d)] = d
	return nil
}

func (s *memDEKStore) DeleteDEKs(tenantID, teamID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return 0, s.fail
	}
	n := 0
	for k, d := range s.rows {
		if d.TenantID == tenantID && d.TeamID == teamID {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

func (s *memDEKStore) DeleteTenantDEKs(tenantID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return 0, s.fail
	}
	n := 0
	for k, d := range s.rows {
		if d.TenantID == tenantID {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

// Two replicas sharing one DEK store: replica A seals a refresh
// token, replica B — a fresh Vault instance that never saw the DEK
// — decrypts it. This is the v1.4 fix: without the shared store,
// B's in-memory vault has no DEK and the decrypt fails.
func TestSharedDEKCrossReplicaDecrypt(t *testing.T) {
	st := newMemDEKStore()
	a, err := NewWithStore(testMaster, st)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewWithStore(testMaster, st)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := a.EncryptRefreshFor("tnt", "team-a", "cross-replica-secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.DecryptRefreshFor("tnt", []string{"team-a"}, enc)
	if err != nil || got != "cross-replica-secret" {
		t.Fatalf("replica B must decrypt replica A's ciphertext: %q %v", got, err)
	}
	// And back the other way: B seals, A decrypts.
	enc2, err := b.EncryptRefreshFor("tnt", "team-a", "back-again")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.DecryptRefreshFor("tnt", []string{"team-a"}, enc2); err != nil || got != "back-again" {
		t.Fatalf("replica A must decrypt replica B's ciphertext: %q %v", got, err)
	}
	// A replica that restarts (fresh Vault, same store, same master)
	// also decrypts — DEKs survive process restarts now.
	c, err := NewWithStore(testMaster, st)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err != nil || got != "cross-replica-secret" {
		t.Fatalf("restarted replica must decrypt: %q %v", got, err)
	}
}

// A replica with the wrong master key loads the stored (wrapped)
// DEK fine but cannot unwrap it: it fails closed, never silently
// decrypting with a wrong key or falling back to a fresh DEK.
func TestSharedDEKWrongMasterKeyFailsClosed(t *testing.T) {
	st := newMemDEKStore()
	a, _ := NewWithStore(testMaster, st)
	enc, err := a.EncryptRefreshFor("tnt", "team-a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := NewWithStore("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", st)
	if _, err := wrong.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err == nil {
		t.Fatal("wrong-master replica must not decrypt")
	}
	// It must not silently seal under a fresh DEK either: encrypting
	// must load the stored DEK (which it cannot unwrap) and fail.
	if _, err := wrong.EncryptRefreshFor("tnt", "team-a", "new-value"); err == nil {
		t.Fatal("wrong-master replica must not encrypt under a divergent DEK")
	}
}

// Rotation is visible to every replica: A rotates, B decrypts the
// old ciphertext (retired version loaded from the store) and seals
// new values under version 2, which A then decrypts.
func TestSharedDEKRotationAcrossReplicas(t *testing.T) {
	st := newMemDEKStore()
	a, _ := NewWithStore(testMaster, st)
	b, _ := NewWithStore(testMaster, st)
	old, err := a.EncryptRefreshFor("tnt", "team-a", "before-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if ver, err := a.RotateTeamDEK("tnt", "team-a"); err != nil || ver != 2 {
		t.Fatalf("rotate must create version 2, got %d %v", ver, err)
	}
	if got, err := b.DecryptRefreshFor("tnt", []string{"team-a"}, old); err != nil || got != "before-rotation" {
		t.Fatalf("replica B must decrypt pre-rotation ciphertext: %q %v", got, err)
	}
	after, err := b.EncryptRefreshFor("tnt", "team-a", "after-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.DecryptRefreshFor("tnt", []string{"team-a"}, after); err != nil || got != "after-rotation" {
		t.Fatalf("replica A must decrypt replica B's post-rotation ciphertext: %q %v", got, err)
	}
	if vers := b.DEKVersions("tnt", "team-a"); len(vers) != 2 {
		t.Fatalf("replica B must see both DEK versions, got %v", vers)
	}
}

// Master rotation re-wraps the persisted DEKs: after A rotates the
// master, a fresh replica B (new master, same store) decrypts old
// ciphertexts and seals new ones.
func TestSharedDEKMasterRotationAcrossReplicas(t *testing.T) {
	st := newMemDEKStore()
	a, _ := NewWithStore(testMaster, st)
	enc, err := a.EncryptRefreshFor("tnt", "team-a", "a-secret")
	if err != nil {
		t.Fatal(err)
	}
	newMaster := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if err := a.RotateMasterKey(newMaster); err != nil {
		t.Fatal(err)
	}
	b, _ := NewWithStore(newMaster, st)
	if got, err := b.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err != nil || got != "a-secret" {
		t.Fatalf("replica B (new master) must decrypt pre-rotation ciphertext: %q %v", got, err)
	}
	after, err := b.EncryptRefreshFor("tnt", "team-a", "after-master-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.DecryptRefreshFor("tnt", []string{"team-a"}, after); err != nil || got != "after-master-rotation" {
		t.Fatalf("post-master-rotation round trip failed: %q %v", got, err)
	}
	// A replica still on the OLD master must now fail closed: the
	// stored DEKs are wrapped under the new master.
	stale, _ := NewWithStore(testMaster, st)
	if _, err := stale.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err == nil {
		t.Fatal("stale-master replica must not decrypt after master rotation")
	}
}

// Shredding through the shared store crypto-shreds for every
// replica: after B shreds the team, A cannot decrypt either.
func TestSharedDEKShredAcrossReplicas(t *testing.T) {
	st := newMemDEKStore()
	a, _ := NewWithStore(testMaster, st)
	b, _ := NewWithStore(testMaster, st)
	encA, _ := a.EncryptRefreshFor("tnt", "team-a", "a-secret")
	encB, _ := b.EncryptRefreshFor("tnt", "team-b", "b-secret")
	if n := b.ShredTeamKeys("tnt", "team-a"); n == 0 {
		t.Fatal("shred must report destroyed DEK versions")
	}
	if _, err := a.DecryptRefreshFor("tnt", []string{"team-a"}, encA); err == nil {
		t.Fatal("shredded team value must not decrypt on any replica")
	}
	if _, err := b.DecryptRefreshFor("tnt", []string{"team-a"}, encA); err == nil {
		t.Fatal("shredded team value must not decrypt on the shredding replica either")
	}
	// Other teams are untouched on both replicas.
	if got, err := a.DecryptRefreshFor("tnt", []string{"team-b"}, encB); err != nil || got != "b-secret" {
		t.Fatalf("other team's value must survive: %q %v", got, err)
	}
	if n := a.ShredTenantKeys("tnt"); n == 0 {
		t.Fatal("tenant shred must report destroyed DEK versions")
	}
	if _, err := b.DecryptRefreshFor("tnt", []string{"team-b"}, encB); err == nil {
		t.Fatal("tenant-shredded value must not decrypt on any replica")
	}
}

// Two replicas racing to create the first DEK for a scope must end
// up with ONE DEK: the loser's insert is a no-op and it reloads
// the winner's DEK, so both replicas decrypt each other's
// ciphertexts (no divergent DEKs).
func TestSharedDEKConcurrentCreate(t *testing.T) {
	st := newMemDEKStore()
	a, _ := NewWithStore(testMaster, st)
	b, _ := NewWithStore(testMaster, st)
	var encA, encB string
	var errA, errB error
	done := make(chan struct{})
	go func() { encA, errA = a.EncryptRefreshFor("tnt", "team-a", "from-a"); close(done) }()
	encB, errB = b.EncryptRefreshFor("tnt", "team-a", "from-b")
	<-done
	if errA != nil || errB != nil {
		t.Fatalf("concurrent create failed: %v %v", errA, errB)
	}
	if got, err := a.DecryptRefreshFor("tnt", []string{"team-a"}, encB); err != nil || got != "from-b" {
		t.Fatalf("A must decrypt B's concurrent ciphertext: %q %v", got, err)
	}
	if got, err := b.DecryptRefreshFor("tnt", []string{"team-a"}, encA); err != nil || got != "from-a" {
		t.Fatalf("B must decrypt A's concurrent ciphertext: %q %v", got, err)
	}
	if vers := a.DEKVersions("tnt", "team-a"); len(vers) != 1 || vers[0] != 1 {
		t.Fatalf("concurrent create must leave exactly one DEK version, got %v", vers)
	}
}

// A failing shared store fails closed: encrypt and rotate refuse
// rather than minting under an in-memory-only DEK that other
// replicas could never decrypt.
func TestSharedDEKStoreFailureFailsClosed(t *testing.T) {
	st := newMemDEKStore()
	st.fail = errors.New("simulated store outage")
	v, _ := NewWithStore(testMaster, st)
	if _, err := v.EncryptRefreshFor("tnt", "team-a", "x"); err == nil {
		t.Fatal("encrypt must fail when the shared store is down")
	}
	if _, err := v.RotateTeamDEK("tnt", "team-a"); err == nil {
		t.Fatal("rotate must fail when the shared store is down")
	}
	// Shredding must not delete in-memory DEKs when the store
	// delete fails — otherwise one replica would believe the team
	// shredded while another could still decrypt.
	st.fail = nil
	enc, err := v.EncryptRefreshFor("tnt", "team-a", "shred-me")
	if err != nil {
		t.Fatal(err)
	}
	st.fail = errors.New("simulated store outage")
	if n := v.ShredTeamKeys("tnt", "team-a"); n != 0 {
		t.Fatalf("failed shred must report 0 destroyed, got %d", n)
	}
	st.fail = nil
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err != nil || got != "shred-me" {
		t.Fatalf("value must survive a failed shred: %q %v", got, err)
	}
}

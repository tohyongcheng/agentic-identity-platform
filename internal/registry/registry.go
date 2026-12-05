// Package registry is the tool/agent registry (spec §9, v0.5b).
//
// Two threats it closes:
//
//  1. Tool-description tampering (prompt injection via a tool
//     description). A tool is registered once with its name,
//     description and input schema; the platform stores
//     SHA-256(name || description || canonical input schema) as
//     the tool's DescriptionHash. Every call — via the REST
//     gateway, MCP tools/call or A2A message/send — must present
//     the description and schema the caller acted on, and the
//     registry verifies them against the registered hash before
//     the call reaches the PDP/broker. A changed description is
//     refused (403 description_mismatch); a registered tool called
//     with no description at all is refused the same way, so the
//     check cannot be dodged by omitting the field. Tools that
//     were never registered keep the legacy behaviour (policy
//     allow-list still applies); registration is how a tool opts
//     into hash protection.
//
//  2. Agent impersonation (A2A). An agent's Agent Card is signed
//     with the platform's Ed25519 card-signing key at issuance.
//     Peers verify the signature and expiry before trusting the
//     card's claims (capabilities, skills, endpoint). The private
//     key never leaves the platform; cards are re-issued, never
//     edited in place.
//
// Persistence: the registry is in-memory in v0.5b. Tools and cards
// do not survive a restart; Postgres persistence is a follow-up
// (the Store seam is the place for it). This is documented in
// docs/tool-registry.md, not hidden.
package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

var (
	ErrToolNotFound        = errors.New("registry: tool not found")
	ErrToolRevoked         = errors.New("registry: tool revoked")
	ErrDescriptionMismatch = errors.New("registry: description hash mismatch — the tool description changed since registration")
	ErrDescriptionRequired = errors.New("registry: description required for a registered tool")
	ErrDuplicateTool       = errors.New("registry: a tool with this name is already registered in this tenant")
	ErrCardNotFound        = errors.New("registry: no signed agent card for this agent")
	ErrCardExpired         = errors.New("registry: agent card expired")
	ErrCardSignature       = errors.New("registry: agent card signature invalid")
	ErrCardIssuer          = errors.New("registry: agent card was not issued by this platform")
)

// Tool is a registered tool. DescriptionHash is computed at
// registration by DescriptionHashFor and never supplied by a caller.
type Tool struct {
	ID              string         `json:"id"`
	TenantID        string         `json:"tenant_id"`
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	InputSchema     map[string]any `json:"input_schema,omitempty"`
	Audience        string         `json:"audience,omitempty"` // destination host the tool talks to, e.g. api.github.com
	Version         string         `json:"version,omitempty"`
	DescriptionHash string         `json:"description_hash"`
	RegisteredBy    string         `json:"registered_by,omitempty"`
	Revoked         bool           `json:"revoked"`
	CreatedAt       time.Time      `json:"created_at"`
}

// DescriptionHashFor computes the canonical hash of a tool's
// identity: SHA-256 over the canonical JSON of name, description
// and input schema. JSON object keys are sorted by encoding/json,
// so the hash is stable across callers.
func DescriptionHashFor(name, description string, inputSchema map[string]any) string {
	canonical, _ := json.Marshal(struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"input_schema"`
	}{Name: name, Description: description, InputSchema: inputSchema})
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// AgentCard is an A2A Agent Card (https://a2a-protocol.org): what an
// agent claims it can do and where to reach it. It is only trusted
// when wrapped in a SignedCard verified by VerifyCard.
type AgentCard struct {
	AgentID      string    `json:"agent_id"`
	TenantID     string    `json:"tenant_id"`
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	URL          string    `json:"url"`
	Version      string    `json:"version"`
	Capabilities []string  `json:"capabilities,omitempty"`
	Skills       []string  `json:"skills,omitempty"`
	ValidUntil   time.Time `json:"valid_until"`
}

// SignedCard is an AgentCard plus the platform's Ed25519 signature
// over the card's canonical JSON and the public key that verifies it.
type SignedCard struct {
	Card      AgentCard `json:"card"`
	Signature string    `json:"signature"`  // base64 Ed25519 signature over canonical card JSON
	PublicKey string    `json:"public_key"` // base64 Ed25519 public key of the issuer
	Revoked   bool      `json:"revoked,omitempty"`
}

// Store is the persistence seam for the registry (v1.1). The
// in-memory Registry is the cache of record; when a Store is set,
// every Register / IssueCard / Revoke / RevokeCard writes through
// to it, and LoadFromStore repopulates the cache at startup, so
// tools and cards survive a restart in server mode (Postgres).
// In local mode no Store is set and the registry stays in-memory.
type Store interface {
	PutTool(t *Tool) error
	GetTool(id string) (*Tool, bool, error)
	ListTools(tenantID string) ([]*Tool, error)
	ListAllTools() ([]*Tool, error)
	PutCard(c *SignedCard) error
	GetCard(agentID string) (*SignedCard, bool, error)
	ListCards() ([]*SignedCard, error)
	ListRevokedCards(tenantID string) ([]*SignedCard, error)
	RevokeCard(agentID, tenantID string) error
}

var (
	ErrCardRevoked = errors.New("registry: agent card revoked")
)

// canonicalCardJSON is the signed bytes: fixed struct field order,
// so signing and verification always hash the same bytes.
func canonicalCardJSON(c AgentCard) []byte {
	b, _ := json.Marshal(c)
	return b
}

// Registry holds registered tools and issued agent cards.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]*Tool       // by tool ID
	byKey map[string]string      // tenantID + "\x00" + name -> tool ID
	cards map[string]*SignedCard // by agent ID
	// revokedCards remembers revoked agent cards (by agent ID), so
	// a revoked card is never trusted again — even one loaded from
	// the store at startup.
	revokedCards map[string]bool
	priv         ed25519.PrivateKey
	pub          ed25519.PublicKey
	// store, when set, is the durable backend (Postgres, v1.1).
	store Store
}

// SetStore installs the durable backend and loads its contents
// into the in-memory cache. Call once at startup, before serving.
func (r *Registry) SetStore(s Store) error {
	r.mu.Lock()
	r.store = s
	r.mu.Unlock()
	if s == nil {
		return nil
	}
	return r.LoadFromStore()
}

// LoadFromStore repopulates the in-memory cache from the durable
// backend (tools + cards, including revoked cards so revocation
// survives a restart).
func (r *Registry) LoadFromStore() error {
	r.mu.RLock()
	s := r.store
	r.mu.RUnlock()
	if s == nil {
		return nil
	}
	tools, err := s.ListAllTools()
	if err != nil {
		return err
	}
	cards, err := s.ListCards()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range tools {
		r.tools[t.ID] = t
		r.byKey[t.TenantID+"\x00"+t.Name] = t.ID
	}
	for _, c := range cards {
		r.cards[c.Card.AgentID] = c
		if c.Revoked {
			r.revokedCards[c.Card.AgentID] = true
		}
	}
	return nil
}

// New creates a Registry. seed, when 32 bytes, is the Ed25519 seed
// for the card-signing key (AIP_CARD_SIGNING_KEY, base64); when nil
// or wrong-sized, an ephemeral key is generated and cards do not
// survive a restart — callers must configure a seed for stable cards.
func New(seed []byte) *Registry {
	var priv ed25519.PrivateKey
	if len(seed) == ed25519.SeedSize {
		priv = ed25519.NewKeyFromSeed(seed)
	} else {
		_, priv, _ = ed25519.GenerateKey(rand.Reader)
	}
	return &Registry{
		tools:        map[string]*Tool{},
		byKey:        map[string]string{},
		cards:        map[string]*SignedCard{},
		revokedCards: map[string]bool{},
		priv:         priv,
		pub:          priv.Public().(ed25519.PublicKey),
	}
}

// PublicKey returns the base64 card-signing public key.
func (r *Registry) PublicKey() string { return base64.StdEncoding.EncodeToString(r.pub) }

// Register records a tool and returns it with its DescriptionHash.
// Name must be unique per tenant; description must be non-empty.
func (r *Registry) Register(id, tenantID, name, description string, inputSchema map[string]any, audience, version, registeredBy string) (*Tool, error) {
	if name == "" {
		return nil, fmt.Errorf("registry: tool name required")
	}
	if description == "" {
		return nil, fmt.Errorf("registry: tool description required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := tenantID + "\x00" + name
	if _, exists := r.byKey[key]; exists {
		return nil, ErrDuplicateTool
	}
	t := &Tool{
		ID: id, TenantID: tenantID, Name: name, Description: description,
		InputSchema: inputSchema, Audience: audience, Version: version,
		DescriptionHash: DescriptionHashFor(name, description, inputSchema),
		RegisteredBy:    registeredBy, CreatedAt: time.Now(),
	}
	// Write through to the durable backend first (v1.1): a
	// registration that cannot be persisted is not registered.
	st := r.store
	if st != nil {
		if err := st.PutTool(t); err != nil {
			return nil, err
		}
	}
	r.tools[id] = t
	r.byKey[key] = id
	return t, nil
}

// Get returns a tool by ID.
func (r *Registry) Get(id string) (*Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[id]
	return t, ok
}

// ByName returns a tool by tenant + name.
func (r *Registry) ByName(tenantID, name string) (*Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byKey[tenantID+"\x00"+name]
	if !ok {
		return nil, false
	}
	t, ok := r.tools[id]
	return t, ok
}

// List returns the tenant's tools, sorted by name, including revoked.
func (r *Registry) List(tenantID string) []*Tool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Tool
	for _, t := range r.tools {
		if t.TenantID == tenantID {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Revoke marks a tool revoked. A revoked tool can never be called
// again; re-registration under the same name is still refused, so a
// revoked description cannot be quietly replaced.
func (r *Registry) Revoke(id, tenantID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tools[id]
	if !ok {
		return ErrToolNotFound
	}
	if t.TenantID != tenantID {
		return ErrToolNotFound // do not leak cross-tenant existence
	}
	if r.store != nil {
		revoked := *t
		revoked.Revoked = true
		if err := r.store.PutTool(&revoked); err != nil {
			return err
		}
	}
	t.Revoked = true
	return nil
}

// Verify checks that the description and input schema the caller
// acted on match the registered tool. description == "" is a
// refusal, not a pass: the check cannot be dodged by omitting it.
func (r *Registry) Verify(tenantID, name, description string, inputSchema map[string]any) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byKey[tenantID+"\x00"+name]
	if !ok {
		return ErrToolNotFound
	}
	t := r.tools[id]
	if t.Revoked {
		return ErrToolRevoked
	}
	if description == "" {
		return ErrDescriptionRequired
	}
	if DescriptionHashFor(name, description, inputSchema) != t.DescriptionHash {
		return ErrDescriptionMismatch
	}
	return nil
}

// IssueCard signs an AgentCard for an agent and stores it. The card
// is valid until ValidUntil (callers set it; zero means already
// expired — IssueCard rejects it).
func (r *Registry) IssueCard(card AgentCard) (*SignedCard, error) {
	if card.AgentID == "" || card.Name == "" || card.URL == "" {
		return nil, fmt.Errorf("registry: agent card needs agent_id, name and url")
	}
	if card.ValidUntil.IsZero() || time.Now().After(card.ValidUntil) {
		return nil, fmt.Errorf("registry: agent card ValidUntil must be in the future")
	}
	sig := ed25519.Sign(r.priv, canonicalCardJSON(card))
	signed := &SignedCard{
		Card:      card,
		Signature: base64.StdEncoding.EncodeToString(sig),
		PublicKey: base64.StdEncoding.EncodeToString(r.pub),
	}
	r.mu.Lock()
	if r.store != nil {
		if err := r.store.PutCard(signed); err != nil {
			r.mu.Unlock()
			return nil, err
		}
	}
	r.cards[card.AgentID] = signed
	delete(r.revokedCards, card.AgentID) // re-issue clears a revocation
	r.mu.Unlock()
	return signed, nil
}

// Card returns the stored signed card for an agent.
func (r *Registry) Card(agentID string) (*SignedCard, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cards[agentID]
	return c, ok
}

// RevokeCard revokes an agent's signed card (v1.1). A revoked
// card never verifies again — VerifyCard refuses it, and the
// revocation is durable in the store, so it survives a restart.
// Re-issuing a card for the same agent clears the revocation.
func (r *Registry) RevokeCard(agentID, tenantID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cards[agentID]
	if !ok || c.Card.TenantID != tenantID {
		return ErrCardNotFound
	}
	if r.store != nil {
		if err := r.store.RevokeCard(agentID, tenantID); err != nil {
			return err
		}
	}
	r.revokedCards[agentID] = true
	c.Revoked = true
	return nil
}

// VerifyCard checks a signed card: it must be signed by this
// platform's key, the signature must verify over the canonical card
// JSON, and the card must not be expired. The embedded public key
// must equal this registry's key — a card signed by anyone else is
// rejected even if its own signature is self-consistent.
func (r *Registry) VerifyCard(signed *SignedCard) error {
	if signed == nil {
		return ErrCardNotFound
	}
	r.mu.RLock()
	revoked := r.revokedCards[signed.Card.AgentID]
	r.mu.RUnlock()
	if revoked || signed.Revoked {
		return ErrCardRevoked
	}
	if signed.PublicKey != base64.StdEncoding.EncodeToString(r.pub) {
		return ErrCardIssuer
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil {
		return ErrCardSignature
	}
	if !ed25519.Verify(r.pub, canonicalCardJSON(signed.Card), sig) {
		return ErrCardSignature
	}
	if time.Now().After(signed.Card.ValidUntil) {
		return ErrCardExpired
	}
	return nil
}

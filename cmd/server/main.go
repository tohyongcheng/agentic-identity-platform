// Command server runs the Agentic Identity Platform API + UI.
// Modes:
//
//	server — team server / BYOC deployment (default). Binds 0.0.0.0:8080.
//	local  — laptop mode (AIP_MODE=local or --mode=local). Binds
//	         127.0.0.1:8080 only, personal tenant, local vault key from
//	         the OS keychain where available. See docs/laptop.md.
//
// Env: AIP_ADDR, PORT (Railway / PaaS: honoured when AIP_ADDR is unset —
// see resolveAddr), AIP_DATA_DIR, AIP_MASTER_KEY (hex 32B), AIP_DEV_LOGIN,
// AIP_SESSION_SECRET, AIP_GATEWAY_KEY, AIP_TEAM_SERVER (local audit sync),
// AIP_OIDC_ISSUER / AIP_OIDC_CLIENT_ID / AIP_OIDC_CLIENT_SECRET,
// AIP_GITHUB_CLIENT_ID/SECRET, AIP_GOOGLE_CLIENT_ID/SECRET,
// AIP_SLACK_CLIENT_ID/SECRET, AIP_OAUTH_REDIRECT_URL,
// AIP_SCIM_TOKEN, AIP_SCIM_TENANT_ID, AIP_TEAM_SERVER,
// AIP_TEAM_SERVER_TOKEN, AIP_SYNC_TOKEN,
// AIP_DPOP_KEY (base64 32-byte Ed25519 seed; ephemeral per process
// when unset), AIP_PROOF_ENFORCE (true = require a DPoP proof on
// every exchange),
// AIP_SIEM_FILE, AIP_SIEM_WEBHOOK_URL, AIP_SIEM_WEBHOOK_TOKEN,
// NORTHFLANK_API_URL, NORTHFLANK_EGRESS_PROXY_URL, NORTHFLANK_API_TOKEN,
// DATABASE_URL (Postgres store; empty = file store), AIP_PDP
// (builtin|opa|cedar|cedar-full), AIP_OPA_URL, AIP_CEDAR_POLICIES (file),
// AIP_ATTESTOR (local|spire), SPIRE_AGENT_SOCKET,
// AIP_SSF_SECRET, AIP_SSF_RECEIVERS (comma-separated URLs),
// AIP_CARD_SIGNING_KEY (base64 32-byte Ed25519 seed for signed agent
// cards; ephemeral key when unset — see docs/tool-registry.md),
// E2B_API_KEY, DAYTONA_API_KEY, DAYTONA_OUTBOUND_PROXY_URL.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
	"github.com/tohyongcheng/agentic-identity-platform/internal/api"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/audit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auditsync"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/idempotency"
	"github.com/tohyongcheng/agentic-identity-platform/internal/idpcaep"
	"github.com/tohyongcheng/agentic-identity-platform/internal/localkeychain"
	"github.com/tohyongcheng/agentic-identity-platform/internal/oauthproviders"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/proof"
	"github.com/tohyongcheng/agentic-identity-platform/internal/ratelimit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/scim"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
	"github.com/tohyongcheng/agentic-identity-platform/internal/web"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// loadTLSConfig loads a TLS certificate/key pair for in-process TLS
// (v1.0, spec §10). It returns nil, nil when neither is configured
// (plain HTTP — the documented behind-a-proxy mode). Exactly one of
// cert/key is a configuration error: half-configured TLS must fail
// loudly at startup, never silently serve plain HTTP.
func loadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("TLS needs both AIP_TLS_CERT and AIP_TLS_KEY (got cert=%v key=%v)", certFile != "", keyFile != "")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS cert/key: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// resolveAddr picks the listen address. Precedence:
//  1. an explicit --addr / AIP_ADDR (always wins),
//  2. $PORT, set by Railway and other PaaS hosts (server mode binds
//     :$PORT, local mode binds 127.0.0.1:$PORT so laptop mode stays
//     localhost-only — see docs/laptop.md),
//  3. the :8080 / 127.0.0.1:8080 defaults.
//
// A non-numeric $PORT is ignored (falls back to 8080) rather than
// failing the whole server on a bad platform value.
func resolveAddr(mode, addrFlag string) string {
	if addrFlag != "" {
		return addrFlag
	}
	port := "8080"
	if p := os.Getenv("PORT"); p != "" {
		if _, err := strconv.Atoi(p); err == nil {
			port = p
		}
	}
	if mode == "local" {
		return "127.0.0.1:" + port
	}
	return ":" + port
}

func main() {
	mode := flag.String("mode", env("AIP_MODE", "server"), "server | local")
	addr := flag.String("addr", env("AIP_ADDR", ""), "listen address (default: $PORT if set, else :8080 server, 127.0.0.1:8080 local)")
	dataDir := flag.String("data-dir", env("AIP_DATA_DIR", ""), "data directory")
	tlsCert := flag.String("tls-cert", env("AIP_TLS_CERT", ""), "TLS certificate file (v1.0 in-process TLS; needs --tls-key too)")
	tlsKey := flag.String("tls-key", env("AIP_TLS_KEY", ""), "TLS private key file")
	flag.Parse()

	// TLS (v1.0): both files set => serve HTTPS directly; neither =>
	// plain HTTP behind a TLS-terminating proxy; one only => fatal.
	tlsCfg, err := loadTLSConfig(*tlsCert, *tlsKey)
	if err != nil {
		log.Fatalf("tls: %v", err)
	}

	if *mode != "server" && *mode != "local" {
		log.Fatalf("invalid mode %q (server|local)", *mode)
	}
	if *dataDir == "" {
		if *mode == "local" {
			home, _ := os.UserHomeDir()
			*dataDir = filepath.Join(home, ".aip", "data")
		} else {
			*dataDir = "./data"
		}
	}
	if *addr == "" {
		*addr = resolveAddr(*mode, "")
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatal(err)
	}

	// Observability (OTEL): disabled by default locally (no-op);
	// set OTEL_EXPORTER_OTLP_ENDPOINT to export traces/metrics,
	// or AIP_OTEL_STDOUT=true to print spans to stdout.
	// See docs/observability.md.
	obs, err := observability.Setup(context.Background(), observability.ConfigFromEnv())
	if err != nil {
		log.Fatalf("observability: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = obs.Shutdown(ctx)
	}()
	log.Printf("observability: enabled=%v exporter=%s endpoint=%s sampler=%s",
		obs.Enabled(), obs.Exporter(), observability.ConfigFromEnv().Endpoint, observability.ConfigFromEnv().Sampler)

	// Store selection (v0.2): DATABASE_URL set => Postgres (server
	// mode, durable); otherwise the in-memory + JSON file DB
	// (default, local/laptop mode). Both implement store.Store.
	// The store is opened before the vault so the Postgres store's
	// shared DEK store (v1.4) can be attached to the vault below.
	var db store.Store
	// idemStore is the Idempotency-Key replay store. Postgres
	// (v1.2) shares it across replicas, so a client retry replays
	// on any replica; the in-memory store is used otherwise.
	var idemStore idempotency.Store
	dsn := os.Getenv("DATABASE_URL")
	var sqlDB *sql.DB // shared-state pool for the v1.3 backends (rate limiter, revocation cache)
	if dsn != "" {
		pg, err := store.OpenPostgres(context.Background(), dsn)
		if err != nil {
			log.Fatalf("postgres store: %v", err)
		}
		db = pg
		idemStore = idempotency.NewPostgresStore(pg.Querier())
		log.Printf("store: postgres (DATABASE_URL set)")
		sqlDB, err = sql.Open("pgx", dsn)
		if err != nil {
			log.Fatalf("postgres pool: %v", err)
		}
	} else {
		fileDB := store.New(filepath.Join(*dataDir, "state.json"))
		if err := fileDB.Load(); err != nil {
			log.Fatal(err)
		}
		db = fileDB
	}

	// Vault key: in local mode prefer the OS keychain; in server mode use
	// AIP_MASTER_KEY (KMS-backed in production — see docs).
	//
	// Shared DEKs (v1.4): with a Postgres store, per-team DEKs are
	// persisted wrapped under the master key, so any replica can
	// decrypt a refresh token sealed by another replica. Without
	// Postgres (local/file mode) DEKs stay in memory only, as in
	// v0.4e — a restart invalidates stored ciphertexts.
	newVault := func(hexKey string) (*vault.Vault, error) {
		if pg, ok := db.(*store.PostgresStore); ok {
			return vault.NewWithStore(hexKey, pg.DEKStore())
		}
		return vault.New(hexKey)
	}
	var vlt *vault.Vault
	var keychainStatus string
	if *mode == "local" {
		kc := localkeychain.New(*dataDir)
		keychainStatus = kc.Status()
		key, err := kc.GetOrCreateMasterKey()
		if err != nil {
			log.Fatalf("local keychain: %v", err)
		}
		// Convert to hex for vault.New.
		hexKey := fmt.Sprintf("%x", key)
		vlt, err = newVault(hexKey)
		if err != nil {
			log.Fatal(err)
		}
		if _, ok := db.(*store.PostgresStore); ok {
			log.Printf("vault: shared DEK store (postgres)")
		}
	} else {
		var err error
		vlt, err = newVault(os.Getenv("AIP_MASTER_KEY"))
		if err != nil {
			log.Printf("vault: %v", err) // ephemeral dev key warning; still starts
			vlt, _ = newVault("")
		}
		if _, ok := db.(*store.PostgresStore); ok {
			log.Printf("vault: shared DEK store (postgres)")
		}
		keychainStatus = "n/a (server mode — use KMS/HSM, see docs)"
	}
	if err := seed(db); err != nil {
		log.Fatalf("seed: %v", err)
	}
	// Encrypt the seeded demo connection's refresh token with the real vault,
	// so the demo exchange exercises the full decrypt path.
	if c, ok := db.Connection("con_demo"); ok && c.EncryptedRefresh == "" {
		if enc, err := vlt.EncryptRefresh(c.TenantID, "demo-refresh-token"); err == nil {
			c.EncryptedRefresh = enc
			c.KeyID = vlt.KeyID()
			_ = db.PutConnection(c)
		}
	}
	_ = db.Save()

	// Real OAuth providers (v0.3): GitHub / Google / Slack, each
	// registered only when its client credentials are configured.
	// The demo provider stays for the seeded demo connection only.
	oauthRedirect := env("AIP_OAUTH_REDIRECT_URL", "http://localhost:8080/auth/oauth/callback")
	brokerProviders := map[string]broker.Provider{"demo": broker.DemoProvider{}}
	oauthProviders := map[string]*oauthproviders.Provider{}
	if id, sec := os.Getenv("AIP_GITHUB_CLIENT_ID"), os.Getenv("AIP_GITHUB_CLIENT_SECRET"); id != "" && sec != "" {
		p := oauthproviders.NewGitHub(id, sec, oauthRedirect)
		brokerProviders["github"] = p
		oauthProviders["github"] = p
		log.Printf("oauth provider configured: github")
	}
	if id, sec := os.Getenv("AIP_GOOGLE_CLIENT_ID"), os.Getenv("AIP_GOOGLE_CLIENT_SECRET"); id != "" && sec != "" {
		p := oauthproviders.NewGoogle(id, sec, oauthRedirect)
		brokerProviders["google"] = p
		oauthProviders["google"] = p
		log.Printf("oauth provider configured: google")
	}
	if id, sec := os.Getenv("AIP_SLACK_CLIENT_ID"), os.Getenv("AIP_SLACK_CLIENT_SECRET"); id != "" && sec != "" {
		p := oauthproviders.NewSlack(id, sec, oauthRedirect)
		brokerProviders["slack"] = p
		oauthProviders["slack"] = p
		log.Printf("oauth provider configured: slack")
	}
	// Provider-side revocation (v1.2): the same OAuth providers
	// that mint tokens also revoke refresh tokens upstream when a
	// grant is revoked. A provider with no client credentials is
	// never registered, so its grants stay local-only.
	revokers := map[string]broker.TokenRevoker{}
	for name, p := range oauthProviders {
		revokers[name] = p
	}
	br := &broker.Broker{
		DB: db, Vault: vlt, Obs: obs,
		Providers: brokerProviders,
		Revokers:  revokers,
		Policies: func(tenantID string) []*store.Policy {
			return db.ListPolicies(tenantID)
		},
	}
	// Daily quotas: enforced by the broker through the store's
	// atomic QuotaReserve (v1.2, spec §7) — db.QuotaReserve on the
	// Store interface — so every replica enforces the same ceiling
	// from Postgres (or the in-process counters of the file DB in
	// local mode). The v1.1 QuotaBackend Counts/Increment seam
	// remains on the store for direct reads; the broker no longer
	// goes through it.

	// Secret providers — free / open source only, no paid tier.
	// Default is the built-in local vault; Infisical (MIT core),
	// OpenBao (MPL) and cloud managers are registered when configured
	// via env (see docs/secrets.md). AIP_SECRET_PROVIDER selects the
	// default (default "local").
	secretProviders := []secrets.SecretProvider{secrets.NewLocalVaultProvider(vlt)}
	if u, tok, proj := os.Getenv("AIP_INFISICAL_URL"), os.Getenv("AIP_INFISICAL_TOKEN"), os.Getenv("AIP_INFISICAL_PROJECT_ID"); u != "" && tok != "" && proj != "" {
		secretProviders = append(secretProviders, secrets.NewInfisicalProvider(u, tok, proj, env("AIP_INFISICAL_ENV", "prod")))
		log.Printf("secret provider configured: infisical (MIT core, self-hosted)")
	}
	if addr, tok := os.Getenv("AIP_OPENBAO_ADDR"), os.Getenv("AIP_OPENBAO_TOKEN"); addr != "" && tok != "" {
		ob := secrets.NewOpenBaoProvider(addr, tok)
		ob.DynamicMount = os.Getenv("AIP_OPENBAO_DYNAMIC_MOUNT")
		ob.Namespace = os.Getenv("AIP_OPENBAO_NAMESPACE")
		secretProviders = append(secretProviders, ob)
		log.Printf("secret provider configured: openbao (MPL)")
	}
	defSecretProvider := env("AIP_SECRET_PROVIDER", "local")
	secretRegistry := secrets.NewRegistry(defSecretProvider, secretProviders...)
	br.Secrets = secretRegistry

	providers := map[string]*auth.Provider{}
	if iss := os.Getenv("AIP_OIDC_ISSUER"); iss != "" {
		p := &auth.Provider{
			Name: "generic", Issuer: iss,
			ClientID:     os.Getenv("AIP_OIDC_CLIENT_ID"),
			ClientSecret: os.Getenv("AIP_OIDC_CLIENT_SECRET"),
			RedirectURL:  env("AIP_OIDC_REDIRECT_URL", "http://localhost:8080/auth/callback"),
		}
		if err := p.Discover(); err != nil {
			log.Printf("OIDC discovery failed for %s: %v (OIDC login disabled)", iss, err)
		} else {
			providers["generic"] = p
			providers["entra"] = p
			providers["okta"] = p
			providers["google"] = p
			log.Printf("OIDC provider configured: %s", iss)
		}
	}

	// PDP selection (v0.2, cedar-full in v1.5): builtin (default),
	// opa, cedar (JSON subset), or cedar-full (real Cedar language
	// policies via cedar-go, AIP_CEDAR_POLICIES points at a .cedar
	// file). A misconfigured PDP is fatal — fail closed, never
	// silently fall back to a different engine.
	var pdp policy.PDP
	{
		var cedarPolicies []byte
		if path := os.Getenv("AIP_CEDAR_POLICIES"); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				log.Fatalf("cedar policies: %v", err)
			}
			cedarPolicies = b
		}
		var err error
		pdp, err = policy.PDPFor(env("AIP_PDP", "builtin"), os.Getenv("AIP_OPA_URL"), cedarPolicies)
		if err != nil {
			log.Fatalf("pdp: %v", err)
		}
		log.Printf("pdp: %s", pdp.Name())
	}
	br.PDP = pdp

	// Rate limiter selection (v1.3, spec §10/§13):
	// AIP_RATE_LIMIT_STORE=memory|postgres|redis. Default is
	// postgres when DATABASE_URL is set (shared across replicas —
	// a per-agent ceiling is enforced once, not once per replica)
	// and memory otherwise (local mode, single process). Redis
	// needs AIP_REDIS_ADDR (default 127.0.0.1:6379).
	switch env("AIP_RATE_LIMIT_STORE", func() string {
		if sqlDB != nil {
			return "postgres"
		}
		return "memory"
	}()) {
	case "memory":
		br.RateLimiter = ratelimit.New()
		log.Printf("rate limiter: memory (per-replica ceilings)")
	case "postgres":
		if sqlDB == nil {
			log.Fatalf("AIP_RATE_LIMIT_STORE=postgres needs DATABASE_URL")
		}
		br.RateLimiter = ratelimit.NewPostgresLimiter(sqlDB)
		log.Printf("rate limiter: postgres (shared across replicas)")
	case "redis":
		br.RateLimiter = ratelimit.NewRedisLimiter(env("AIP_REDIS_ADDR", "127.0.0.1:6379"))
		log.Printf("rate limiter: redis (shared across replicas)")
	default:
		log.Fatalf("unknown rate limit store %q (memory|postgres|redis)", env("AIP_RATE_LIMIT_STORE", ""))
	}

	// DPoP proof tokens (v0.4b, spec §5): one Ed25519 keypair mints
	// the proofs the broker issues and verifies the proofs the
	// gateway presents. AIP_DPOP_KEY is a base64 32-byte seed for
	// a stable key across restarts; unset means an ephemeral
	// keypair (proofs verify within this process only — fine,
	// they live ≤60s). AIP_PROOF_ENFORCE=true requires a proof on
	// every exchange; default off, so existing gateway clients
	// keep working while they adopt proofs. The gateway always
	// verifies the broker-issued proof before injecting a token.
	{
		var dpop *proof.DPoP
		var err error
		if seedB64 := os.Getenv("AIP_DPOP_KEY"); seedB64 != "" {
			seed, derr := base64.StdEncoding.DecodeString(seedB64)
			if derr != nil {
				seed, derr = base64.RawURLEncoding.DecodeString(seedB64)
			}
			if derr != nil {
				log.Fatalf("AIP_DPOP_KEY: %v", derr)
			}
			dpop, err = proof.NewDPoPFromSeed(seed)
			if err != nil {
				log.Fatalf("AIP_DPOP_KEY: %v", err)
			}
			log.Printf("dpop: key from AIP_DPOP_KEY (stable across restarts)")
		} else {
			dpop, err = proof.NewDPoP()
			if err != nil {
				log.Fatalf("dpop: %v", err)
			}
			log.Printf("dpop: ephemeral keypair (proofs verify within this process only)")
		}
		br.ProofIssuer = dpop
		br.ProofVerifier = dpop
		br.EnforceProof = env("AIP_PROOF_ENFORCE", "false") == "true"
		log.Printf("dpop: proof enforcement on exchange: %v", br.EnforceProof)
	}

	// Attestor selection (v0.2, real SPIRE client in v0.4d): "" = none
	// (v0.1 behaviour), "local" = dev attestor (labelled, not real
	// attestation), "spire" = real SPIRE Workload API gRPC client
	// (go-spiffe) against the agent socket.
	var attestor attest.Attestor
	var remoteAttestor attest.RemoteAttestor
	switch env("AIP_ATTESTOR", "") {
	case "":
		// No attestation enforcement.
	case "local":
		attestor = attest.LocalAttestor{}
	case "spire":
		attestor = attest.NewSpireAttestorFromEnv()
	case "spire-server":
		// No local attestor: this replica attests only through
		// the SPIRE server (cross-host hops, v1.3).
		sa, err := attest.NewSpireServerAttestorFromEnv()
		if err != nil {
			log.Fatalf("spire-server attestor: %v", err)
		}
		remoteAttestor = sa
		log.Printf("remote attestor: spire-server")
	default:
		log.Fatalf("unknown attestor %q (local|spire|spire-server)", env("AIP_ATTESTOR", ""))
	}
	if attestor != nil {
		br.Attestor = attestor
		log.Printf("attestor: %s", attestor.Name())
	}
	// Remote attestor selection (v1.3, spec §5), independent of
	// the local attestor: AIP_REMOTE_ATTESTOR=spire-server|http-peer.
	// http-peer asks peer AIP servers (POST /v1/attest/remote) with
	// the AIP_ATTEST_PEER_TOKEN bearer token.
	if remoteAttestor == nil {
		switch env("AIP_REMOTE_ATTESTOR", "") {
		case "":
		case "spire-server":
			sa, err := attest.NewSpireServerAttestorFromEnv()
			if err != nil {
				log.Fatalf("spire-server attestor: %v", err)
			}
			remoteAttestor = sa
			log.Printf("remote attestor: spire-server")
		case "http-peer":
			remoteAttestor = attest.NewHTTPPeerAttestor(os.Getenv("AIP_ATTEST_PEER_TOKEN"))
			log.Printf("remote attestor: http-peer")
		default:
			log.Fatalf("unknown remote attestor %q (spire-server|http-peer)", env("AIP_REMOTE_ATTESTOR", ""))
		}
	}
	if remoteAttestor != nil {
		br.RemoteAttestor = remoteAttestor
	}

	// SSF/CAEP revocation signals (v0.4d): the broker transmits a
	// signed CAEP event on every revoke; local consumers (the
	// revocation cache, and the broker itself for inbound signals)
	// apply it, and HTTP transmitters forward it to configured
	// receivers (other control planes, IdP, SIEM). The shared HMAC
	// secret (AIP_SSF_SECRET) signs/verifies SETs; without it the
	// receiver refuses all signals and outbound SETs cannot be
	// signed, so the hub still works in-process only.
	sigHub := &signals.Hub{}
	// Shared revocation cache (v1.3): with Postgres, revocations
	// are recorded in the shared revocations table, so a revoke on
	// one replica is honoured immediately by every other replica
	// — even one that missed the SSF signal. Without Postgres the
	// in-process cache is the local-mode behaviour.
	var sharedRevocations *signals.SharedRevocationCache
	if sqlDB != nil {
		sharedRevocations = signals.NewSharedRevocationCache(signals.NewPostgresRevocationBackend(sqlDB))
		br.Revocations = sharedRevocations
		log.Printf("revocation cache: postgres (shared across replicas)")
		sigHub.AddConsumer(sharedRevocations)
	} else {
		revCache := signals.NewRevocationCache()
		sigHub.AddConsumer(revCache)
	}
	sigHub.AddConsumer(signals.FuncConsumer{ConsumerName: "broker", Fn: func(ctx context.Context, ev signals.Event) error {
		_, err := br.RevokeFromSignal(ev.Subject.Kind, ev.Subject.ID, ev.Reason)
		return err
	}})
	ssfSecret := []byte(os.Getenv("AIP_SSF_SECRET"))
	if len(ssfSecret) > 0 {
		for _, u := range strings.Split(os.Getenv("AIP_SSF_RECEIVERS"), ",") {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			sigHub.AddTransmitter(&signals.HTTPTransmitter{URL: u, Secret: ssfSecret})
			log.Printf("ssf receiver: %s", u)
		}
	} else {
		log.Printf("ssf: no AIP_SSF_SECRET — signals work in-process only, receiver refuses SETs")
	}
	br.Signals = sigHub
	// Persistent SSF/CAEP stores (v1.1): in server mode with
	// Postgres, replayed SETs are remembered and failed
	// transmissions are retried from the shared outbox by any
	// replica; in local mode the hub uses its in-memory stores.
	if pg, ok := db.(*store.PostgresStore); ok {
		sigHub.Replay = pg.SignalReplayStore()
		sigHub.Outbox = pg.SignalOutboxStore()
		go sigHub.RetryLoop(context.Background(), 10*time.Second)
		log.Printf("ssf: persistent replay + outbox (postgres)")
	}

	// IdP CAEP receiver profiles (v1.2): Entra, Okta and Google act
	// as SSF transmitters and push signed SETs to
	// POST /v1/signals/idp/{provider}. A provider with no profile
	// configured refuses all signals. Per-provider overrides:
	// AIP_CAEP_<NAME>_ISSUER / _JWKS_URL / _AUDIENCE (NAME =
	// ENTRA, OKTA, GOOGLE). See docs/revocation.md.
	idpVerifiers := map[string]*idpcaep.Verifier{}
	for _, prof := range idpcaep.DefaultProfiles(os.Getenv("AIP_CAEP_ENTRA_TENANT"), os.Getenv("AIP_CAEP_OKTA_DOMAIN")) {
		upper := strings.ToUpper(prof.Name)
		if v := os.Getenv("AIP_CAEP_" + upper + "_ISSUER"); v != "" {
			prof.Issuer = v
		}
		if v := os.Getenv("AIP_CAEP_" + upper + "_JWKS_URL"); v != "" {
			prof.JWKSURL = v
		}
		if v := os.Getenv("AIP_CAEP_" + upper + "_AUDIENCE"); v != "" {
			prof.Audience = v
		}
		// Google is opt-in (RISC, not full CAEP); Entra/Okta are
		// on whenever their tenant/domain is configured.
		if prof.Name == "google" && os.Getenv("AIP_CAEP_GOOGLE_ENABLED") != "true" {
			continue
		}
		idpVerifiers[prof.Name] = idpcaep.NewVerifier(prof)
		log.Printf("idp caep: %s issuer %s", prof.Name, prof.Issuer)
	}

	// SVID rotation watcher (v0.4d): when attesting via SPIRE, watch
	// the agent's X.509 context stream in the background and log
	// rotations, so a long-lived session survives SVID rotation.
	if attestor != nil && attestor.Name() == "spire" {
		if sa, ok := attestor.(*attest.SpireAttestor); ok {
			if api, ok := sa.API.(*attest.SpireWorkloadAPI); ok {
				cache := attest.NewSVIDCache()
				cache.OnRotate = func(id string, old, new attest.SVID) {
					log.Printf("spire: SVID rotated for %s (was exp %s, now exp %s)", id, old.ExpiresAt, new.ExpiresAt)
				}
				go func() {
					if err := cache.Watch(context.Background(), api); err != nil {
						log.Printf("spire: SVID watch ended: %v", err)
					}
				}()
			}
		}
	}

	// SCIM 2.0 (v0.3): configured only when a bearer token and a
	// tenant are set. Deprovisioning cascades through broker.Revoke.
	var scimSvc *scim.Service
	if tok, tenantID := os.Getenv("AIP_SCIM_TOKEN"), os.Getenv("AIP_SCIM_TENANT_ID"); tok != "" && tenantID != "" {
		scimSvc = &scim.Service{DB: db, Token: tok, TenantID: tenantID, Obs: obs,
			Revoker: func(kind, id, reason string) (int, error) { return br.Revoke(kind, id, reason) }}
		log.Printf("scim configured for tenant %s", tenantID)
	} else if tok != "" || tenantID != "" {
		log.Printf("scim partially configured (need both AIP_SCIM_TOKEN and AIP_SCIM_TENANT_ID); SCIM disabled")
	}

	// Audit sync (v0.3): local mode pushes to the team server.
	var auditSync *auditsync.Syncer
	if ts := os.Getenv("AIP_TEAM_SERVER"); ts != "" {
		auditSync = &auditsync.Syncer{DB: db, TeamServerURL: ts, Token: os.Getenv("AIP_TEAM_SERVER_TOKEN"), Obs: obs,
			WatermarkPath: filepath.Join(*dataDir, "audit-sync.json")}
		auditSync.LoadWatermark()
		log.Printf("audit sync configured: team server %s", ts)
	}

	// SIEM export (v0.4c, spec §11): near-real-time export of the
	// chained audit log. AIP_SIEM_FILE appends JSONL; AIP_SIEM_WEBHOOK_URL
	// POSTs each event (AIP_SIEM_WEBHOOK_TOKEN as bearer). Both may be
	// set. Export is best-effort — a dead sink never blocks the call
	// that produced the event; POST /v1/audit/export-now re-sends.
	var siemSinks []store.AuditExporter
	if f := os.Getenv("AIP_SIEM_FILE"); f != "" {
		siemSinks = append(siemSinks, &audit.FileSink{Path: f})
		log.Printf("siem export: file %s", f)
	}
	if u := os.Getenv("AIP_SIEM_WEBHOOK_URL"); u != "" {
		siemSinks = append(siemSinks, &audit.WebhookSink{URL: u, Token: os.Getenv("AIP_SIEM_WEBHOOK_TOKEN"), RetryOnce: true})
		log.Printf("siem export: webhook %s", u)
	}
	var siemExporter store.AuditExporter
	if len(siemSinks) == 1 {
		siemExporter = &audit.CountingExporter{Inner: siemSinks[0]}
	} else if len(siemSinks) > 1 {
		siemExporter = &audit.CountingExporter{Inner: &audit.MultiExporter{Sinks: siemSinks}}
	}
	if siemExporter != nil {
		db.SetAuditExporter(siemExporter)
	}
	// Tool/agent registry (v0.5b): description-hash verification +
	// signed agent cards. The card-signing key is stable only when
	// AIP_CARD_SIGNING_KEY (base64 32-byte seed) is set; otherwise
	// an ephemeral key is used and cards do not survive a restart.
	var cardSeed []byte
	if s := os.Getenv("AIP_CARD_SIGNING_KEY"); s != "" {
		if seed, err := base64.StdEncoding.DecodeString(s); err == nil && len(seed) == 32 {
			cardSeed = seed
		} else {
			log.Printf("AIP_CARD_SIGNING_KEY is not base64 32 bytes — using an ephemeral card-signing key")
		}
	}
	toolRegistry := registry.New(cardSeed)
	// Registry persistence (v1.1): in server mode with Postgres,
	// tools and agent cards are loaded from the shared registry
	// tables at startup and written through on every change, so
	// they survive a restart; in local mode the registry stays
	// in-memory.
	if pg, ok := db.(*store.PostgresStore); ok {
		if err := toolRegistry.SetStore(pg.RegistryStore()); err != nil {
			log.Printf("registry: failed to load from postgres: %v", err)
		} else {
			log.Printf("registry: postgres-backed")
		}
	}

	// Idempotency: idemStore was wired above — Postgres-backed
	// (idempotency.PostgresStore over pg.Querier()) when
	// DATABASE_URL is set, otherwise nil and api.Server falls back
	// to the in-memory store. A retry routed to another replica
	// replays from the shared idempotency_keys table (v1.1/v1.2).

	srv := &api.Server{
		DB: db, Vault: vlt, Broker: br, PDP: pdp, Attestor: attestor,
		Sessions: auth.NewSessionManager(os.Getenv("AIP_SESSION_SECRET")),
		Adapters: adapters.NewRegistry(
			adapters.NewLocalAdapter(filepath.Join(*dataDir, "sandboxes")),
			adapters.NewDockerFromEnv(),
			adapters.NewNorthflankFromEnv(),
			adapters.NewE2BFromEnv(),
			adapters.NewDaytonaFromEnv(),
			adapters.NewModalFromEnv(),
			adapters.NewVercelFromEnv(),
			adapters.NewCloudflareFromEnv(),
			adapters.NewMicrosandboxFromEnv(),
		),
		Providers:       providers,
		OAuthProviders:  oauthProviders,
		SCIM:            scimSvc,
		AuditSync:       auditSync,
		SyncToken:       os.Getenv("AIP_SYNC_TOKEN"),
		SIEMExporter:    siemExporter,
		DevLoginEnabled: env("AIP_DEV_LOGIN", "true") == "true",
		Mode:            *mode,
		TeamServer:      os.Getenv("AIP_TEAM_SERVER"),
		GatewayKey:      os.Getenv("AIP_GATEWAY_KEY"),
		KeychainStatus:  keychainStatus,
		Secrets:         secretRegistry,
		Signals:         sigHub,
		IdPCAEP:         idpVerifiers,
		SSFSecret:       ssfSecret,
		AttestPeerToken: os.Getenv("AIP_ATTEST_PEER_TOKEN"),
		Registry:        toolRegistry,
		Obs:             obs,
		Idempotency:     idemStore,
	}

	mux := http.NewServeMux()
	srv.Routes(mux)
	// UI + static assets (same API, same UI, local or server).
	mux.Handle("/ui", web.Handler())
	mux.Handle("/static/", web.Handler())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	// OpenAPI spec.
	mux.HandleFunc("/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile("openapi.yaml")
		if err != nil {
			http.Error(w, "openapi.yaml not found (run from repo root)", 500)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(b)
	})
	// Save state on every mutation is expensive; save every 30s.
	go func() {
		for range time.Tick(30 * time.Second) {
			_ = db.Save()
		}
	}()
	// Audit sync (local mode): push queued audit events to the team
	// server every 60s when configured. Failures are logged and
	// retried — the watermark only advances on success.
	if auditSync != nil {
		go func() {
			for range time.Tick(60 * time.Second) {
				if n, err := auditSync.Sync(context.Background()); err != nil {
					log.Printf("audit sync: %v", err)
				} else if n > 0 {
					log.Printf("audit sync: pushed %d events", n)
				}
			}
		}()
	}

	log.Printf("agentic-identity-platform v%s mode=%s addr=%s data=%s keychain=%s", observability.Version, *mode, *addr, *dataDir, keychainStatus)
	if *mode == "local" {
		log.Printf("LOCAL MODE: bound to localhost only. Laptop is a trusted device, not a sandbox host — see docs/laptop.md")
	}
	// Serve through the OTEL middleware: every request gets a
	// trace span (parent of broker/gateway/SCIM spans) and metrics.
	// Graceful shutdown on SIGINT/SIGTERM so the OTEL batcher
	// flushes spans/metrics — a plain kill -TERM without this
	// would drop buffered telemetry (the deferred obs.Shutdown
	// only runs on a normal return from main).
	httpSrv := &http.Server{Addr: *addr, Handler: obs.Middleware(mux), TLSConfig: tlsCfg}
	go func() {
		var err error
		if tlsCfg != nil {
			log.Printf("tls: enabled (in-process, min TLS 1.2)")
			err = httpSrv.ListenAndServeTLS("", "")
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Printf("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}

// seed creates the demo tenant/team/users/agent/grant/policy/connection
// on first run only. Demo data is clearly labelled and deletable.
func seed(db store.Store) error {
	if len(db.ListTenants()) > 0 {
		return nil
	}
	now := time.Now()
	tnt := &store.Tenant{ID: "tnt_demo", Name: "Acme (demo)", Slug: "acme", CreatedAt: now}
	if err := db.PutTenant(tnt); err != nil {
		return err
	}
	team := &store.Team{ID: "team_demo", TenantID: tnt.ID, Name: "Platform"}
	if err := db.PutTeam(team); err != nil {
		return err
	}
	admin := &store.User{ID: "usr_admin", TenantID: tnt.ID, TeamID: team.ID, Email: "admin@acme.example", Name: "Demo Admin", Role: store.RoleTenantAdmin}
	user := &store.User{ID: "usr_user", TenantID: tnt.ID, TeamID: team.ID, Email: "user@acme.example", Name: "Demo User", Role: store.RoleUser}
	if err := db.PutUser(admin); err != nil {
		return err
	}
	if err := db.PutUser(user); err != nil {
		return err
	}
	agent := &store.Agent{ID: "agt_demo", TenantID: tnt.ID, TeamID: team.ID, Name: "code-reviewer",
		SPIFFEID: "spiffe://acme.example/agents/code-reviewer", OwnerUserID: user.ID,
		Capabilities: []string{"repo:read"}, CreatedAt: now}
	if err := db.PutAgent(agent); err != nil {
		return err
	}
	// Demo connection: provider "demo", refresh token is a placeholder.
	// The vault encrypts it; the demo provider ignores it and mints demo_at_*.
	if err := db.PutConnection(&store.Connection{ID: "con_demo", TenantID: tnt.ID, UserID: user.ID,
		Provider: "demo", Scopes: []string{"repo:read"}, CreatedAt: now}); err != nil {
		return err
	}
	if err := db.PutGrant(&store.Grant{ID: "grt_demo", TenantID: tnt.ID, UserID: user.ID, AgentID: agent.ID,
		PermissionSet: "Read GitHub issues", Permissions: []string{"repo:read"},
		Services: []string{"api.github.com"}, ExpiresAt: now.AddDate(0, 0, 90), CreatedAt: now}); err != nil {
		return err
	}
	if err := db.PutPolicy(&store.Policy{ID: "pol_demo", TenantID: tnt.ID, Name: "demo-policy",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com", "httpbin.org"},
		HighImpactTools:    []string{"email.send", "money.spend", "repo.delete"},
		MaxCallsPerSession: 100, Enabled: true}); err != nil {
		return err
	}
	return db.PutSession(&store.Session{ID: "ses_demo", AgentID: agent.ID, TenantID: tnt.ID, UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
}

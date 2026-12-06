// Command token-socket serves one AIP grant's exchange tokens over a
// private Unix socket in Omnigent's credential-broker protocol
// (GET /token, plain-text body). It runs next to the Omnigent server
// — the trusted parent — never inside the sandbox, and it holds no
// refresh token and no vault key: every token comes from
// POST /v1/exchange on the shared AIP broker.
//
// Usage:
//
//	token-socket --socket /run/aip/<session>/broker.sock \
//	  --broker-url https://aip-gateway.internal:8080 \
//	  --grant-id grt_... --agent-id agt_... --session-id ses_... \
//	  --audience api.github.com
//
// Auth to the broker is the gateway key (AIP_GATEWAY_KEY, production)
// or a login session cookie (--cookie-file, a curl Netscape jar, or
// AIP_SESSION_COOKIE). Every flag also has an AIP_TOKEN_* env var.
// The socket is created 0600 and removed on shutdown; a mint failure
// is a 503 and never serves a stale token.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/tokensocket"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// cookieFromJar reads the aip_session cookie for the broker host out
// of a curl Netscape-format cookie jar (the verify harness writes
// one). The cookie value is a session token, so it is never logged.
// Note: curl prefixes HttpOnly cookies with "#HttpOnly_" — those
// lines are real cookies, not comments.
func cookieFromJar(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "#HttpOnly_") {
			line = strings.TrimPrefix(line, "#HttpOnly_")
		} else if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) >= 7 && fields[5] == "aip_session" {
			return fields[6]
		}
	}
	return ""
}

func main() {
	socketPath := flag.String("socket", env("AIP_TOKEN_SOCKET", ""), "Unix socket path to serve, e.g. /run/aip/<session>/broker.sock")
	brokerURL := flag.String("broker-url", env("AIP_BROKER_URL", "http://127.0.0.1:8080"), "shared AIP broker base URL")
	gatewayKey := flag.String("gateway-key", env("AIP_GATEWAY_KEY", ""), "AIP gateway key (production auth)")
	sessionCookie := flag.String("session-cookie", env("AIP_SESSION_COOKIE", ""), "aip_session cookie value (dev/harness auth)")
	cookieFile := flag.String("cookie-file", env("AIP_TOKEN_COOKIE_FILE", ""), "curl cookie jar to read aip_session from")
	grantID := flag.String("grant-id", env("AIP_TOKEN_GRANT_ID", ""), "AIP grant id for this session")
	agentID := flag.String("agent-id", env("AIP_TOKEN_AGENT_ID", ""), "AIP agent id for this session")
	sessionID := flag.String("session-id", env("AIP_TOKEN_SESSION_ID", ""), "Omnigent/AIP session id")
	audience := flag.String("audience", env("AIP_TOKEN_AUDIENCE", "api.github.com"), "token audience, e.g. api.github.com")
	permissionSet := flag.String("permission-set", env("AIP_TOKEN_PERMISSION_SET", ""), "requested permission set (must equal the grant's)")
	tool := flag.String("tool", env("AIP_TOKEN_TOOL", "http.fetch"), "tool name for the exchange")
	flag.Parse()

	cookie := *sessionCookie
	if cookie == "" && *cookieFile != "" {
		cookie = cookieFromJar(*cookieFile)
	}
	var missing []string
	if *socketPath == "" {
		missing = append(missing, "--socket")
	}
	if *grantID == "" {
		missing = append(missing, "--grant-id")
	}
	if *agentID == "" {
		missing = append(missing, "--agent-id")
	}
	if *audience == "" {
		missing = append(missing, "--audience")
	}
	if *gatewayKey == "" && cookie == "" {
		missing = append(missing, "--gateway-key or --session-cookie/--cookie-file")
	}
	if len(missing) > 0 {
		log.Fatalf("token-socket: missing required: %s", strings.Join(missing, ", "))
	}

	minter := &tokensocket.ExchangeMinter{
		BrokerURL:     *brokerURL,
		GatewayKey:    *gatewayKey,
		SessionCookie: cookie,
		GrantID:       *grantID,
		AgentID:       *agentID,
		SessionID:     *sessionID,
		Audience:      *audience,
		PermissionSet: *permissionSet,
		Tool:          *tool,
		HTTPClient:    &http.Client{Timeout: tokensocket.BrokerTimeout},
	}
	srv := tokensocket.NewServer(*socketPath, minter)
	if err := srv.Start(); err != nil {
		log.Fatalf("token-socket: %v", err)
	}
	log.Printf("token-socket: serving grant %s audience %s on %s (broker %s)", *grantID, *audience, *socketPath, *brokerURL)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	srv.Stop()
	// Give in-flight reads a moment to finish; the socket file is
	// already removed, so no new consumer can connect.
	time.Sleep(100 * time.Millisecond)
	log.Printf("token-socket: stopped")
}

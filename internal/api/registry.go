package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// --- tool registry (v0.5b) ---

func (s *Server) requireRegistry(w http.ResponseWriter) bool {
	if s.Registry == nil {
		writeErr(w, 501, "registry_not_configured", "tool registry is not configured on this server")
		return false
	}
	return true
}

func (s *Server) createTool(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	var body struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"input_schema"`
		Audience    string         `json:"audience"`
		Version     string         `json:"version"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	t, err := s.Registry.Register(NewID("tool"), u.TenantID, body.Name, body.Description, body.InputSchema, body.Audience, body.Version, u.Email)
	if err != nil {
		if errors.Is(err, registry.ErrDuplicateTool) {
			writeErr(w, 409, "duplicate_tool", err.Error())
			return
		}
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	s.audit(u, u.TenantID, "tool_register", "allow", t.Name+" hash="+t.DescriptionHash)
	writeJSON(w, 201, t)
}

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	writeJSON(w, 200, map[string]any{"tools": s.Registry.List(u.TenantID)})
}

func (s *Server) getTool(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/tools/")
	if strings.HasSuffix(id, "/revoke") {
		id = strings.TrimSuffix(id, "/revoke")
	}
	t, ok := s.Registry.Get(id)
	if !ok || t.TenantID != u.TenantID {
		writeErr(w, 404, "tool_not_found", "no such tool")
		return
	}
	writeJSON(w, 200, t)
}

func (s *Server) revokeTool(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/tools/"), "/revoke")
	if err := s.Registry.Revoke(id, u.TenantID); err != nil {
		writeErr(w, 404, "tool_not_found", "no such tool")
		return
	}
	s.audit(u, u.TenantID, "tool_revoke", "allow", id)
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// --- signed agent cards (v0.5b, A2A) ---

func (s *Server) issueAgentCard(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleAgentOwner)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	agentID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agents/"), "/card")
	agent, ok := s.DB.Agent(agentID)
	if !ok || agent.TenantID != u.TenantID {
		writeErr(w, 404, "agent_not_found", "no such agent")
		return
	}
	if u.Role == store.RoleAgentOwner && agent.OwnerUserID != u.ID {
		writeErr(w, 403, "forbidden", "only the agent owner may issue its card")
		return
	}
	var body struct {
		URL          string   `json:"url"`
		Description  string   `json:"description"`
		Version      string   `json:"version"`
		Capabilities []string `json:"capabilities"`
		Skills       []string `json:"skills"`
		ValidDays    int      `json:"valid_days"`
	}
	if err := s.decode(r, &body); err != nil || body.URL == "" {
		writeErr(w, 400, "bad_request", "url required")
		return
	}
	if body.ValidDays <= 0 || body.ValidDays > 365 {
		body.ValidDays = 90
	}
	if body.Description == "" {
		body.Description = agent.Name
	}
	if len(body.Capabilities) == 0 {
		body.Capabilities = agent.Capabilities
	}
	signed, err := s.Registry.IssueCard(registry.AgentCard{
		AgentID: agent.ID, TenantID: agent.TenantID, Name: agent.Name,
		Description: body.Description, URL: body.URL, Version: body.Version,
		Capabilities: body.Capabilities, Skills: body.Skills,
		ValidUntil: time.Now().AddDate(0, 0, body.ValidDays),
	})
	if err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	s.audit(u, u.TenantID, "agent_card_issue", "allow", agent.ID)
	writeJSON(w, 201, signed)
}

// revokeAgentCard revokes an agent's signed card (v1.1): the
// card never verifies again, and the revocation is durable.
// Tenant Admin / SecOps / the agent owner only.
func (s *Server) revokeAgentCard(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleAgentOwner)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	agentID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agents/"), "/card/revoke")
	agent, ok := s.DB.Agent(agentID)
	if !ok || agent.TenantID != u.TenantID {
		writeErr(w, 404, "agent_not_found", "no such agent")
		return
	}
	if u.Role == store.RoleAgentOwner && agent.OwnerUserID != u.ID {
		writeErr(w, 403, "forbidden", "only the agent owner may revoke its card")
		return
	}
	if err := s.Registry.RevokeCard(agentID, u.TenantID); err != nil {
		writeErr(w, 404, "card_not_found", err.Error())
		return
	}
	s.audit(u, u.TenantID, "agent_card_revoke", "allow", agentID)
	writeJSON(w, 200, map[string]any{"ok": true, "agent_id": agentID})
}

func (s *Server) getAgentCard(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil || !s.requireRegistry(w) {
		return
	}
	agentID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agents/"), "/card")
	agent, ok := s.DB.Agent(agentID)
	if !ok || agent.TenantID != u.TenantID {
		writeErr(w, 404, "agent_not_found", "no such agent")
		return
	}
	signed, ok := s.Registry.Card(agentID)
	if !ok {
		writeErr(w, 404, "card_not_found", "no signed agent card for this agent")
		return
	}
	if err := s.Registry.VerifyCard(signed); err != nil {
		writeErr(w, 410, "card_invalid", err.Error())
		return
	}
	writeJSON(w, 200, signed)
}

// agentCardWellKnown is the A2A discovery endpoint:
// GET /.well-known/agent-card.json?agent_id=… returns the signed
// card. It is public by design (a card is a claim to be verified,
// not a secret) — but it only ever serves cards this platform
// issued and that still verify.
func (s *Server) agentCardWellKnown(w http.ResponseWriter, r *http.Request) {
	if !s.requireRegistry(w) {
		return
	}
	agentID := r.URL.Query().Get("agent_id")
	if agentID == "" {
		writeErr(w, 400, "bad_request", "agent_id required")
		return
	}
	signed, ok := s.Registry.Card(agentID)
	if !ok {
		writeErr(w, 404, "card_not_found", "no signed agent card for this agent")
		return
	}
	if err := s.Registry.VerifyCard(signed); err != nil {
		writeErr(w, 410, "card_invalid", err.Error())
		return
	}
	writeJSON(w, 200, signed)
}

// --- MCP + A2A (v0.5b) ---
//
// Both protocols are JSON-RPC 2.0 over POST and both route through
// executeToolCall — the same PDP → broker → gateway path as the REST
// endpoint. A protocol choice can never bypass a check: an MCP or
// A2A call that the policy would deny is denied, a call with a
// tampered tool description is refused by the registry, and the
// credential is still injected only for the granted audience and
// redacted from the response.

// mcpTenant resolves the tenant for an MCP/A2A request: a logged-in
// session user's tenant, or the tenant_id the gateway-key caller
// supplies. A gateway-key call without tenant_id is refused — the
// platform must know whose tools and policies apply.
func (s *Server) mcpTenant(r *http.Request, params map[string]any) (string, bool) {
	if u := s.me(r); u != nil {
		return u.TenantID, true
	}
	if tid, ok := params["tenant_id"].(string); ok && tid != "" {
		return tid, true
	}
	return "", false
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuth(w, r) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, 400, registry.ErrorResponse(nil, registry.ErrParse, "unreadable request body"))
		return
	}
	req, err := registry.ParseMCPRequest(body)
	if err != nil {
		writeJSON(w, 400, registry.ErrorResponse(nil, registry.ErrParse, err.Error()))
		return
	}
	writeJSON(w, 200, s.dispatchMCP(r, req))
}

func (s *Server) dispatchMCP(r *http.Request, req *registry.JSONRPCRequest) registry.JSONRPCResponse {
	switch req.Method {
	case "ping":
		return registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "initialize":
		return registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "agentic-identity-platform", "version": observability.Version},
		}}
	case "tools/list":
		if s.Registry == nil {
			return registry.ErrorResponse(req.ID, registry.ErrInternal, "tool registry not configured")
		}
		var params map[string]any
		_ = json.Unmarshal(req.Params, &params)
		tenantID, ok := s.mcpTenant(r, params)
		if !ok {
			return registry.ErrorResponse(req.ID, registry.ErrForbidden, "tenant_id required for gateway-key callers")
		}
		var tools []map[string]any
		for _, t := range s.Registry.List(tenantID) {
			if t.Revoked {
				continue
			}
			tools = append(tools, map[string]any{
				"name": t.Name, "description": t.Description,
				"inputSchema": t.InputSchema, "description_hash": t.DescriptionHash,
			})
		}
		return registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": tools}}
	case "tools/call":
		return s.mcpToolCall(r, req)
	default:
		return registry.ErrorResponse(req.ID, registry.ErrNoMethod, "unknown method "+req.Method)
	}
}

func (s *Server) mcpToolCall(r *http.Request, req *registry.JSONRPCRequest) registry.JSONRPCResponse {
	if s.Registry == nil {
		return registry.ErrorResponse(req.ID, registry.ErrInternal, "tool registry not configured")
	}
	var params registry.MCPToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return registry.ErrorResponse(req.ID, registry.ErrBadParams, "invalid tools/call params: "+err.Error())
	}
	if params.Name == "" || params.GrantID == "" || params.URL == "" || params.Audience == "" {
		return registry.ErrorResponse(req.ID, registry.ErrBadParams, "tools/call requires name, grant_id, url and audience")
	}
	out, callErr := s.executeToolCall(r.Context(), toolCallRequest{
		GrantID: params.GrantID, AgentID: params.AgentID, SessionID: params.SessionID,
		Audience: params.Audience, Method: params.Method, URL: params.URL, Tool: params.Name,
		Placeholder: params.Placeholder, ApprovalID: params.ApprovalID, Arguments: params.Arguments,
		Description: params.Description, InputSchema: params.InputSchema,
	})
	if callErr != nil {
		return registry.ErrorResponse(req.ID, registry.ErrForbidden, callErr.Code+": "+callErr.Msg)
	}
	if out.StepUp != nil {
		return registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"step_up_required": true, "approval_id": out.StepUp.ApprovalID, "reason": out.StepUp.Reason,
		}}
	}
	return registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
		"content": []map[string]any{{"type": "text", "text": out.Body}},
		"status":  out.Status, "demo": out.Demo, "isError": false,
	}}
}

func (s *Server) handleA2A(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuth(w, r) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, 400, registry.ErrorResponse(nil, registry.ErrParse, "unreadable request body"))
		return
	}
	req, err := registry.ParseMCPRequest(body)
	if err != nil {
		writeJSON(w, 400, registry.ErrorResponse(nil, registry.ErrParse, err.Error()))
		return
	}
	if req.Method != "message/send" {
		writeJSON(w, 200, registry.ErrorResponse(req.ID, registry.ErrNoMethod, "A2A supports message/send only"))
		return
	}
	if s.Registry == nil {
		writeJSON(w, 200, registry.ErrorResponse(req.ID, registry.ErrInternal, "tool registry not configured"))
		return
	}
	var params registry.A2AMessageParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeJSON(w, 200, registry.ErrorResponse(req.ID, registry.ErrBadParams, "invalid message/send params: "+err.Error()))
		return
	}
	if params.Tool == "" || params.GrantID == "" || params.URL == "" || params.Audience == "" {
		writeJSON(w, 200, registry.ErrorResponse(req.ID, registry.ErrBadParams, "message/send requires tool, grant_id, url and audience"))
		return
	}
	out, callErr := s.executeToolCall(r.Context(), toolCallRequest{
		GrantID: params.GrantID, AgentID: params.AgentID, SessionID: params.SessionID,
		Audience: params.Audience, Method: params.Method, URL: params.URL, Tool: params.Tool,
		Placeholder: params.Placeholder, ApprovalID: params.ApprovalID, Arguments: params.Arguments,
		Description: params.Description, InputSchema: params.InputSchema,
	})
	if callErr != nil {
		writeJSON(w, 200, registry.ErrorResponse(req.ID, registry.ErrForbidden, callErr.Code+": "+callErr.Msg))
		return
	}
	if out.StepUp != nil {
		writeJSON(w, 200, registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"step_up_required": true, "approval_id": out.StepUp.ApprovalID, "reason": out.StepUp.Reason,
		}})
		return
	}
	text := ""
	for _, p := range params.Message.Parts {
		if p.Kind == "text" {
			text += p.Text
		}
	}
	writeJSON(w, 200, registry.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
		"kind": "task", "state": "completed",
		"artifacts": []map[string]any{{"parts": []map[string]any{{"kind": "text", "text": out.Body}}}},
		"status":    out.Status, "demo": out.Demo, "request_text": text,
	}})
}

// registerRegistryRoutes adds the v0.5b routes to the mux. Called
// from Routes in api.go.
func (s *Server) registerRegistryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/tools", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createTool(w, r)
		} else {
			s.listTools(w, r)
		}
	})
	mux.HandleFunc("/v1/tools/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke") {
			s.revokeTool(w, r)
		} else {
			s.getTool(w, r)
		}
	})
	mux.HandleFunc("/v1/agents/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/card/revoke") {
			if r.Method == http.MethodPost {
				s.revokeAgentCard(w, r)
			} else {
				writeErr(w, 405, "method_not_allowed", "use POST to revoke a card")
			}
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/card") {
			writeErr(w, 404, "not_found", "unknown agent sub-resource")
			return
		}
		if r.Method == http.MethodPost {
			s.issueAgentCard(w, r)
		} else {
			s.getAgentCard(w, r)
		}
	})
	mux.HandleFunc("/.well-known/agent-card.json", s.agentCardWellKnown)
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/a2a", s.handleA2A)
}

// MCP (Model Context Protocol, JSON-RPC 2.0) and A2A (Agent2Agent)
// wire types. These are transport only: they carry a tool call into
// the platform, and the API layer routes it through exactly the same
// path as a REST gateway call — registry hash verification, PDP,
// broker exchange, destination-bound gateway call, audit. There is
// no second execution path and no way to bypass the policy check by
// choosing a different protocol (see docs/mcp-a2a.md).
package registry

import (
	"encoding/json"
	"fmt"
)

// JSON-RPC 2.0 envelope, shared by MCP and A2A.
type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id,omitempty"`
	Result  any           `json:"result,omitempty"`
	Error   *JSONRPCError `json:"error,omitempty"`
}

func (r JSONRPCResponse) Marshal() []byte {
	b, _ := json.Marshal(r)
	return b
}

func ErrorResponse(id any, code int, msg string) JSONRPCResponse {
	return JSONRPCResponse{JSONRPC: "2.0", ID: id, Error: &JSONRPCError{Code: code, Message: msg}}
}

// JSON-RPC error codes (spec) + one platform code for policy denial.
const (
	ErrParse      = -32700
	ErrInvalidReq = -32600
	ErrNoMethod   = -32601
	ErrBadParams  = -32602
	ErrInternal   = -32603
	// ErrForbidden is not a JSON-RPC code; it is returned as -32000
	// (server error) with the platform error string in the message,
	// so MCP/A2A clients see a normal JSON-RPC error.
	ErrForbidden = -32000
)

// MCPToolCallParams are the parameters of MCP tools/call. Description
// and InputSchema are REQUIRED: they are what the caller acted on,
// and the registry verifies them against the registered hash before
// the call is executed. Omitting them is a refusal, not a pass.
type MCPToolCallParams struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	// Execution context — the same fields as POST /v1/gateway/call.
	GrantID     string `json:"grant_id"`
	AgentID     string `json:"agent_id"`
	SessionID   string `json:"session_id"`
	Audience    string `json:"audience"`
	Method      string `json:"method,omitempty"`
	URL         string `json:"url"`
	ApprovalID  string `json:"approval_id,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
}

// A2AMessageParams are the parameters of A2A message/send. The
// message text is carried for the audit record; the tool call itself
// is explicit (tool + description + arguments), exactly like MCP
// tools/call, so an A2A peer cannot smuggle a call past the registry
// inside free text.
type A2AMessageParams struct {
	Message struct {
		Role  string `json:"role"`
		Parts []struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		} `json:"parts"`
	} `json:"message"`
	Tool        string         `json:"tool"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	GrantID     string         `json:"grant_id"`
	AgentID     string         `json:"agent_id"`
	SessionID   string         `json:"session_id"`
	Audience    string         `json:"audience"`
	Method      string         `json:"method,omitempty"`
	URL         string         `json:"url"`
	ApprovalID  string         `json:"approval_id,omitempty"`
	Placeholder string         `json:"placeholder,omitempty"`
}

// ParseMCPRequest decodes and validates a JSON-RPC request body.
func ParseMCPRequest(body []byte) (*JSONRPCRequest, error) {
	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC request: %w", err)
	}
	if req.JSONRPC != "2.0" {
		return nil, fmt.Errorf("jsonrpc must be \"2.0\"")
	}
	if req.Method == "" {
		return nil, fmt.Errorf("method required")
	}
	return &req, nil
}

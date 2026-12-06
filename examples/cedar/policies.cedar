// Example Cedar policies for AIP_PDP=cedar-full (v1.5).
// Use with: AIP_PDP=cedar-full AIP_CEDAR_POLICIES=examples/cedar/policies.cedar
//
// The platform maps each call to a Cedar request:
//   principal: Agent::"<agentID>", attributes tenant, team, session
//   action:    Action::"<tool>",    attribute name
//   resource:  Resource::"<host>",  attribute host
//   context:   {callCount, callsToday, tenantCallsToday, grant}
//
// Cedar decides permit/forbid only. The platform still layers its
// own rules on top (see docs/pdp.md): stored-policy applicability,
// daily quotas, and stored denied-tools are checked first, and a
// Cedar Allow for a high-impact tool becomes a step-up (human
// approval) instead of an Allow. So the policy below must permit
// email.send for the step-up layer to see it — permitting it here
// does NOT let it execute without approval.

// Read-only fetch to the GitHub API, within the session budget.
permit(
  principal,
  action == Action::"http.fetch",
  resource
) when {
  resource.host == "api.github.com" &&
  context.callCount < 100
};

// High-impact send: permitted by Cedar, stepped up by the platform.
permit(
  principal,
  action == Action::"email.send",
  resource
) when {
  resource.host == "api.github.com"
};

// Nothing leaves the tenant's GitHub API surface.
forbid(
  principal,
  action,
  resource
) when {
  resource.host != "api.github.com"
};

// Daily budget guard: stop the agent after 500 calls in a day.
forbid(
  principal,
  action,
  resource
) when {
  context.callsToday >= 500
};

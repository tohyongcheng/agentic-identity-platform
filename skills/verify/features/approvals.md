# Step-up approval (pending — v0.4a)

## Sub-features

- **Not in main yet.** Step-up is currently a PDP decision with
  no workflow: `Broker.Exchange` treats anything ≠ Allow as
  deny, so a high-impact action can never be approved.
- v0.4a (branch `v0.4a-stepup`, in progress) adds: a
  pending-approval record, approve/deny endpoints, an approval
  inbox in the UI, single-call binding with expiry, and a second
  approver for delete / grant-access / security changes.

## How to get to it (user POV)

An agent tries a high-impact action (send email, spend money,
delete, grant access). The call pauses, a human approver sees
the exact action, arguments, destination and session history,
and approves or denies that single call. The approval expires
in minutes and is recorded in the audit log.

## Driving it with scripts/verify.sh

**Currently the harness drives the pre-v0.4a behaviour:**
a gateway call with tool `email.send` → 403. That proves the
call does *not* go through unapproved — it does not prove an
approval workflow exists, because none does yet.

**When v0.4a merges, update this file and the harness:**
the drive becomes — high-impact call → pending approval created
(201 / listed in the inbox) → approve as a second user → the
original call resumes once → a second identical call is denied
(the approval was consumed) → an expired approval denies.
Do not weaken the 403 check to make the new flow pass; replace
it with the fuller journey and record the change here.

## Gotchas

- Do not mark this feature verified until the v0.4a journey
  above passes live. The 403 check is a placeholder, and this
  file says so.

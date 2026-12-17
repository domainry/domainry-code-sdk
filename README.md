# praxis-sdk

`praxis-sdk` is the Go SDK used by Agent, Automation, and Integration services to operate a Praxis coding Workspace under an explicit Resource Delegation.

## Explicit Resource Delegation Contract

Callers must construct a `Client` with explicit, validated configuration:

- `IdentityEndpoint`: HTTP(S) origin of `praxis-identity` (no credentials, path, query, or fragment).
- `ControlEndpoint`: HTTP(S) origin of `praxis-control` (no credentials, path, query, or fragment).
- `DelegationID`: explicit Resource Delegation identifier.
- `WorkspaceID`: target Workspace identifier bound to that delegation (never guessed).
- `Purpose`: one of `PurposeAgentExecution` (`agent_execution`), `PurposeAutomationExecution` (`automation_execution`), or `PurposeIntegrationExecution` (`integration_execution`).
- `ServiceTokens`: a `ServiceTokenProvider` that supplies short-lived service-principal tokens scoped to Audience `praxis-identity` with grant `resource_delegation:exchange`.

`New` fails closed on missing, invalid, non-HTTP(S), credential-bearing, or ambiguous configuration, and disables HTTP redirect following so bearer tokens are never forwarded across origins.

## Protocol Flow

1. **Delegation Exchange (`praxis-identity`)**:
   `Client.ExchangeDelegation` calls `POST /praxis/service/resource-delegations/exchange` with `Authorization: Bearer <service-token>` and `{"delegation_id": "..."}`. The SDK validates the returned `praxis-delegated-access+jwt` structure and claims against the configured `DelegationID`, `WorkspaceID`, `Purpose`, Audience (`praxis-control`), Resource (`runtime_workspace`), Action (`operate`), Tenant/User bindings, and short lifetime (`<= 90s`).
2. **Delegated Workspace Commands (`praxis-control`)**:
   `GetWorkspace`, `StartWorkspace`, `StopWorkspace`, `SleepWorkspace`, `ResumeWorkspace`, and `ExecuteWorkspaceCommand` call `POST /api/control-service/v1/resource-delegations/workspaces/{workspaceID}/commands` with the delegated Bearer token and shared `github.com/domainry/praxis-protocol/go/v9` DTOs. Mutating commands carry their idempotency key in `WorkspaceIdentityCommand.CommandID` and never send ambient browser/identity headers.
3. **Runtime HTTP (`/praxis/v1/...` & `praxis-relay-http-v1`)**:
   When a `WorkspaceAccessProvider` supplies a validated `protocol.WorkspaceConnection` for the verified ready Workspace, `NewSession`, `Prompt`, `Steer`, `Stop`, `GetRun`, `LoadSession`, and `GetExecutionEvidence` communicate directly with the Workspace Runtime or fall back to AES-256-GCM sealed `praxis-relay-http-v1` Relay framing. Without a `WorkspaceAccessProvider`, Runtime calls fail closed with `ErrDelegatedWorkspaceAccessUnavailable`.
   For Relay, the provider must request a ticket bound to `DelegatedAccess.RelayProofKeyThumbprint` and return Control's full HTTPS route URL. The SDK signs each POST with its client-local Ed25519 key. Pool nodes use only the encrypted Relay path and require the `praxis-node://member` marker. Run `scripts/test-member-relay.sh` with sibling Node and Relay checkouts for a loopback transport test using temporary tickets and a fixture Runtime.

## Security Guarantees

- Zero cross-workspace access: every delegated command and Runtime request enforces exact `WorkspaceID` equality before making network calls and re-verifies returned identifiers.
- Strict token & content redaction: tokens, admission artifacts, prompts, assistant output, error bodies, and upstream rejection messages are redacted in formatting and discarded from HTTP error strings.
- Protocol source of truth: shared wire DTOs are imported directly from `github.com/domainry/praxis-protocol/go/v9` with no `go.work`, `replace`, or vendored copies.

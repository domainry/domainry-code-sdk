package praxissdk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

func TestNewFailsClosedOnUnconfiguredAndInvalidConfig(t *testing.T) {
	if client, err := New(Config{}); client != nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty config: client=%#v err=%v", client, err)
	}

	valid := func() Config {
		return Config{
			IdentityEndpoint: "https://identity.example.com",
			ControlEndpoint:  "https://control.example.com",
			DelegationID:     "delegation-1",
			WorkspaceID:      "workspace-1",
			Purpose:          PurposeAgentExecution,
			ServiceTokens: ServiceTokenFunc(func(context.Context, ServiceTokenRequest) (ServiceToken, error) {
				return ServiceToken{AccessToken: "svc-token", ExpiresAt: time.Now().Add(time.Minute)}, nil
			}),
		}
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing identity endpoint", func(c *Config) { c.IdentityEndpoint = "" }},
		{"missing control endpoint", func(c *Config) { c.ControlEndpoint = "" }},
		{"missing delegation id", func(c *Config) { c.DelegationID = "" }},
		{"invalid delegation id", func(c *Config) { c.DelegationID = "../delegation" }},
		{"missing workspace id", func(c *Config) { c.WorkspaceID = "" }},
		{"invalid workspace id", func(c *Config) { c.WorkspaceID = "workspace/1" }},
		{"missing purpose", func(c *Config) { c.Purpose = "" }},
		{"invalid purpose", func(c *Config) { c.Purpose = Purpose("arbitrary") }},
		{"nil service token provider", func(c *Config) { c.ServiceTokens = nil }},
		{"non-http identity scheme", func(c *Config) { c.IdentityEndpoint = "file:///etc/passwd" }},
		{"ftp control scheme", func(c *Config) { c.ControlEndpoint = "ftp://control.example.com" }},
		{"credential-bearing identity url", func(c *Config) { c.IdentityEndpoint = "https://user:pass@identity.example.com" }},
		{"token-bearing control url", func(c *Config) { c.ControlEndpoint = "https://secret@control.example.com" }},
		{"query-bearing identity url", func(c *Config) { c.IdentityEndpoint = "https://identity.example.com?x=1" }},
		{"fragment-bearing control url", func(c *Config) { c.ControlEndpoint = "https://control.example.com#frag" }},
		{"path-bearing identity url", func(c *Config) { c.IdentityEndpoint = "https://identity.example.com/prefix" }},
		{"empty hostname control url", func(c *Config) { c.ControlEndpoint = "https://:8080" }},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := valid()
			testCase.mutate(&cfg)
			client, err := New(cfg)
			if client != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for %s, got client=%#v err=%v", testCase.name, client, err)
			}
		})
	}

	var unconfigured Client
	if _, err := unconfigured.ExchangeDelegation(context.Background()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero client ExchangeDelegation err=%v", err)
	}
	if _, err := unconfigured.GetWorkspace(context.Background()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero client GetWorkspace err=%v", err)
	}
	if _, err := unconfigured.NewSession(context.Background(), NewSessionRequest{WorkspaceID: "workspace-1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero client NewSession err=%v", err)
	}
	if _, err := unconfigured.GetSessionStatus(context.Background(), SessionStatusRequest{WorkspaceID: "workspace-1", SessionID: "session-1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero client GetSessionStatus err=%v", err)
	}
}

func TestDelegatedWorkflowEndToEnd(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	const (
		serviceTokenValue = "fixture-service-principal-token"
		runtimeSecret     = "fixture-runtime-access-token"
		admissionToken    = "fixture-admission-artifact"
		tenantID          = "tenant-1"
		userID            = "user-1"
		delegationID      = "delegation-1"
		workspaceID       = "workspace-1"
		runtimeID         = "runtime-1"
		nodeID            = "node-1"
		sessionID         = "session-1"
		runID             = "run-1"
	)

	var expectedDelegatedJWT string
	var identityCalls atomic.Int32
	identityServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identityCalls.Add(1)
		assertStrictDelegationHeaders(t, r, DelegationExchangePath, serviceTokenValue)
		var body delegationExchangeRequest
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read identity body: %v", err)
		}
		if err := decodeStrictJSONNoDuplicates(raw, &body); err != nil || body.DelegationID != delegationID {
			t.Fatalf("unexpected identity body: %s err=%v", string(raw), err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(delegationExchangeResponse{
			AccessToken:     expectedDelegatedJWT,
			TokenType:       "Bearer",
			ExpiresAtMillis: now.Add(60 * time.Second).UnixMilli(),
			WorkspaceID:     workspaceID,
			Resource:        RuntimeWorkspaceResource,
			Action:          RuntimeWorkspaceAction,
			Purpose:         string(PurposeAgentExecution),
		})
	}))
	defer identityServer.Close()

	expectedDelegatedJWT = makeTestDelegatedJWT(t, testJWTClaims{
		issuer:       identityServer.URL,
		tenantID:     tenantID,
		userID:       userID,
		delegationID: delegationID,
		workspaceID:  workspaceID,
		audience:     ControlAudience,
		resource:     RuntimeWorkspaceResource,
		action:       RuntimeWorkspaceAction,
		purpose:      string(PurposeAgentExecution),
		issuedAt:     now,
		expiresAt:    now.Add(60 * time.Second),
	})

	var controlCalls atomic.Int32
	controlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controlCalls.Add(1)
		assertStrictDelegationHeaders(t, r, delegatedWorkspaceCommandsPath(workspaceID), expectedDelegatedJWT)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read control body: %v", err)
		}
		var req delegatedWorkspaceCommandRequest
		if err := decodeStrictJSONNoDuplicates(raw, &req); err != nil {
			t.Fatalf("decode control request: %v", err)
		}
		if req.Purpose != PurposeAgentExecution {
			t.Fatalf("unexpected control purpose: %q", req.Purpose)
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Command.Command() {
		case "get":
			node := protocol.NodeID(nodeID)
			rt := protocol.RuntimeID(runtimeID)
			_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceResult(protocol.Workspace{
				WorkspaceID:     protocol.WorkspaceID(workspaceID),
				RuntimeOwnerKey: "owner-1",
				Status:          protocol.WorkspaceReady,
				AssignedNodeID:  &node,
				ActiveRuntimeID: &rt,
				CreatedAt:       protocol.UnixMillis(now.Add(-time.Hour).UnixMilli()),
				UpdatedAt:       protocol.UnixMillis(now.UnixMilli()),
			}))
		case "start", "stop", "sleep", "resume":
			params, ok := req.Command.Params().(protocol.WorkspaceIdentityCommand)
			if !ok || string(params.WorkspaceID) != workspaceID || params.CommandID == "" {
				t.Fatalf("invalid lifecycle params: %#v", req.Command.Params())
			}
			_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceAcceptedResult(protocol.WorkspaceCommandAccepted{
				CommandID:      params.CommandID,
				WorkspaceID:    params.WorkspaceID,
				ObservedStatus: protocol.WorkspaceStarting,
			}))
		default:
			t.Fatalf("unexpected control command: %q", req.Command.Command())
		}
	}))
	defer controlServer.Close()

	startedAt := protocol.UnixMillis(now.UnixMilli())
	finishedAt := protocol.UnixMillis(now.Add(2 * time.Second).UnixMilli())
	runtimeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Secret-Key") != runtimeSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(runtimeConversationSession{WorkspaceID: workspaceID, SessionID: sessionID})
		case r.Method == http.MethodPost && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions/"+sessionID+"/runs":
			var req protocol.SubmitConversationPromptRequest
			raw, _ := io.ReadAll(r.Body)
			if err := protocol.DecodeStrict(raw, &req); err != nil {
				t.Fatalf("invalid prompt payload: %v", err)
			}
			if req.AdmissionArtifact == nil || *req.AdmissionArtifact != admissionToken {
				t.Fatalf("missing admission artifact")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ConversationRunAccepted{
				WorkspaceID: protocol.WorkspaceID(workspaceID),
				SessionID:   protocol.SessionID(sessionID),
				RunID:       protocol.RunID(runID),
				MessageID:   req.MessageID,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/events/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSEWorkspaceEvents(t, w, workspaceID, sessionID, runID, now)
		case r.Method == http.MethodGet && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/events":
			w.Header().Set("Content-Type", "application/json")
			batch := makeWorkspaceEventBatch(t, workspaceID, sessionID, runID, now)
			_ = json.NewEncoder(w).Encode(batch)
		case r.Method == http.MethodGet && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions/"+sessionID+"/runs/"+runID:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.Run{
				RunID:       protocol.RunID(runID),
				WorkspaceID: protocol.WorkspaceID(workspaceID),
				SessionID:   protocol.SessionID(sessionID),
				Status:      protocol.RunCompleted,
				StartedAt:   &startedAt,
				FinishedAt:  &finishedAt,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions/"+sessionID+"/runs/"+runID+"/steer":
			var req protocol.SteerConversationRunRequest
			raw, _ := io.ReadAll(r.Body)
			if err := protocol.DecodeStrict(raw, &req); err != nil || string(req.ExpectedRunID) != runID {
				t.Fatalf("invalid steer payload: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ConversationRunAccepted{
				WorkspaceID: protocol.WorkspaceID(workspaceID),
				SessionID:   protocol.SessionID(sessionID),
				RunID:       protocol.RunID(runID),
				MessageID:   req.MessageID,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions/"+sessionID+"/runs/"+runID+"/stop":
			var req protocol.StopConversationRunRequest
			raw, _ := io.ReadAll(r.Body)
			if err := protocol.DecodeStrict(raw, &req); err != nil || req.CommandID != "stop-cmd-1" || req.Reason != "user_requested" {
				t.Fatalf("invalid stop payload: %v %#v", err, req)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.Run{
				RunID:       protocol.RunID(runID),
				WorkspaceID: protocol.WorkspaceID(workspaceID),
				SessionID:   protocol.SessionID(sessionID),
				Status:      protocol.RunCancelled,
				StartedAt:   &startedAt,
				FinishedAt:  &finishedAt,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/praxis/v1/workspaces/"+workspaceID+"/sessions/"+sessionID+"/runs/"+runID+"/execution-evidence":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ExecutionEvidenceResult{
				ContractVersion: executionEvidenceContractVersion,
				WorkspaceID:     workspaceID,
				SessionID:       sessionID,
				RunID:           runID,
				RunStatus:       ExecutionRunCompleted,
				ObservedAt:      now.UnixMilli(),
				Repository: RepositoryExecutionFact{
					Branch:              "main",
					Head:                strings.Repeat("a", 40),
					Clean:               true,
					ObservedChangeCount: 0,
				},
				PullRequest: PullRequestObservation{Provider: "github"},
			})
		default:
			t.Fatalf("unexpected runtime request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer runtimeServer.Close()

	lastRunAt := now.UnixMilli()
	client, err := New(Config{
		IdentityEndpoint: identityServer.URL,
		ControlEndpoint:  controlServer.URL,
		DelegationID:     delegationID,
		WorkspaceID:      workspaceID,
		Purpose:          PurposeAgentExecution,
		Now:              func() time.Time { return now },
		ServiceTokens: ServiceTokenFunc(func(_ context.Context, req ServiceTokenRequest) (ServiceToken, error) {
			if req.Audience != IdentityAudience || req.Resource != DelegationExchangeResource || req.Action != DelegationExchangeAction {
				t.Fatalf("unexpected service token request: %#v", req)
			}
			return ServiceToken{AccessToken: serviceTokenValue, ExpiresAt: now.Add(2 * time.Minute)}, nil
		}),
		WorkspaceAccess: WorkspaceAccessFunc(func(_ context.Context, ws protocol.Workspace, access DelegatedAccess) (DelegatedWorkspaceAccess, error) {
			if string(ws.WorkspaceID) != workspaceID || access.TenantID != tenantID || access.UserID != userID {
				t.Fatalf("unexpected workspace access arguments: ws=%q access=%s", ws.WorkspaceID, access.String())
			}
			return DelegatedWorkspaceAccess{
				Connection: protocol.WorkspaceConnection{
					WorkspaceID: protocol.WorkspaceID(workspaceID),
					RuntimeID:   protocol.RuntimeID(runtimeID),
					NodeID:      protocol.NodeID(nodeID),
					Endpoint:    runtimeServer.URL,
					Access: protocol.WorkspaceAccess{
						WorkspaceID: protocol.WorkspaceID(workspaceID),
						Profile:     protocol.WorkspaceAccessClientV1,
						Token:       runtimeSecret,
						ExpiresAt:   protocol.UnixMillis(now.Add(5 * time.Minute).UnixMilli()),
					},
				},
				AdmissionArtifact: admissionToken,
			}, nil
		}),
		SessionStatus: SessionStatusFunc(func(_ context.Context, _ protocol.Workspace, _ DelegatedAccess, sid string) (SessionStatusResult, error) {
			return SessionStatusResult{
				WorkspaceID: workspaceID,
				SessionID:   sid,
				Status:      SessionIdle,
				LastRunID:   runID,
				UpdatedAt:   now.UnixMilli(),
				LastRunAt:   &lastRunAt,
			}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	delegated, err := client.ExchangeDelegation(ctx)
	if err != nil {
		t.Fatalf("ExchangeDelegation failed: %v", err)
	}
	if delegated.TenantID != tenantID || delegated.UserID != userID || delegated.WorkspaceID != workspaceID ||
		delegated.Audience != ControlAudience || delegated.Resource != RuntimeWorkspaceResource ||
		delegated.Action != RuntimeWorkspaceAction || delegated.Purpose != PurposeAgentExecution {
		t.Fatalf("unexpected delegated access metadata: %s", delegated.String())
	}

	workspace, err := client.GetWorkspace(ctx)
	if err != nil || string(workspace.WorkspaceID) != workspaceID || workspace.Status != protocol.WorkspaceReady {
		t.Fatalf("GetWorkspace failed: ws=%#v err=%v", workspace, err)
	}
	if identityCalls.Load() != 1 {
		t.Fatalf("expected cached delegated token to be reused, identity calls=%d", identityCalls.Load())
	}

	accepted, err := client.StartWorkspace(ctx, "cmd-start-1")
	if err != nil || accepted.CommandID != "cmd-start-1" || string(accepted.WorkspaceID) != workspaceID {
		t.Fatalf("StartWorkspace failed: accepted=%#v err=%v", accepted, err)
	}
	if _, err := client.SleepWorkspace(ctx, "cmd-sleep-1"); err != nil {
		t.Fatalf("SleepWorkspace failed: %v", err)
	}
	if _, err := client.ResumeWorkspace(ctx, "cmd-resume-1"); err != nil {
		t.Fatalf("ResumeWorkspace failed: %v", err)
	}
	if _, err := client.StopWorkspace(ctx, "cmd-stop-1"); err != nil {
		t.Fatalf("StopWorkspace failed: %v", err)
	}

	session, err := client.NewSession(ctx, NewSessionRequest{WorkspaceID: workspaceID})
	if err != nil || session.SessionID != sessionID || session.WorkspaceID != workspaceID {
		t.Fatalf("NewSession failed: session=%#v err=%v", session, err)
	}

	promptResult, err := client.Prompt(ctx, PromptRequest{
		WorkspaceID: workspaceID,
		SessionID:   sessionID,
		MessageID:   "msg-1",
		Content:     []ContentBlock{Text("hello")},
	})
	if err != nil {
		t.Fatalf("Prompt failed: %v", err)
	}
	if promptResult.Status != RunCompleted || promptResult.StopReason != "end_turn" ||
		promptResult.AssistantMessageID != "assistant-msg-1" || promptResult.AssistantText != "Hello from Runtime" {
		t.Fatalf("unexpected PromptResult: status=%q stop=%q msg=%q text=%q",
			promptResult.Status, promptResult.StopReason, promptResult.AssistantMessageID, promptResult.AssistantText)
	}

	steerResult, err := client.Steer(ctx, SteerRequest{
		WorkspaceID:   workspaceID,
		SessionID:     sessionID,
		ExpectedRunID: runID,
		MessageID:     "msg-2",
		Content:       []ContentBlock{Text("steer")},
	})
	if err != nil || steerResult.RunID != runID {
		t.Fatalf("Steer failed: %#v err=%v", steerResult, err)
	}

	stopResult, err := client.Stop(ctx, StopRequest{
		WorkspaceID: workspaceID,
		SessionID:   sessionID,
		RunID:       runID,
		CommandID:   "stop-cmd-1",
		Reason:      "user_requested",
	})
	if err != nil || stopResult.Status != RunCancelled {
		t.Fatalf("Stop failed: %#v err=%v", stopResult, err)
	}

	runResult, err := client.GetRun(ctx, RunRequest{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID})
	if err != nil || runResult.Status != RunCompleted {
		t.Fatalf("GetRun failed: %#v err=%v", runResult, err)
	}

	loaded, err := client.LoadSession(ctx, LoadSessionRequest{WorkspaceID: workspaceID, SessionID: sessionID, ExpectedRunID: runID})
	if err != nil || loaded.AssistantText != "Hello from Runtime" || loaded.Status != SessionIdle {
		t.Fatalf("LoadSession failed: %s err=%v", loaded.String(), err)
	}

	evidence, err := client.GetExecutionEvidence(ctx, ExecutionEvidenceRequest{WorkspaceID: workspaceID, SessionID: sessionID, ExpectedRunID: runID})
	if err != nil || evidence.RunStatus != ExecutionRunCompleted || !evidence.Repository.Clean {
		t.Fatalf("GetExecutionEvidence failed: %s err=%v", evidence.String(), err)
	}

	if controlCalls.Load() < 5 {
		t.Fatalf("expected delegated Control commands to execute, got %d", controlCalls.Load())
	}
}

func TestDelegatedRelayFallbackEndToEnd(t *testing.T) {
	t.Run("fallback", func(t *testing.T) { testDelegatedRelay(t, "node-1") })
	t.Run("member", func(t *testing.T) { testDelegatedRelay(t, "pool-wire") })
}

func testDelegatedRelay(t *testing.T, nodeID string) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	const (
		serviceToken = "relay-svc-token"
		frameKey     = "rfk2.1765650000000.fixture-frame-key"
		relayTicket  = "relay-ticket-1"
		workspaceID  = "workspace-1"
		runtimeID    = "runtime-1"
		tenantID     = "tenant-1"
		userID       = "user-1"
		delegationID = "delegation-1"
	)

	var delegatedJWT string
	identityServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(delegationExchangeResponse{
			AccessToken:     delegatedJWT,
			TokenType:       "Bearer",
			ExpiresAtMillis: now.Add(60 * time.Second).UnixMilli(),
			WorkspaceID:     workspaceID,
			Resource:        RuntimeWorkspaceResource,
			Action:          RuntimeWorkspaceAction,
			Purpose:         string(PurposeAutomationExecution),
		})
	}))
	defer identityServer.Close()

	delegatedJWT = makeTestDelegatedJWT(t, testJWTClaims{
		issuer: identityServer.URL, tenantID: tenantID, userID: userID, delegationID: delegationID,
		workspaceID: workspaceID, audience: ControlAudience, resource: RuntimeWorkspaceResource,
		action: RuntimeWorkspaceAction, purpose: string(PurposeAutomationExecution),
		issuedAt: now, expiresAt: now.Add(60 * time.Second),
	})

	controlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		node := protocol.NodeID(nodeID)
		rt := protocol.RuntimeID(runtimeID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceResult(protocol.Workspace{
			WorkspaceID: protocol.WorkspaceID(workspaceID), Status: protocol.WorkspaceReady,
			AssignedNodeID: &node, ActiveRuntimeID: &rt,
		}))
	}))
	defer controlServer.Close()

	closedDirect := httptest.NewServer(http.NotFoundHandler())
	unreachableDirectURL := closedDirect.URL
	if nodeID == "pool-wire" {
		unreachableDirectURL = "praxis-node://member"
	}
	closedDirect.Close()

	expectedPath := "/v1/routes/route-1/nodes/" + nodeID + "/runtimes/" + runtimeID
	var thumbprint atomic.Value
	relayServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkRelayProof(t, r.Header.Get("DPoP"), thumbprint.Load().(string), relayTicket, "http://"+r.Host+expectedPath, now.Unix())
		if r.URL.Path != expectedPath {
			t.Fatalf("unexpected relay path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+relayTicket {
			t.Fatalf("missing relay bearer ticket")
		}
		sealedReq, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read relay request: %v", err)
		}
		key := relayKey(frameKey)
		plaintext, err := openRelayFrame(key, "client-http", 0, sealedReq)
		if err != nil {
			t.Fatalf("open relay request: %v", err)
		}
		var env relayHTTPRequest
		if err := json.Unmarshal(plaintext, &env); err != nil || env.Access.WorkspaceID != workspaceID || env.Access.Token != "runtime-token-1" || env.Method != http.MethodPost || env.Path != "/praxis/v1/workspaces/"+workspaceID+"/sessions" {
			t.Fatal("unexpected scoped relay request")
		}

		ct := "application/json"
		headBytes, _ := json.Marshal(relayHTTPResponseHead{Status: http.StatusOK, ContentType: &ct})
		sealedHead, err := sealRelayFrame(key, "node-http-start", 0, headBytes)
		if err != nil {
			t.Fatal(err)
		}
		chunkBody, _ := json.Marshal(runtimeConversationSession{WorkspaceID: workspaceID, SessionID: "session-relay-1"})
		sealedChunk, err := sealRelayFrame(key, "node-http-chunk", 0, chunkBody)
		if err != nil {
			t.Fatal(err)
		}

		w.Header().Set("Content-Type", "application/x-ndjson")
		writeNDJSON(w, relayHTTPStreamFrame{Frame: "start", Data: &relayHTTPStreamFrameData{Payload: base64.StdEncoding.EncodeToString(sealedHead)}})
		writeNDJSON(w, relayHTTPStreamFrame{Frame: "chunk", Data: &relayHTTPStreamFrameData{Sequence: 0, Payload: base64.StdEncoding.EncodeToString(sealedChunk)}})
		writeNDJSON(w, relayHTTPStreamFrame{Frame: "end"})
	}))
	defer relayServer.Close()

	client, err := New(Config{
		IdentityEndpoint: identityServer.URL,
		ControlEndpoint:  controlServer.URL,
		DelegationID:     delegationID,
		WorkspaceID:      workspaceID,
		Purpose:          PurposeAutomationExecution,
		Now:              func() time.Time { return now },
		ServiceTokens: ServiceTokenFunc(func(context.Context, ServiceTokenRequest) (ServiceToken, error) {
			return ServiceToken{AccessToken: serviceToken, ExpiresAt: now.Add(time.Minute)}, nil
		}),
		WorkspaceAccess: WorkspaceAccessFunc(func(_ context.Context, _ protocol.Workspace, grant DelegatedAccess) (DelegatedWorkspaceAccess, error) {
			thumbprint.Store(grant.RelayProofKeyThumbprint)
			return DelegatedWorkspaceAccess{
				Connection: protocol.WorkspaceConnection{
					WorkspaceID: protocol.WorkspaceID(workspaceID),
					RuntimeID:   protocol.RuntimeID(runtimeID),
					NodeID:      protocol.NodeID(nodeID),
					Endpoint:    unreachableDirectURL,
					Access: protocol.WorkspaceAccess{
						WorkspaceID: protocol.WorkspaceID(workspaceID),
						Profile:     protocol.WorkspaceAccessClientV1,
						Token:       "runtime-token-1",
						ExpiresAt:   protocol.UnixMillis(now.Add(5 * time.Minute).UnixMilli()),
					},
					Relay: &protocol.RelayClientProxyAccess{
						Endpoint:         relayServer.URL + expectedPath,
						ConnectionTicket: relayTicket,
						FrameKey:         frameKey,
						ExpiresAt:        protocol.UnixMillis(now.Add(5 * time.Minute).UnixMilli()),
						Scope: protocol.RelayRouteScope{
							TenantID:              tenantID,
							UserID:                userID,
							RuntimeID:             protocol.RuntimeID(runtimeID),
							NodeID:                protocol.NodeID(nodeID),
							RouteID:               "route-1",
							AuthorizationRevision: "rev-1",
						},
					},
				},
			}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	session, err := client.NewSession(context.Background(), NewSessionRequest{WorkspaceID: workspaceID})
	if err != nil || session.SessionID != "session-relay-1" {
		t.Fatalf("Relay fallback NewSession failed: %#v err=%v", session, err)
	}
}

func TestDelegationExchangeRejectsInvalidResponses(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	t.Run("expired service token rejected before network", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		defer srv.Close()

		client, err := New(Config{
			IdentityEndpoint: srv.URL,
			ControlEndpoint:  srv.URL,
			DelegationID:     "delegation-1",
			WorkspaceID:      "workspace-1",
			Purpose:          PurposeIntegrationExecution,
			Now:              func() time.Time { return now },
			ServiceTokens: ServiceTokenFunc(func(context.Context, ServiceTokenRequest) (ServiceToken, error) {
				return ServiceToken{AccessToken: "expired-svc", ExpiresAt: now.Add(-time.Second)}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ExchangeDelegation(context.Background()); err == nil || calls.Load() != 0 {
			t.Fatalf("expired service token should fail before network: err=%v calls=%d", err, calls.Load())
		}
	})

	t.Run("missing or revoked delegation rejected by Identity", func(t *testing.T) {
		const secret = "must-not-leak-in-identity-error"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"delegation_invalid","message":"` + secret + `"}`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv.URL, srv.URL, now)
		_, err := client.ExchangeDelegation(context.Background())
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden || httpErr.Code != "delegation_invalid" {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Identity error leaked body secret: %v", err)
		}
	})

	t.Run("redirect from Identity is not followed", func(t *testing.T) {
		var targetCalls atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls.Add(1) }))
		defer target.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer srv.Close()

		client := newTestClient(t, srv.URL, srv.URL, now)
		_, err := client.ExchangeDelegation(context.Background())
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.Status != http.StatusFound || targetCalls.Load() != 0 {
			t.Fatalf("redirect was followed or unexpected error: err=%v targetCalls=%d", err, targetCalls.Load())
		}
	})

	cases := []struct {
		name      string
		mutate    func(issuer string, resp *delegationExchangeResponse, claims *testJWTClaims)
		expectErr error
	}{
		{
			name: "wrong audience in JWT",
			mutate: func(_ string, _ *delegationExchangeResponse, claims *testJWTClaims) {
				claims.audience = "other-service"
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "wrong purpose in response",
			mutate: func(_ string, resp *delegationExchangeResponse, _ *testJWTClaims) {
				resp.Purpose = string(PurposeAutomationExecution)
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "wrong purpose in JWT",
			mutate: func(_ string, _ *delegationExchangeResponse, claims *testJWTClaims) {
				claims.purpose = string(PurposeAutomationExecution)
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "wrong resource",
			mutate: func(_ string, resp *delegationExchangeResponse, claims *testJWTClaims) {
				resp.Resource = "other_resource"
				claims.resource = "other_resource"
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "wrong action",
			mutate: func(_ string, resp *delegationExchangeResponse, claims *testJWTClaims) {
				resp.Action = "admin"
				claims.action = "admin"
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "wrong delegation id in JWT",
			mutate: func(_ string, _ *delegationExchangeResponse, claims *testJWTClaims) {
				claims.delegationID = "delegation-other"
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "expired delegated token",
			mutate: func(_ string, resp *delegationExchangeResponse, claims *testJWTClaims) {
				claims.issuedAt = now.Add(-2 * time.Minute)
				claims.expiresAt = now.Add(-time.Minute)
				resp.ExpiresAtMillis = claims.expiresAt.UnixMilli()
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "excessive TTL over 90s",
			mutate: func(_ string, resp *delegationExchangeResponse, claims *testJWTClaims) {
				claims.expiresAt = now.Add(5 * time.Minute)
				resp.ExpiresAtMillis = claims.expiresAt.UnixMilli()
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "outer expires_at_ms disagrees with JWT exp",
			mutate: func(_ string, resp *delegationExchangeResponse, _ *testJWTClaims) {
				resp.ExpiresAtMillis = now.Add(30 * time.Second).UnixMilli()
			},
			expectErr: ErrInvalidDelegationResponse,
		},
		{
			name: "cross-workspace mismatch in response",
			mutate: func(_ string, resp *delegationExchangeResponse, _ *testJWTClaims) {
				resp.WorkspaceID = "workspace-other"
			},
			expectErr: ErrCrossWorkspaceAccess,
		},
		{
			name: "cross-workspace mismatch in JWT",
			mutate: func(_ string, _ *delegationExchangeResponse, claims *testJWTClaims) {
				claims.workspaceID = "workspace-other"
			},
			expectErr: ErrCrossWorkspaceAccess,
		},
		{
			name: "non-Bearer token type",
			mutate: func(_ string, resp *delegationExchangeResponse, _ *testJWTClaims) {
				resp.TokenType = "MAC"
			},
			expectErr: ErrInvalidDelegationResponse,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				claims := testJWTClaims{
					issuer: srvURL, tenantID: "tenant-1", userID: "user-1", delegationID: "delegation-1",
					workspaceID: "workspace-1", audience: ControlAudience, resource: RuntimeWorkspaceResource,
					action: RuntimeWorkspaceAction, purpose: string(PurposeAgentExecution),
					issuedAt: now, expiresAt: now.Add(60 * time.Second),
				}
				resp := delegationExchangeResponse{
					TokenType:       "Bearer",
					ExpiresAtMillis: claims.expiresAt.UnixMilli(),
					WorkspaceID:     claims.workspaceID,
					Resource:        claims.resource,
					Action:          claims.action,
					Purpose:         claims.purpose,
				}
				testCase.mutate(srvURL, &resp, &claims)
				resp.AccessToken = makeTestDelegatedJWT(t, claims)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(resp)
			}))
			srvURL = srv.URL
			defer srv.Close()

			client := newTestClient(t, srv.URL, srv.URL, now)
			if _, err := client.ExchangeDelegation(context.Background()); !errors.Is(err, testCase.expectErr) {
				t.Fatalf("case %q: expected %v, got %v", testCase.name, testCase.expectErr, err)
			}
		})
	}
}

func TestCrossWorkspaceDisallowedCommandsAndControlErrors(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	t.Run("client blocks cross-workspace and disallowed commands before network", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		defer srv.Close()

		client := newTestClient(t, srv.URL, srv.URL, now)
		ctx := context.Background()

		if _, err := client.ExecuteWorkspaceCommand(ctx, protocol.NewGetWorkspaceCommand(protocol.GetWorkspaceRequest{WorkspaceID: "workspace-other"})); !errors.Is(err, ErrCrossWorkspaceAccess) {
			t.Fatalf("expected ErrCrossWorkspaceAccess, got %v", err)
		}
		if _, err := client.ExecuteWorkspaceCommand(ctx, protocol.NewDeleteWorkspaceCommand(protocol.DeleteWorkspaceCommand{
			CommandID: "cmd-del-1", WorkspaceID: "workspace-1", DeleteData: true,
		})); err == nil {
			t.Fatal("delete command should not be allowed under delegation")
		}
		if _, err := client.ExecuteWorkspaceCommand(ctx, protocol.NewListWorkspacesCommand(protocol.ListWorkspacesRequest{Limit: 10})); err == nil {
			t.Fatal("list command should not be allowed under delegation")
		}
		if _, err := client.StartWorkspace(ctx, ""); err == nil {
			t.Fatal("missing commandID should fail")
		}
		if _, err := client.NewSession(ctx, NewSessionRequest{WorkspaceID: "workspace-other"}); !errors.Is(err, ErrCrossWorkspaceAccess) {
			t.Fatalf("NewSession cross-workspace err=%v", err)
		}
		if _, err := client.GetRun(ctx, RunRequest{WorkspaceID: "workspace-other", SessionID: "s1", RunID: "r1"}); !errors.Is(err, ErrCrossWorkspaceAccess) {
			t.Fatalf("GetRun cross-workspace err=%v", err)
		}
		if _, err := client.GetSessionStatus(ctx, SessionStatusRequest{WorkspaceID: "workspace-other", SessionID: "s1"}); !errors.Is(err, ErrCrossWorkspaceAccess) {
			t.Fatalf("GetSessionStatus cross-workspace err=%v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls for client-side rejections, got %d", calls.Load())
		}
	})

	t.Run("Control error redacts token, invalidates cache, and rejects cross-workspace response", func(t *testing.T) {
		var identityCalls atomic.Int32
		var identityURL string
		identitySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			identityCalls.Add(1)
			jwt := makeTestDelegatedJWT(t, testJWTClaims{
				issuer: identityURL, tenantID: "tenant-1", userID: "user-1", delegationID: "delegation-1",
				workspaceID: "workspace-1", audience: ControlAudience, resource: RuntimeWorkspaceResource,
				action: RuntimeWorkspaceAction, purpose: string(PurposeAgentExecution),
				issuedAt: now, expiresAt: now.Add(60 * time.Second),
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(delegationExchangeResponse{
				AccessToken: jwt, TokenType: "Bearer", ExpiresAtMillis: now.Add(60 * time.Second).UnixMilli(),
				WorkspaceID: "workspace-1", Resource: RuntimeWorkspaceResource, Action: RuntimeWorkspaceAction, Purpose: string(PurposeAgentExecution),
			})
		}))
		identityURL = identitySrv.URL
		defer identitySrv.Close()

		const secretMsg = "secret-control-bearer-must-not-leak"
		var step atomic.Int32
		controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch step.Add(1) {
			case 1:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"control.delegation_invalid","message":"` + secretMsg + `"}`))
			case 2:
				_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceRejectedResult(protocol.CommandRejection{
					CommandID: "cmd-1", Code: protocol.RejectionConflict, Message: secretMsg,
				}))
			case 3:
				_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceResult(protocol.Workspace{
					WorkspaceID: "workspace-other", Status: protocol.WorkspaceReady,
				}))
			default:
				rt := protocol.RuntimeID("runtime-1")
				_ = json.NewEncoder(w).Encode(protocol.NewWorkspaceResult(protocol.Workspace{
					WorkspaceID: "workspace-1", Status: protocol.WorkspaceReady, ActiveRuntimeID: &rt,
				}))
			}
		}))
		defer controlSrv.Close()

		client := newTestClient(t, identitySrv.URL, controlSrv.URL, now)
		ctx := context.Background()

		// Step 1: 403 invalidates cache and redacts body
		_, err := client.GetWorkspace(ctx)
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden || strings.Contains(err.Error(), secretMsg) {
			t.Fatalf("unexpected 403 error: %v", err)
		}

		// Step 2: cache was invalidated, so identityCalls increments to 2; CommandRejectedError redacts message
		_, err = client.StartWorkspace(ctx, "cmd-1")
		var rejectedErr *CommandRejectedError
		if !errors.As(err, &rejectedErr) || rejectedErr.Code != protocol.RejectionConflict || strings.Contains(err.Error(), secretMsg) {
			t.Fatalf("unexpected rejection error: %v", err)
		}
		if identityCalls.Load() != 2 {
			t.Fatalf("expected cache invalidation after 403, identityCalls=%d", identityCalls.Load())
		}

		// Step 3: Control returns another workspace
		if _, err := client.GetWorkspace(ctx); !errors.Is(err, ErrCrossWorkspaceAccess) {
			t.Fatalf("expected ErrCrossWorkspaceAccess, got %v", err)
		}

		// Step 4: No WorkspaceAccessProvider -> fails closed with ErrDelegatedWorkspaceAccessUnavailable
		if _, err := client.NewSession(ctx, NewSessionRequest{WorkspaceID: "workspace-1"}); !errors.Is(err, ErrDelegatedWorkspaceAccessUnavailable) {
			t.Fatalf("expected ErrDelegatedWorkspaceAccessUnavailable without provider, got %v", err)
		}
	})

	t.Run("Control redirect is not followed", func(t *testing.T) {
		var targetCalls atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls.Add(1) }))
		defer target.Close()

		var identityURL string
		identitySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			jwt := makeTestDelegatedJWT(t, testJWTClaims{
				issuer: identityURL, tenantID: "tenant-1", userID: "user-1", delegationID: "delegation-1",
				workspaceID: "workspace-1", audience: ControlAudience, resource: RuntimeWorkspaceResource,
				action: RuntimeWorkspaceAction, purpose: string(PurposeAgentExecution),
				issuedAt: now, expiresAt: now.Add(60 * time.Second),
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(delegationExchangeResponse{
				AccessToken: jwt, TokenType: "Bearer", ExpiresAtMillis: now.Add(60 * time.Second).UnixMilli(),
				WorkspaceID: "workspace-1", Resource: RuntimeWorkspaceResource, Action: RuntimeWorkspaceAction, Purpose: string(PurposeAgentExecution),
			})
		}))
		identityURL = identitySrv.URL
		defer identitySrv.Close()

		controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		defer controlSrv.Close()

		client := newTestClient(t, identitySrv.URL, controlSrv.URL, now)
		_, err := client.GetWorkspace(context.Background())
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.Status != http.StatusTemporaryRedirect || targetCalls.Load() != 0 {
			t.Fatalf("Control redirect was followed or unexpected error: err=%v targetCalls=%d", err, targetCalls.Load())
		}
	})
}

func TestWorkspaceAccessValidationRejectsMismatchAndExpiredCredentials(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	client := newTestClient(t, "https://identity.example.com", "https://control.example.com", now)
	node := protocol.NodeID("node-1")
	rt := protocol.RuntimeID("runtime-1")
	workspace := protocol.Workspace{
		WorkspaceID:     "workspace-1",
		Status:          protocol.WorkspaceReady,
		AssignedNodeID:  &node,
		ActiveRuntimeID: &rt,
	}
	access := DelegatedAccess{
		TenantID:    "tenant-1",
		UserID:      "user-1",
		WorkspaceID: "workspace-1",
	}
	validAccess := func() DelegatedWorkspaceAccess {
		return DelegatedWorkspaceAccess{
			Connection: protocol.WorkspaceConnection{
				WorkspaceID: "workspace-1",
				RuntimeID:   "runtime-1",
				NodeID:      "node-1",
				Endpoint:    "https://runtime.example.com",
				Access: protocol.WorkspaceAccess{
					WorkspaceID: "workspace-1",
					Profile:     protocol.WorkspaceAccessClientV1,
					Token:       "runtime-token-1",
					ExpiresAt:   protocol.UnixMillis(now.Add(time.Minute).UnixMilli()),
				},
				Relay: &protocol.RelayClientProxyAccess{
					Endpoint:         "https://relay.example.com/v1/routes/route-1/nodes/node-1/runtimes/runtime-1",
					ConnectionTicket: "ticket-1",
					FrameKey:         "frame-key-1",
					ExpiresAt:        protocol.UnixMillis(now.Add(time.Minute).UnixMilli()),
					Scope: protocol.RelayRouteScope{
						RouteID:   "route-1",
						TenantID:  "tenant-1",
						UserID:    "user-1",
						RuntimeID: "runtime-1",
						NodeID:    "node-1",
					},
				},
			},
		}
	}

	if err := client.validateWorkspaceAccess(validAccess(), workspace, access); err != nil {
		t.Fatalf("valid workspace access rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*DelegatedWorkspaceAccess)
	}{
		{"wrong workspace", func(a *DelegatedWorkspaceAccess) { a.Connection.WorkspaceID = "workspace-other" }},
		{"wrong runtime", func(a *DelegatedWorkspaceAccess) { a.Connection.RuntimeID = "runtime-other" }},
		{"wrong node", func(a *DelegatedWorkspaceAccess) { a.Connection.NodeID = "node-other" }},
		{"unsafe endpoint", func(a *DelegatedWorkspaceAccess) { a.Connection.Endpoint = "https://user:pass@runtime.example.com" }},
		{"expired runtime token", func(a *DelegatedWorkspaceAccess) {
			a.Connection.Access.ExpiresAt = protocol.UnixMillis(now.Add(-time.Second).UnixMilli())
		}},
		{"wrong access workspace", func(a *DelegatedWorkspaceAccess) { a.Connection.Access.WorkspaceID = "workspace-other" }},
		{"wrong relay route", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.Scope.RouteID = "different" }},
		{"origin without route", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.Endpoint = "https://relay.example.com" }},
		{"remote cleartext relay", func(a *DelegatedWorkspaceAccess) {
			a.Connection.Relay.Endpoint = strings.Replace(a.Connection.Relay.Endpoint, "https:", "http:", 1)
		}},
		{"wrong relay tenant scope", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.Scope.TenantID = "tenant-other" }},
		{"wrong relay user scope", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.Scope.UserID = "user-other" }},
		{"expired relay access", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.ExpiresAt = protocol.UnixMillis(now.UnixMilli()) }},
		{"missing relay frame key", func(a *DelegatedWorkspaceAccess) { a.Connection.Relay.FrameKey = "" }},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			candidate := validAccess()
			testCase.mutate(&candidate)
			if err := client.validateWorkspaceAccess(candidate, workspace, access); err == nil {
				t.Fatalf("expected %s to be rejected", testCase.name)
			}
		})
	}
}

func TestRuntimeContractRejectsOutsideNamespaceAndRedactsErrorBody(t *testing.T) {
	if err := validateRuntimeRequest(http.MethodGet, "/praxis/v1/workspaces/workspace-1/sessions"); err != nil {
		t.Fatal(err)
	}
	for _, badPath := range []string{
		"/v1/workspaces/workspace-1/sessions",
		"/legacy/v1/workspaces/workspace-1/sessions",
		"/praxis/v1/../other/workspaces/workspace-1/sessions",
		"//praxis/v1/workspaces/workspace-1/sessions",
		"/praxis/v1/workspaces/workspace-1/sessions#frag",
	} {
		if err := validateRuntimeRequest(http.MethodGet, badPath); err == nil {
			t.Fatalf("invalid Runtime path was accepted: %q", badPath)
		}
	}
	if string(relayKeyContext) != "praxis-relay-http-v1\x00" {
		t.Fatalf("unexpected Relay key context: %q", relayKeyContext)
	}

	const sensitive = "provider-token-must-not-leak"
	err := requireRuntimeSuccess(&runtimeHTTPResponse{
		StatusCode: http.StatusBadGateway,
		Route:      "direct",
		Body:       io.NopCloser(strings.NewReader(sensitive)),
	})
	if err == nil || strings.Contains(err.Error(), sensitive) {
		t.Fatalf("Runtime error body was exposed: %v", err)
	}
}

func TestSensitiveValueFormattingIsRedacted(t *testing.T) {
	const sensitive = "model-token-must-not-leak"
	content := Text(sensitive)
	values := []any{
		ServiceToken{AccessToken: sensitive, ExpiresAt: time.Now().Add(time.Minute)},
		DelegatedAccess{AccessToken: sensitive, TokenType: "Bearer", DelegationID: "del-1", WorkspaceID: "ws-1", Audience: ControlAudience},
		DelegatedWorkspaceAccess{
			Connection: protocol.WorkspaceConnection{
				WorkspaceID: "ws-1",
				RuntimeID:   "rt-1",
				NodeID:      "node-1",
				Endpoint:    "https://" + sensitive + ".example",
				Access:      protocol.WorkspaceAccess{WorkspaceID: "ws-1", Profile: protocol.WorkspaceAccessClientV1, Token: sensitive},
				Relay:       &protocol.RelayClientProxyAccess{ConnectionTicket: sensitive, FrameKey: sensitive},
			},
			AdmissionArtifact: sensitive,
		},
		content,
		PromptRequest{WorkspaceID: "workspace-1", SessionID: "session-1", MessageID: "message-1", Content: []ContentBlock{content}},
		PromptResult{WorkspaceID: "workspace-1", SessionID: "session-1", RunID: "run-1", AssistantText: sensitive},
		RunError{Code: "provider_failed", Message: sensitive},
		LoadSessionResult{WorkspaceID: "workspace-1", SessionID: "session-1", RunID: "run-1", AssistantText: sensitive},
		SteerRequest{WorkspaceID: "workspace-1", SessionID: "session-1", ExpectedRunID: "run-1", MessageID: "message-1", Content: []ContentBlock{content}},
		StopRequest{WorkspaceID: "workspace-1", SessionID: "session-1", RunID: "run-1", CommandID: "cmd-1", Reason: sensitive},
		RepositoryExecutionFact{Branch: sensitive, Head: sensitive},
		PullRequestExecutionFact{Title: sensitive, URL: "https://example.test/" + sensitive, HeadRefName: sensitive},
	}
	for _, value := range values {
		for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
			if formatted := fmt.Sprintf(format, value); strings.Contains(formatted, sensitive) {
				t.Fatalf("%T formatted with %s leaked sensitive content: %s", value, format, formatted)
			}
		}
	}
}

type testJWTClaims struct {
	issuer       string
	tenantID     string
	userID       string
	delegationID string
	workspaceID  string
	audience     string
	resource     string
	action       string
	purpose      string
	issuedAt     time.Time
	expiresAt    time.Time
}

func makeTestDelegatedJWT(t *testing.T, input testJWTClaims) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{
		"alg": "EdDSA",
		"kid": "key-1",
		"typ": delegatedAccessTokenType,
	})
	payload, _ := json.Marshal(map[string]any{
		"iss":                    input.issuer,
		"sub":                    "user:" + input.userID,
		"aud":                    input.audience,
		"exp":                    input.expiresAt.Unix(),
		"iat":                    input.issuedAt.Unix(),
		"nbf":                    input.issuedAt.Unix(),
		"jti":                    "jti-1",
		"principal_type":         delegatedAccessPrincipalType,
		"delegation_id":          input.delegationID,
		"delegation_revision":    "del-rev-1",
		"tenant_id":              input.tenantID,
		"user_id":                input.userID,
		"workspace_id":           input.workspaceID,
		"resource":               input.resource,
		"action":                 input.action,
		"purpose":                input.purpose,
		"authorization_revision": "auth-rev-1",
		"act": map[string]any{
			"sub":                    "service:agent-service-1",
			"application_key":        "agent-service-1",
			"credential_id":          "cred-1",
			"authorization_revision": "actor-rev-1",
		},
		"acr": delegatedAccessAssurance,
		"amr": []string{delegatedAccessAuthMethodServiceToken, delegatedAccessAuthMethodDelegation},
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func assertStrictDelegationHeaders(t *testing.T, r *http.Request, expectedPath, expectedBearer string) {
	t.Helper()
	if r.Method != http.MethodPost || r.URL.Path != expectedPath || r.URL.RawQuery != "" ||
		r.ContentLength <= 0 || len(r.TransferEncoding) != 0 {
		t.Fatalf("invalid request shape: method=%s path=%s query=%s len=%d te=%v",
			r.Method, r.URL.Path, r.URL.RawQuery, r.ContentLength, r.TransferEncoding)
	}
	if r.Header.Get("Authorization") != "Bearer "+expectedBearer || len(r.Header.Values("Authorization")) != 1 {
		t.Fatalf("unexpected Authorization header")
	}
	if r.Header.Get("Accept") != "application/json" || len(r.Header.Values("Accept")) != 1 {
		t.Fatalf("unexpected Accept header: %v", r.Header.Values("Accept"))
	}
	if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		t.Fatalf("unexpected Content-Type header: %v", r.Header.Values("Content-Type"))
	}
	for _, forbidden := range []string{
		"Origin", "Cookie", "Referer", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"X-Tenant-ID", "X-Domainry-Tenant-ID", "X-Praxis-Tenant-ID", "X-User-ID", "X-Domainry-User-ID",
		"X-Principal-ID", "X-Authorization-Revision", "DPoP", "Idempotency-Key", "Content-Encoding",
	} {
		if len(r.Header.Values(forbidden)) != 0 {
			t.Fatalf("forbidden ambient header %q was sent", forbidden)
		}
	}
}

func newTestClient(t *testing.T, identityURL, controlURL string, now time.Time) *Client {
	t.Helper()
	client, err := New(Config{
		IdentityEndpoint: identityURL,
		ControlEndpoint:  controlURL,
		DelegationID:     "delegation-1",
		WorkspaceID:      "workspace-1",
		Purpose:          PurposeAgentExecution,
		Now:              func() time.Time { return now },
		ServiceTokens: ServiceTokenFunc(func(context.Context, ServiceTokenRequest) (ServiceToken, error) {
			return ServiceToken{AccessToken: "svc-token-1", ExpiresAt: now.Add(time.Minute)}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func writeSSEWorkspaceEvents(t *testing.T, w io.Writer, workspaceID, sessionID, runID string, now time.Time) {
	t.Helper()
	batch := makeWorkspaceEventBatch(t, workspaceID, sessionID, runID, now)
	for _, event := range batch.Events {
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(w, "event: workspace_event\ndata: %s\n\n", raw)
	}
}

func makeWorkspaceEventBatch(t *testing.T, workspaceID, sessionID, runID string, now time.Time) protocol.WorkspaceEventBatch {
	t.Helper()
	sid := protocol.SessionID(sessionID)
	ts := protocol.UnixMillis(now.UnixMilli())

	event1JSON := fmt.Sprintf(`{"eventId":"ev-1","workspaceId":%q,"sequence":1,"sessionId":%q,"occurredAt":%d,"data":{"event":"run_created","payload":{"runId":%q,"workspaceId":%q,"sessionId":%q,"status":"running","startedAt":%d,"finishedAt":null,"error":null}}}`,
		workspaceID, sessionID, ts, runID, workspaceID, sessionID, ts)
	event2JSON := fmt.Sprintf(`{"eventId":"ev-2","workspaceId":%q,"sequence":2,"sessionId":%q,"occurredAt":%d,"data":{"event":"agent_session_update","payload":{"runId":%q,"update":{"mediaType":"application/vnd.domainry.goose.message+json","body":{"id":"assistant-msg-1","role":"assistant","content":[{"type":"text","text":"Hello from Runtime"}]}}}}}`,
		workspaceID, sessionID, ts, runID)
	event3JSON := fmt.Sprintf(`{"eventId":"ev-3","workspaceId":%q,"sequence":3,"sessionId":%q,"occurredAt":%d,"data":{"event":"run_status_changed","payload":{"runId":%q,"previous":"running","current":"completed","error":null}}}`,
		workspaceID, sessionID, ts, runID)

	events := make([]protocol.WorkspaceEvent, 3)
	for i, raw := range []string{event1JSON, event2JSON, event3JSON} {
		if err := protocol.DecodeStrict([]byte(raw), &events[i]); err != nil {
			t.Fatalf("decode fixture event %d: %v", i+1, err)
		}
	}
	_ = sid
	return protocol.WorkspaceEventBatch{
		WorkspaceID:  protocol.WorkspaceID(workspaceID),
		Events:       events,
		LastSequence: 3,
		HasMore:      false,
	}
}

func writeNDJSON(w io.Writer, value any) {
	encoded, _ := json.Marshal(value)
	_, _ = w.Write(encoded)
	_, _ = w.Write([]byte("\n"))
}

func checkRelayProof(t *testing.T, proof, thumbprint, ticket, target string, now int64) {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Error("missing relay proof")
		return
	}
	decode := base64.RawURLEncoding.DecodeString
	header, _ := decode(parts[0])
	payload, _ := decode(parts[1])
	sig, _ := decode(parts[2])
	var h struct {
		Alg, Typ string
		Jwk      json.RawMessage
	}
	var k struct{ Kty, Crv, X string }
	var p struct {
		Htm, Htu, Ath, Jti string
		Iat                int64
	}
	if json.Unmarshal(header, &h) != nil || json.Unmarshal(h.Jwk, &k) != nil || json.Unmarshal(payload, &p) != nil ||
		h.Alg != "EdDSA" || h.Typ != "dpop+jwt" || k.Kty != "OKP" || k.Crv != "Ed25519" || proofDigest(string(h.Jwk)) != thumbprint ||
		p.Htm != "POST" || p.Htu != target || p.Ath != proofDigest(ticket) || p.Iat != now || p.Jti == "" {
		t.Error("invalid relay proof binding")
		return
	}
	pub, _ := decode(k.X)
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Error("invalid relay signature")
	}
}

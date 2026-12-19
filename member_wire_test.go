package praxissdk

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

// Real Relay HTTP and Node WebSocket transports. Only ticket issuance, the
// heartbeat grant and the final Runtime HTTP handler are test fixtures.
func TestMemberRelayWire(t *testing.T) {
	relay, node := os.Getenv("PRAXIS_RELAY_BIN"), os.Getenv("PRAXIS_NODE_TEST")
	if relay == "" || node == "" {
		t.Skip("run scripts/test-member-relay.sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	start := func(cmd *exec.Cmd) {
		var log bytes.Buffer
		cmd.Stdout = &log
		cmd.Stderr = &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Log(log.String())
			}
		})
	}
	encode := base64.RawURLEncoding.EncodeToString
	nodePub, nodeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := dir
	if controlledDir := os.Getenv("PRAXIS_WIRE_NODE_DIR"); controlledDir != "" && os.Getenv("PRAXIS_WIRE_CONTROL") == "1" {
		nodeDir = controlledDir
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node-signing-key"), []byte(encode(nodeKey.Seed())), 0600); err != nil {
		t.Fatal(err)
	}
	nodeThumb := proofDigest(`{"crv":"Ed25519","kty":"OKP","x":"` + encode(nodePub) + `"}`)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	origin := "http://" + addr
	proof, err := newRelayProofSigner()
	if err != nil {
		t.Fatal(err)
	}
	var live struct {
		Endpoint  string
		Parent    protocol.RuntimeAccess
		Session   string
		Artifacts []string
		RunID     string
		Bundle    json.RawMessage
	}

	var external struct {
		Connection               protocol.WorkspaceConnection
		NodeEndpoint, NodeTicket string
		Live                     json.RawMessage
	}
	var bundle, iss, nodeTicket, nodeEndpoint string
	var connection protocol.WorkspaceConnection
	var scope protocol.RelayRouteScope
	var ticket func(string, string) string
	now := time.Now().Unix()
	controlled := os.Getenv("PRAXIS_WIRE_CONTROL") == "1"
	if controlled {
		hello := os.NewFile(3, "control-hello")
		if err := json.NewEncoder(hello).Encode(map[string]string{"origin": origin, "nodeKey": encode(nodePub), "proof": proof.thumbprint}); err != nil {
			t.Fatal(err)
		}
		hello.Close()
		if json.NewDecoder(os.Stdin).Decode(&external) != nil || json.Unmarshal(external.Live, &live) != nil || external.Connection.Relay == nil {
			t.Fatal("missing Control connection")
		}
		connection = external.Connection
		scope = connection.Relay.Scope
		nodeTicket, nodeEndpoint = external.NodeTicket, external.NodeEndpoint
		iss = "https://example.com"
		bundle = write("keys.json", string(live.Bundle))
	} else {
		pub, issuer, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		bundle = write("keys.json", `{"keys":[{"kty":"OKP","use":"sig","alg":"EdDSA","kid":"0123456789abcdef","crv":"Ed25519","x":"`+encode(pub)+`"}]}`)
		iss = "https://identity.example.com/runtime"

		scope = protocol.RelayRouteScope{TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", NodeID: "pool-wire", RouteID: "route-a", AuthorizationRevision: "revision-a"}
		ticket = func(purpose, thumb string) string {
			header := encode([]byte(`{"alg":"EdDSA","kid":"0123456789abcdef","typ":"praxis-connection+jwt"}`))
			payload, err := json.Marshal(map[string]any{
				"iss": iss, "sub": "runtime:runtime-a", "aud": "praxis-relay", "azp": "service:praxis-control",
				"exp": now + 60, "iat": now, "nbf": now, "jti": rand.Text(), "principal_type": "connection_ticket",
				"tenant_id": scope.TenantID, "user_id": scope.UserID, "runtime_id": scope.RuntimeID, "node_id": scope.NodeID,
				"route_id": scope.RouteID, "purpose": purpose, "authorization_revision": scope.AuthorizationRevision, "cnf": map[string]string{"jkt": thumb}})
			if err != nil {
				t.Fatal(err)
			}
			input := header + "." + encode(payload)
			return input + "." + encode(ed25519.Sign(issuer, []byte(input)))
		}

		nodeTicket = ticket("relay_node_tunnel", nodeThumb)
		nodeEndpoint = "ws://" + addr + "/v1/nodes/pool-wire/runtimes/runtime-a/routes/route-a/tunnel"
		if os.Getenv("PRAXIS_WIRE_GOOSE") == "1" {
			if err := json.NewDecoder(os.Stdin).Decode(&live); err != nil {
				t.Fatal("invalid Goose fixture")
			}
		}
	}
	if os.Getenv("PRAXIS_WIRE_GOOSE") == "1" && (!strings.HasPrefix(live.Endpoint, "http://127.0.0.1:") || !scopeIdentifierPattern.MatchString(live.Session)) {
		t.Fatal("invalid Goose endpoint")
	}
	start(exec.CommandContext(ctx, relay, "--listen", addr, "--public-origin", origin, "--identity-issuer", iss, "--identity-trust-bundle", bundle, "--monitoring-token-file", write("metrics", rand.Text()+rand.Text())))
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal("Relay did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	expires := protocol.UnixMillis((now + 60) * 1000)
	parent, err := protocol.IssueRuntimeAccess([]byte(rand.Text()), expires)
	if err != nil {
		t.Fatal(err)
	}
	workspace := protocol.WorkspaceID("one")
	if live.Endpoint != "" {
		parent = live.Parent
		workspace = "workspace-a"
	}
	grant, err := protocol.AttenuateWorkspaceAccess(parent, workspace, protocol.WorkspaceAccessClientV1)
	if err != nil {
		t.Fatal(err)
	}
	var finishDeck func(*Client, string)
	if deck := os.Getenv("PRAXIS_DECK_WIRE_TEST"); deck != "" {
		if controlled || live.Endpoint == "" {
			t.Fatal("Deck test requires local fixture issuer and Code endpoint")
		}
		thumb, send := startDeckWire(t, ctx, deck, origin)
		input, err := json.Marshal(map[string]any{"origin": origin, "nodeKey": encode(nodePub), "nodeProof": nodeThumb, "sdkProof": proof.thumbprint, "browserProof": thumb, "parent": parent})
		if err != nil {
			t.Fatal(err)
		}
		control := exec.CommandContext(ctx, os.Getenv("PRAXIS_DECK_CONTROL_TEST"), "-test.run", "^TestDeckWorkspaceWire$")
		control.Stdin = bytes.NewReader(input)
		output, err := control.Output()
		var grants struct {
			SDK, Browser protocol.WorkspaceConnection
			NodeEndpoint string
		}
		if err != nil || json.NewDecoder(bytes.NewReader(output)).Decode(&grants) != nil || grants.SDK.Relay == nil || grants.Browser.Relay == nil {
			t.Fatalf("Control Deck grant exchange failed: %v", err)
		}
		connection = grants.SDK
		scope = connection.Relay.Scope
		nodeEndpoint = grants.NodeEndpoint
		nodeTicket = ticket("relay_node_tunnel", nodeThumb)
		connection.Relay.ConnectionTicket = ticket("relay_client_proxy", proof.thumbprint)
		grants.Browser.Relay.ConnectionTicket = ticket("relay_client_proxy", thumb)
		finishDeck = func(client *Client, path string) {
			// Both connections target the same route. A different holder must still be rejected.
			response, err := client.runtimeRequest(ctx, grants.Browser, http.MethodGet, path, "", nil)
			if response != nil {
				response.Body.Close()
			}
			var rejected *RuntimeConnectionError
			if !errors.As(err, &rejected) || rejected.Status != 401 {
				t.Fatal("browser ticket not bound to its own key")
			}
			t.Log("SDK proof with browser ticket rejected (401)")
			send(grants.Browser)
		}
	}
	frameKey, err := protocol.DeriveRelayFrameKey(parent, scope)
	if err != nil {
		t.Fatal(err)
	}
	if controlled || finishDeck != nil {
		if connection.NodeID != "pool-wire" || connection.RuntimeID != "runtime-a" || connection.WorkspaceID != workspace || connection.Relay.FrameKey != frameKey || connection.Access.Token != grant.Token || !strings.HasPrefix(connection.Relay.Endpoint, origin+"/") || !strings.HasPrefix(nodeEndpoint, "ws://"+addr+"/") {
			t.Fatal("Control returned an inconsistent workspace connection")
		}
		t.Log("Control connection verified")
	} else {
		connection = protocol.WorkspaceConnection{NodeID: scope.NodeID, RuntimeID: scope.RuntimeID, WorkspaceID: workspace, Endpoint: "praxis-node://member", Access: grant,
			Relay: &protocol.RelayClientProxyAccess{Scope: scope, FrameKey: frameKey, ExpiresAt: expires, ConnectionTicket: ticket("relay_client_proxy", proof.thumbprint), Endpoint: origin + "/v1/routes/route-a/nodes/pool-wire/runtimes/runtime-a"}}
	}
	var hits atomic.Int32
	path := "/praxis/v1/workspaces/" + string(workspace) + "/events"
	target := live.Endpoint
	if target != "" {
		path = "/praxis/v1/workspaces/workspace-a/sessions/" + live.Session
	} else {
		runtime := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path != path || r.Header.Get("X-Secret-Key") != grant.Token || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" {
				t.Error("wrong Runtime authority")
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, "verified")
		}))
		defer runtime.Close()

		target = runtime.URL
	}
	in, err := json.Marshal(map[string]any{"dir": nodeDir, "scope": scope, "parent": parent, "ticket": nodeTicket, "runtime": target,
		"endpoint": nodeEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, node, "--ignored", "--exact", "relay::tests::member_relay_wire", "--nocapture")
	cmd.Stdin = bytes.NewReader(in)
	relayStarted := time.Now()
	start(cmd)
	client := &Client{relayProof: proof, http: cloneHardenedHTTPClient(nil), now: time.Now}
	for {
		response, err := client.runtimeRequest(ctx, connection, "GET", path, "application/json", nil)
		var rejected *RuntimeConnectionError
		if errors.As(err, &rejected) && rejected.Status == 503 && ctx.Err() == nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 {
			t.Fatalf("response status %d, read error %v", response.StatusCode, err)
		}
		if live.Endpoint != "" {
			var session struct{ SessionID, WorkspaceID, Title string }
			if json.Unmarshal(body, &session) != nil || session.SessionID != live.Session || session.WorkspaceID != string(workspace) || session.Title != "Restart check" {
				t.Fatal("wrong Goose session")
			}
			t.Log("SDK -> Relay -> Node -> Goose returned the original session")
			if os.Getenv("PRAXIS_MEMBER_BENCH") == "1" {
				t.Logf("BENCH relay first_us=%d", time.Since(relayStarted).Microseconds())
				for range 20 {
					begin := time.Now()
					res, err := client.runtimeRequest(ctx, connection, "GET", path, "application/json", nil)
					if err != nil {
						t.Fatal(err)
					}
					data, err := io.ReadAll(res.Body)
					res.Body.Close()
					elapsed := time.Since(begin)
					var read struct{ SessionID, WorkspaceID, Title string }
					if err != nil || res.StatusCode != 200 || json.Unmarshal(data, &read) != nil || read != session {
						t.Fatal("warm relay session mismatch")
					}
					t.Logf("BENCH relay read_us=%d", elapsed.Microseconds())
				}
			}
		} else if string(body) != "verified" {
			t.Fatal("bad fixture response")
		}
		break
	}
	if _, err := client.runtimeRequest(ctx, connection, "GET", strings.Replace(path, string(workspace), "workspace-other", 1), "", nil); err == nil {
		t.Fatal("foreign workspace reached Runtime")
	}
	if len(live.Artifacts) > 0 {
		if live.Endpoint == "" || len(live.Artifacts) != 4 || live.RunID == "" {
			t.Fatal("invalid admission fixture")
		}
		revision := func() protocol.EventSequence {
			t.Helper()
			var rev protocol.ConversationRevision
			if err := client.runtimeJSON(ctx, connection, http.MethodGet, path+"/revision", nil, &rev); err != nil {
				t.Fatal(err)
			}
			if rev.WorkspaceID != workspace || string(rev.SessionID) != live.Session {
				t.Fatal("wrong revision scope")
			}
			return rev.EventSequence
		}
		initial := revision()
		accepted := false
		for _, idx := range []int{-1, 1, 2, 3, 0, 0} {
			req := protocol.SubmitConversationPromptRequest{MessageID: "message-1", Content: []protocol.ConversationContentBlock{protocol.NewConversationText("Explain this local function")}}
			if idx == 2 {
				req.MessageID = "message-2"
			}
			if idx == 3 {
				req.MessageID = "message-3"
			}
			if idx >= 0 {
				req.AdmissionArtifact = &live.Artifacts[idx]
			}
			payload, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			res, err := client.runtimeRequest(ctx, connection, http.MethodPost, conversationRunsPath(string(workspace), live.Session), "application/json", payload)
			if err != nil {
				t.Fatalf("admission case %d request failed: %v", idx, err)
			}
			data, err := io.ReadAll(io.LimitReader(res.Body, 65536))
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if accepted {
				if res.StatusCode != http.StatusBadRequest {
					t.Fatalf("stale signed prompt got HTTP %d", res.StatusCode)
				}
				t.Log("old revision rejected")
				continue
			}
			if idx != 0 {
				if res.StatusCode != http.StatusBadRequest {
					t.Fatalf("admission negative case %d got HTTP %d", idx, res.StatusCode)
				}
				if revision() != initial {
					t.Fatal("rejected prompt changed revision")
				}
				continue
			}
			var run protocol.ConversationRunAccepted
			if res.StatusCode != http.StatusAccepted || json.Unmarshal(data, &run) != nil || run.WorkspaceID != workspace || string(run.SessionID) != live.Session || run.MessageID != req.MessageID || string(run.RunID) != live.RunID {
				t.Fatalf("expected matching accepted run, got HTTP %d", res.StatusCode)
			}
			if revision() <= initial {
				t.Fatal("accepted prompt did not advance revision")
			}
			accepted = true
			t.Log("signed Guard prompt accepted")
		}
	}
	if finishDeck != nil {
		finishDeck(client, path)
	}
	client.relayProof, err = newRelayProofSigner()
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.runtimeRequest(ctx, connection, "GET", path, "", nil)
	var rejected *RuntimeConnectionError
	if !errors.As(err, &rejected) || rejected.Status != 401 || (live.Endpoint == "" && hits.Load() != 1) {
		t.Fatalf("wrong proof result %v, hits %d", err, hits.Load())
	}
	t.Log("wrong signing key and cross-workspace path rejected before Runtime")
}

func startDeckWire(t *testing.T, ctx context.Context, script, origin string) (string, func(protocol.WorkspaceConnection)) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "node", script, origin)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			in.Close()
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	var thumb string
	if json.NewDecoder(io.LimitReader(out, 1024)).Decode(&thumb) != nil || len(thumb) != 43 {
		t.Fatal("invalid browser proof key")
	}
	return thumb, func(connection protocol.WorkspaceConnection) {
		if err := json.NewEncoder(in).Encode(connection); err != nil {
			t.Fatal(err)
		}
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal("Deck Relay exchange failed", err)
		}
		t.Log("Verdent browser -> Relay -> Node verified sidebar, native models and login status")
	}
}

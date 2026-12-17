package praxissdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

const (
	Version = "0.2.0"

	IdentityAudience           = "praxis-identity"
	DelegationExchangeResource = "resource_delegation"
	DelegationExchangeAction   = "exchange"
	DelegationExchangePath     = "/praxis/service/resource-delegations/exchange"

	ControlAudience          = "praxis-control"
	RuntimeWorkspaceResource = "runtime_workspace"
	RuntimeWorkspaceAction   = "operate"

	MaximumDelegatedTokenTTL = 90 * time.Second

	delegatedTokenRefreshMargin = 5 * time.Second
	delegatedTokenClockSkew     = 30 * time.Second
	defaultHTTPTimeout          = 30 * time.Second
	maximumIdentifierLen        = 256
	maximumTokenBytes           = 16 << 10
	maximumExchangeBodyBytes    = 64 << 10
	maximumControlRequestBytes  = 4 << 10
	maximumControlResponseBytes = 2 << 20
)

var (
	ErrInvalidConfig                       = errors.New("Praxis SDK configuration is invalid")
	ErrDelegatedWorkspaceAccessUnavailable = errors.New("Praxis delegated Workspace access is unavailable")
	ErrCrossWorkspaceAccess                = errors.New("requested Workspace does not match the delegated Workspace")
	ErrInvalidDelegationResponse           = errors.New("Praxis Identity returned an invalid Resource Delegation response")

	scopeIdentifierPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	authorizationRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	errorCodePattern             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

type Purpose string

const (
	PurposeAgentExecution       Purpose = "agent_execution"
	PurposeAutomationExecution  Purpose = "automation_execution"
	PurposeIntegrationExecution Purpose = "integration_execution"
)

func (purpose Purpose) Valid() bool {
	switch purpose {
	case PurposeAgentExecution, PurposeAutomationExecution, PurposeIntegrationExecution:
		return true
	default:
		return false
	}
}

type ServiceTokenRequest struct {
	Audience string
	Resource string
	Action   string
}

type ServiceToken struct {
	AccessToken string
	ExpiresAt   time.Time
}

func (value ServiceToken) String() string {
	return "ServiceToken{access_token:[redacted], expires_at:" + strconv.FormatInt(value.ExpiresAt.UnixMilli(), 10) + "}"
}

func (value ServiceToken) GoString() string { return value.String() }

func (value ServiceToken) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type ServiceTokenProvider interface {
	ServiceToken(ctx context.Context, request ServiceTokenRequest) (ServiceToken, error)
}

type ServiceTokenFunc func(ctx context.Context, request ServiceTokenRequest) (ServiceToken, error)

func (function ServiceTokenFunc) ServiceToken(ctx context.Context, request ServiceTokenRequest) (ServiceToken, error) {
	return function(ctx, request)
}

type DelegatedAccess struct {
	// WorkspaceAccess providers must bind Relay tickets to this public key thumbprint.
	RelayProofKeyThumbprint string
	AccessToken             string
	TokenType               string
	ExpiresAt               time.Time
	DelegationID            string
	TenantID                string
	UserID                  string
	WorkspaceID             string
	Audience                string
	Resource                string
	Action                  string
	Purpose                 Purpose
}

func (value DelegatedAccess) String() string {
	return "DelegatedAccess{access_token:[redacted], token_type:" + strconv.Quote(value.TokenType) +
		", expires_at:" + strconv.FormatInt(value.ExpiresAt.UnixMilli(), 10) +
		", delegation_id:" + strconv.Quote(value.DelegationID) +
		", workspace_id:" + strconv.Quote(value.WorkspaceID) +
		", audience:" + strconv.Quote(value.Audience) +
		", resource:" + strconv.Quote(value.Resource) +
		", action:" + strconv.Quote(value.Action) +
		", purpose:" + strconv.Quote(string(value.Purpose)) + "}"
}

func (value DelegatedAccess) GoString() string { return value.String() }

func (value DelegatedAccess) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type DelegatedWorkspaceAccess struct {
	Connection        protocol.WorkspaceConnection
	AdmissionArtifact string
}

func (value DelegatedWorkspaceAccess) String() string {
	return "DelegatedWorkspaceAccess{connection:" + value.Connection.String() + ", admission_artifact:[redacted]}"
}

func (value DelegatedWorkspaceAccess) GoString() string { return value.String() }

func (value DelegatedWorkspaceAccess) Format(state fmt.State, _ rune) {
	writeFormatted(state, value.String())
}

type WorkspaceAccessProvider interface {
	WorkspaceAccess(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess) (DelegatedWorkspaceAccess, error)
}

type WorkspaceAccessFunc func(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess) (DelegatedWorkspaceAccess, error)

func (function WorkspaceAccessFunc) WorkspaceAccess(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess) (DelegatedWorkspaceAccess, error) {
	return function(ctx, workspace, access)
}

type SessionStatusProvider interface {
	SessionStatus(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess, sessionID string) (SessionStatusResult, error)
}

type SessionStatusFunc func(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess, sessionID string) (SessionStatusResult, error)

func (function SessionStatusFunc) SessionStatus(ctx context.Context, workspace protocol.Workspace, access DelegatedAccess, sessionID string) (SessionStatusResult, error) {
	return function(ctx, workspace, access, sessionID)
}

type Config struct {
	IdentityEndpoint string
	ControlEndpoint  string
	DelegationID     string
	WorkspaceID      string
	Purpose          Purpose
	ServiceTokens    ServiceTokenProvider
	WorkspaceAccess  WorkspaceAccessProvider
	SessionStatus    SessionStatusProvider
	HTTPClient       *http.Client
	Now              func() time.Time
}

type Client struct {
	relayProof       relayProofSigner
	identityEndpoint *url.URL
	controlEndpoint  *url.URL
	delegationID     string
	workspaceID      string
	purpose          Purpose
	serviceTokens    ServiceTokenProvider
	workspaceAccess  WorkspaceAccessProvider
	sessionStatus    SessionStatusProvider
	http             *http.Client
	now              func() time.Time

	mutex           sync.Mutex
	cachedDelegated *DelegatedAccess
}

func New(config Config) (*Client, error) {
	identityEndpoint, err := parseServiceOrigin(config.IdentityEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: Identity %v", ErrInvalidConfig, err)
	}
	controlEndpoint, err := parseServiceOrigin(config.ControlEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: Control %v", ErrInvalidConfig, err)
	}
	delegationID, err := validScopeIdentifier(config.DelegationID, "Delegation")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	workspaceID, err := validScopeIdentifier(config.WorkspaceID, "Workspace")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	purpose := Purpose(strings.TrimSpace(string(config.Purpose)))
	if !purpose.Valid() {
		return nil, fmt.Errorf("%w: Purpose must be agent_execution, automation_execution, or integration_execution", ErrInvalidConfig)
	}
	if config.ServiceTokens == nil {
		return nil, fmt.Errorf("%w: service token provider is required", ErrInvalidConfig)
	}

	httpClient := cloneHardenedHTTPClient(config.HTTPClient)
	now := config.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}

	proof, err := newRelayProofSigner()
	if err != nil {
		return nil, err
	}
	return &Client{
		relayProof:       proof,
		identityEndpoint: identityEndpoint,
		controlEndpoint:  controlEndpoint,
		delegationID:     delegationID,
		workspaceID:      workspaceID,
		purpose:          purpose,
		serviceTokens:    config.ServiceTokens,
		workspaceAccess:  config.WorkspaceAccess,
		sessionStatus:    config.SessionStatus,
		http:             httpClient,
		now:              now,
	}, nil
}

func (client *Client) DelegationID() string {
	if client == nil {
		return ""
	}
	return client.delegationID
}

func (client *Client) WorkspaceID() string {
	if client == nil {
		return ""
	}
	return client.workspaceID
}

func (client *Client) Purpose() Purpose {
	if client == nil {
		return ""
	}
	return client.purpose
}

func (client *Client) requireConfigured() error {
	if client == nil || client.identityEndpoint == nil || client.controlEndpoint == nil ||
		client.delegationID == "" || client.workspaceID == "" || !client.purpose.Valid() ||
		client.serviceTokens == nil || client.http == nil || client.now == nil {
		return ErrInvalidConfig
	}
	return nil
}

func (client *Client) requireDelegatedWorkspace(workspaceID string) (string, error) {
	if err := client.requireConfigured(); err != nil {
		return "", err
	}
	normalized, err := validScopeIdentifier(workspaceID, "Workspace")
	if err != nil {
		return "", err
	}
	if normalized != client.workspaceID {
		return "", ErrCrossWorkspaceAccess
	}
	return normalized, nil
}

func (client *Client) serviceAccess(ctx context.Context, workspaceID string) (DelegatedWorkspaceAccess, error) {
	if _, err := client.requireDelegatedWorkspace(workspaceID); err != nil {
		return DelegatedWorkspaceAccess{}, err
	}
	if ctx == nil {
		return DelegatedWorkspaceAccess{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return DelegatedWorkspaceAccess{}, err
	}
	access, err := client.delegatedAccess(ctx)
	if err != nil {
		return DelegatedWorkspaceAccess{}, err
	}
	workspace, err := client.getWorkspaceWithAccess(ctx, access)
	if err != nil {
		return DelegatedWorkspaceAccess{}, err
	}
	if workspace.Status != protocol.WorkspaceReady || workspace.ActiveRuntimeID == nil || strings.TrimSpace(string(*workspace.ActiveRuntimeID)) == "" {
		return DelegatedWorkspaceAccess{}, ErrDelegatedWorkspaceAccessUnavailable
	}
	if client.workspaceAccess == nil {
		return DelegatedWorkspaceAccess{}, ErrDelegatedWorkspaceAccessUnavailable
	}
	access.RelayProofKeyThumbprint = client.relayProof.thumbprint
	resolved, err := client.workspaceAccess.WorkspaceAccess(ctx, workspace, access)
	if err != nil {
		return DelegatedWorkspaceAccess{}, errors.New("Praxis delegated Workspace Runtime access failed")
	}
	if err := client.validateWorkspaceAccess(resolved, workspace, access); err != nil {
		return DelegatedWorkspaceAccess{}, err
	}
	return resolved, nil
}

func (client *Client) validateWorkspaceAccess(resolved DelegatedWorkspaceAccess, workspace protocol.Workspace, access DelegatedAccess) error {
	nowMillis := client.now().UTC().UnixMilli()
	connection := resolved.Connection
	if string(connection.WorkspaceID) != client.workspaceID {
		return ErrCrossWorkspaceAccess
	}
	if workspace.ActiveRuntimeID == nil || connection.RuntimeID != *workspace.ActiveRuntimeID {
		return errors.New("Runtime connection does not match the active Workspace Runtime")
	}
	if _, err := validScopeIdentifier(string(connection.RuntimeID), "Runtime"); err != nil {
		return errors.New("Runtime connection returned an invalid Runtime ID")
	}
	if _, err := validScopeIdentifier(string(connection.NodeID), "Node"); err != nil {
		return errors.New("Runtime connection returned an invalid Node ID")
	}
	if workspace.AssignedNodeID != nil && connection.NodeID != *workspace.AssignedNodeID {
		return errors.New("Runtime connection does not match the assigned Workspace Node")
	}
	if strings.HasPrefix(string(connection.NodeID), "pool-") {
		if connection.Endpoint != "praxis-node://member" || connection.Relay == nil {
			return errors.New("Member Runtime requires an encrypted Relay")
		}
	} else if _, err := parseServiceEndpoint(connection.Endpoint); err != nil {
		return errors.New("Runtime connection returned an invalid Runtime endpoint")
	}
	if string(connection.Access.WorkspaceID) != client.workspaceID || connection.Access.Profile != protocol.WorkspaceAccessClientV1 {
		return errors.New("Runtime connection returned invalid Workspace access scope")
	}
	if !validTokenString(connection.Access.Token) || int64(connection.Access.ExpiresAt) <= nowMillis {
		return errors.New("Runtime connection returned empty or expired Runtime credentials")
	}
	if resolved.AdmissionArtifact != "" && !validTokenString(resolved.AdmissionArtifact) {
		return errors.New("Runtime connection returned an invalid admission artifact")
	}
	if connection.Relay != nil {
		if _, err := relayProxyURL(connection); err != nil {
			return errors.New("Runtime connection returned an invalid Relay endpoint")
		}
		if !validTokenString(connection.Relay.ConnectionTicket) || !validTokenString(connection.Relay.FrameKey) ||
			int64(connection.Relay.ExpiresAt) <= nowMillis {
			return errors.New("Runtime connection returned empty or expired Relay access")
		}
		scope := connection.Relay.Scope
		if scope.RuntimeID != connection.RuntimeID || scope.NodeID != connection.NodeID ||
			scope.TenantID != access.TenantID || scope.UserID != access.UserID {
			return errors.New("Runtime connection Relay scope does not match the delegated Workspace")
		}
	}
	return nil
}

func (client *Client) GetSessionStatus(ctx context.Context, input SessionStatusRequest) (SessionStatusResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return SessionStatusResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return SessionStatusResult{}, err
	}
	if ctx == nil {
		return SessionStatusResult{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return SessionStatusResult{}, err
	}
	access, err := client.delegatedAccess(ctx)
	if err != nil {
		return SessionStatusResult{}, err
	}
	workspace, err := client.getWorkspaceWithAccess(ctx, access)
	if err != nil {
		return SessionStatusResult{}, err
	}
	if client.sessionStatus == nil {
		return SessionStatusResult{}, ErrDelegatedWorkspaceAccessUnavailable
	}
	status, err := client.sessionStatus.SessionStatus(ctx, workspace, access, sessionID)
	if err != nil {
		return SessionStatusResult{}, errors.New("Praxis Session status lookup failed")
	}
	if status.WorkspaceID != workspaceID || status.SessionID != sessionID {
		return SessionStatusResult{}, errors.New("Session status does not match the delegated Workspace or Session")
	}
	if status.Status != SessionActive && !status.Status.Terminal() {
		return SessionStatusResult{}, errors.New("Session status is invalid")
	}
	if status.LastRunID != "" {
		status.LastRunID, err = validIdentifier(status.LastRunID, "Run")
		if err != nil {
			return SessionStatusResult{}, errors.New("Session status returned an invalid Run ID")
		}
	}
	if status.UpdatedAt <= 0 || status.LastRunAt != nil && *status.LastRunAt <= 0 {
		return SessionStatusResult{}, errors.New("Session status returned invalid timestamps")
	}
	return status, nil
}

func cloneHardenedHTTPClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout: defaultHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	timeout := base.Timeout
	if timeout == 0 {
		timeout = defaultHTTPTimeout
	}
	return &http.Client{
		Transport: base.Transport,
		Jar:       nil,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func parseServiceOrigin(raw string) (*url.URL, error) {
	endpoint, err := parseServiceEndpoint(raw)
	if err != nil {
		return nil, err
	}
	if endpoint.Path != "" && endpoint.Path != "/" {
		return nil, errors.New("endpoint must be an HTTP(S) origin without path, credentials, query, or fragment")
	}
	endpoint.Path = ""
	endpoint.RawPath = ""
	return endpoint, nil
}

func parseServiceEndpoint(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\t ") {
		return nil, errors.New("endpoint must be an HTTP(S) origin without credentials, query, or fragment")
	}
	endpoint, err := url.Parse(trimmed)
	if err != nil || endpoint == nil || endpoint.Host == "" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Scheme != "http" && endpoint.Scheme != "https" || hasDotPathSegment(endpoint.Path) {
		return nil, errors.New("endpoint must be an HTTP(S) origin without credentials, query, or fragment")
	}
	return endpoint, nil
}

func hasDotPathSegment(value string) bool {
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func validScopeIdentifier(value, name string) (string, error) {
	value = strings.TrimSpace(value)
	if !scopeIdentifierPattern.MatchString(value) {
		return "", fmt.Errorf("%s ID is invalid", name)
	}
	return value, nil
}

func validIdentifier(value, name string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maximumIdentifierLen || strings.ContainsAny(value, "/?#\\% \t\r\n") ||
		value == "." || value == ".." {
		return "", fmt.Errorf("%s ID is invalid", name)
	}
	return value, nil
}

func validTokenString(token string) bool {
	return token != "" && len(token) <= maximumTokenBytes && token == strings.TrimSpace(token) &&
		!strings.ContainsAny(token, " \t\r\n")
}

func decodeStrictJSONNoDuplicates(content []byte, target any) error {
	if len(content) == 0 || target == nil {
		return errors.New("JSON payload is empty")
	}
	if err := rejectDuplicateJSONNames(content); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func rejectDuplicateJSONNames(content []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	if err := consumeUniqueJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func consumeUniqueJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		names := make(map[string]struct{})
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return err
			}
			field, ok := name.(string)
			if !ok {
				return errors.New("invalid JSON object name")
			}
			if _, duplicate := names[field]; duplicate {
				return errors.New("duplicate JSON object name")
			}
			names[field] = struct{}{}
			if err := consumeUniqueJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for decoder.More() {
			if err := consumeUniqueJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}

func safeErrorCode(body []byte) string {
	var envelope struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return ""
	}
	candidate := strings.TrimSpace(envelope.Code)
	if candidate == "" {
		candidate = strings.TrimSpace(envelope.Error)
	}
	if !errorCodePattern.MatchString(candidate) {
		return ""
	}
	return candidate
}

type HTTPError struct {
	Status    int
	Code      string
	Retryable bool
}

func (failure *HTTPError) Error() string {
	if failure.Code != "" {
		return fmt.Sprintf("Praxis service request failed with HTTP status %d (%s)", failure.Status, failure.Code)
	}
	return fmt.Sprintf("Praxis service request failed with HTTP status %d", failure.Status)
}

type CommandRejectedError struct {
	CommandID protocol.CommandID
	Code      protocol.RejectionCode
}

func (failure *CommandRejectedError) Error() string {
	if failure.Code != "" {
		return fmt.Sprintf("Praxis Workspace command was rejected (%s)", failure.Code)
	}
	return "Praxis Workspace command was rejected"
}

package codesdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
)

const (
	Version              = "0.1.0"
	consoleAudience      = identitysdk.ApplicationKey("domainry-console")
	codeMessageResource  = identitysdk.ResourceType("console.code_messages")
	maximumAccessBytes   = 2 << 20
	maximumIdentifierLen = 256
)

type Config struct {
	ConsoleEndpoint string
	Identity        identitysdk.Factory
	Application     identitysdk.ApplicationRef
	Source          Source
	HTTPClient      *http.Client
}

type Client struct {
	console     *url.URL
	identity    identitysdk.Factory
	application identitysdk.ApplicationRef
	source      Source
	http        *http.Client
}

func New(config Config) (*Client, error) {
	endpoint, err := parseServiceEndpoint(config.ConsoleEndpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid Console endpoint: %w", err)
	}
	if config.Identity == nil {
		return nil, errors.New("Identity factory is required")
	}
	if !config.Application.TenantID.Valid() || !config.Application.ApplicationKey.Valid() {
		return nil, errors.New("Identity application scope is invalid")
	}
	if !config.Source.valid() {
		return nil, errors.New("code message source must be agent, automation, or integration")
	}
	baseHTTPClient := config.HTTPClient
	if baseHTTPClient == nil {
		baseHTTPClient = http.DefaultClient
	}
	httpClient := &http.Client{
		Transport: baseHTTPClient.Transport,
		Jar:       baseHTTPClient.Jar,
		Timeout:   baseHTTPClient.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{
		console: endpoint, identity: config.Identity, application: config.Application,
		source: config.Source, http: httpClient,
	}, nil
}

func (client *Client) serviceAccess(ctx context.Context, workspaceID string) (serviceConversationAccess, error) {
	workspaceID, err := validIdentifier(workspaceID, "Workspace")
	if err != nil {
		return serviceConversationAccess{}, err
	}
	token, err := client.serviceToken(ctx)
	if err != nil {
		return serviceConversationAccess{}, err
	}
	endpoint := *client.console
	endpoint.Path = path.Join(strings.TrimSuffix(endpoint.Path, "/"), "console-code-messages/v1", string(client.source), "workspaces", workspaceID, "access")
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return serviceConversationAccess{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return serviceConversationAccess{}, fmt.Errorf("request Console code message access: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumAccessBytes+1))
	if err != nil {
		return serviceConversationAccess{}, fmt.Errorf("read Console code message access: %w", err)
	}
	if len(body) > maximumAccessBytes {
		return serviceConversationAccess{}, errors.New("Console code message access response is too large")
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var failureBody struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &failureBody)
		return serviceConversationAccess{}, &HTTPError{
			Status: response.StatusCode, Code: strings.TrimSpace(failureBody.Code),
			Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError,
		}
	}
	var access serviceConversationAccess
	if err := json.Unmarshal(body, &access); err != nil {
		return serviceConversationAccess{}, errors.New("Console returned an invalid code message access response")
	}
	if err := client.validateAccess(access, workspaceID); err != nil {
		return serviceConversationAccess{}, err
	}
	return access, nil
}

func (client *Client) GetSessionStatus(ctx context.Context, input SessionStatusRequest) (SessionStatusResult, error) {
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
	if err != nil {
		return SessionStatusResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return SessionStatusResult{}, err
	}
	token, err := client.serviceToken(ctx)
	if err != nil {
		return SessionStatusResult{}, err
	}
	endpoint := *client.console
	endpoint.Path = path.Join(strings.TrimSuffix(endpoint.Path, "/"), "console-code-messages/v1", string(client.source), "workspaces", workspaceID, "sessions", sessionID)
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return SessionStatusResult{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return SessionStatusResult{}, fmt.Errorf("request Console code Session status: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumAccessBytes+1))
	if err != nil {
		return SessionStatusResult{}, fmt.Errorf("read Console code Session status: %w", err)
	}
	if len(body) > maximumAccessBytes {
		return SessionStatusResult{}, errors.New("Console code Session status response is too large")
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var failureBody struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(body, &failureBody)
		return SessionStatusResult{}, &HTTPError{
			Status: response.StatusCode, Code: strings.TrimSpace(failureBody.Code),
			Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError,
		}
	}
	var status struct {
		ContractVersion string        `json:"contract_version"`
		WorkspaceID     string        `json:"workspace_id"`
		SessionID       string        `json:"session_id"`
		Status          SessionStatus `json:"status"`
		LastRunID       string        `json:"last_run_id"`
		UpdatedAt       int64         `json:"updated_at"`
		LastRunAt       *int64        `json:"last_run_at"`
	}
	if err := json.Unmarshal(body, &status); err != nil {
		return SessionStatusResult{}, errors.New("Console returned an invalid code Session status response")
	}
	if status.ContractVersion != serviceConversationContractVersion || status.WorkspaceID != workspaceID || status.SessionID != sessionID {
		return SessionStatusResult{}, errors.New("Console code Session status contract, Session, or Workspace does not match the request")
	}
	if status.Status != SessionActive && !status.Status.Terminal() {
		return SessionStatusResult{}, errors.New("Console returned an invalid code Session status")
	}
	if status.LastRunID != "" {
		status.LastRunID, err = validIdentifier(status.LastRunID, "Run")
		if err != nil {
			return SessionStatusResult{}, errors.New("Console returned an invalid code Session Run ID")
		}
	}
	if status.UpdatedAt <= 0 || status.LastRunAt != nil && *status.LastRunAt <= 0 {
		return SessionStatusResult{}, errors.New("Console returned invalid code Session timestamps")
	}
	return SessionStatusResult{
		WorkspaceID: workspaceID, SessionID: sessionID, Status: status.Status, LastRunID: status.LastRunID,
		UpdatedAt: status.UpdatedAt, LastRunAt: status.LastRunAt,
	}, nil
}

func (client *Client) serviceToken(ctx context.Context) (string, error) {
	binding, err := client.identity.Open(ctx, client.application)
	if err != nil {
		return "", errors.New("Identity application-service binding is unavailable")
	}
	defer binding.Close(context.Background())
	serviceBinding, ok := binding.(identitysdk.ApplicationServiceBinding)
	if !ok || serviceBinding.ApplicationServices() == nil {
		return "", errors.New("Identity application-service token exchange is unavailable")
	}
	token, err := serviceBinding.ApplicationServices().Exchange(ctx, identitysdk.ExchangeApplicationServiceTokenRequest{
		Audience: consoleAudience,
		Grants: []identitysdk.ApplicationServiceGrant{{
			Resource: codeMessageResource,
			Action:   identitysdk.Action(client.source),
		}},
	})
	if err != nil {
		return "", errors.New("Identity application-service token exchange failed")
	}
	if strings.TrimSpace(token.AccessToken) == "" || !token.ExpiresAt.After(time.Now()) {
		return "", errors.New("Identity returned an unusable application-service token")
	}
	return token.AccessToken, nil
}

func (client *Client) validateAccess(access serviceConversationAccess, workspaceID string) error {
	now := time.Now().UnixMilli()
	if access.ContractVersion != serviceConversationContractVersion || access.Source != client.source || access.WorkspaceID != workspaceID {
		return errors.New("Console code message access contract, source, or Workspace does not match the request")
	}
	connection := access.Connection
	if connection.WorkspaceID != workspaceID {
		return errors.New("Console returned a connection for another or incomplete Runtime")
	}
	if _, err := validIdentifier(connection.RuntimeID, "Runtime"); err != nil {
		return errors.New("Console returned an invalid Runtime ID")
	}
	if _, err := validIdentifier(connection.NodeID, "Node"); err != nil {
		return errors.New("Console returned an invalid Node ID")
	}
	if _, err := parseServiceEndpoint(connection.Endpoint); err != nil {
		return errors.New("Console returned an invalid Runtime endpoint")
	}
	if strings.TrimSpace(connection.Access.Token) == "" || connection.Access.ExpiresAt <= now || strings.TrimSpace(access.ConversationContext.Token) == "" || access.ConversationContext.ExpiresAt <= now {
		return errors.New("Console returned expired or empty Runtime credentials")
	}
	if connection.Relay != nil {
		if _, err := parseServiceEndpoint(connection.Relay.Endpoint); err != nil || strings.TrimSpace(connection.Relay.Ticket) == "" || connection.Relay.ExpiresAt <= now {
			return errors.New("Console returned invalid or expired Relay access")
		}
	}
	return nil
}

func parseServiceEndpoint(raw string) (*url.URL, error) {
	endpoint, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || endpoint == nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Scheme != "http" && endpoint.Scheme != "https" {
		return nil, errors.New("endpoint must be an HTTP(S) origin without credentials, query, or fragment")
	}
	return endpoint, nil
}

func validIdentifier(value, name string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maximumIdentifierLen || strings.ContainsAny(value, "/?#") {
		return "", fmt.Errorf("%s ID is invalid", name)
	}
	return value, nil
}

type HTTPError struct {
	Status    int
	Code      string
	Retryable bool
}

func (failure *HTTPError) Error() string {
	if failure.Code != "" {
		return fmt.Sprintf("Console code message request failed with HTTP status %d (%s)", failure.Status, failure.Code)
	}
	return fmt.Sprintf("Console code message request failed with HTTP status %d", failure.Status)
}

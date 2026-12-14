package praxissdk

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	delegatedAccessTokenType              = "praxis-delegated-access+jwt"
	delegatedAccessPrincipalType          = "delegated_service"
	delegatedAccessAssurance              = "urn:praxis:assurance:explicit-resource-delegation"
	delegatedAccessAuthMethodServiceToken = "application_service_token"
	delegatedAccessAuthMethodDelegation   = "resource_delegation"
	maximumDelegatedHeaderBytes           = 4 << 10
	maximumDelegatedPayloadBytes          = 12 << 10
)

type delegationExchangeRequest struct {
	DelegationID string `json:"delegation_id"`
}

type delegationExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresAtMillis int64  `json:"expires_at_ms"`
	WorkspaceID     string `json:"workspace_id"`
	Resource        string `json:"resource"`
	Action          string `json:"action"`
	Purpose         string `json:"purpose"`
}

func (client *Client) ExchangeDelegation(ctx context.Context) (DelegatedAccess, error) {
	if err := client.requireConfigured(); err != nil {
		return DelegatedAccess{}, err
	}
	if ctx == nil {
		return DelegatedAccess{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return DelegatedAccess{}, err
	}
	access, err := client.performDelegationExchange(ctx)
	client.mutex.Lock()
	if err != nil {
		client.cachedDelegated = nil
	} else {
		copied := access
		client.cachedDelegated = &copied
	}
	client.mutex.Unlock()
	if err != nil {
		return DelegatedAccess{}, err
	}
	return access, nil
}

func (client *Client) delegatedAccess(ctx context.Context) (DelegatedAccess, error) {
	if err := client.requireConfigured(); err != nil {
		return DelegatedAccess{}, err
	}
	now := client.now().UTC()
	client.mutex.Lock()
	if client.cachedDelegated != nil && client.cachedDelegated.ExpiresAt.After(now.Add(delegatedTokenRefreshMargin)) {
		cached := *client.cachedDelegated
		client.mutex.Unlock()
		return cached, nil
	}
	client.mutex.Unlock()
	return client.ExchangeDelegation(ctx)
}

func (client *Client) invalidateDelegatedAccess() {
	client.mutex.Lock()
	client.cachedDelegated = nil
	client.mutex.Unlock()
}

func (client *Client) performDelegationExchange(ctx context.Context) (DelegatedAccess, error) {
	now := client.now().UTC()
	if now.IsZero() {
		return DelegatedAccess{}, errors.New("client clock returned zero time")
	}
	serviceToken, err := client.serviceTokens.ServiceToken(ctx, ServiceTokenRequest{
		Audience: IdentityAudience,
		Resource: DelegationExchangeResource,
		Action:   DelegationExchangeAction,
	})
	if err != nil {
		return DelegatedAccess{}, errors.New("Praxis Identity service token acquisition failed")
	}
	if !validTokenString(serviceToken.AccessToken) || serviceToken.ExpiresAt.IsZero() || !serviceToken.ExpiresAt.After(now) {
		return DelegatedAccess{}, errors.New("Praxis Identity service token is empty or expired")
	}

	body, err := json.Marshal(delegationExchangeRequest{DelegationID: client.delegationID})
	if err != nil {
		return DelegatedAccess{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.identityEndpoint.String()+DelegationExchangePath, bytes.NewReader(body))
	if err != nil {
		return DelegatedAccess{}, errors.New("build Praxis Identity Resource Delegation exchange request failed")
	}
	request.Header.Set("Authorization", "Bearer "+serviceToken.AccessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")

	response, err := client.http.Do(request)
	if err != nil {
		return DelegatedAccess{}, errors.New("Praxis Identity Resource Delegation exchange request failed")
	}
	defer response.Body.Close()

	encoded, err := io.ReadAll(io.LimitReader(response.Body, maximumExchangeBodyBytes+1))
	defer clear(encoded)
	if err != nil {
		return DelegatedAccess{}, errors.New("read Praxis Identity Resource Delegation exchange response failed")
	}
	if len(encoded) > maximumExchangeBodyBytes {
		return DelegatedAccess{}, ErrInvalidDelegationResponse
	}
	if response.StatusCode != http.StatusOK {
		return DelegatedAccess{}, &HTTPError{
			Status:    response.StatusCode,
			Code:      safeErrorCode(encoded),
			Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError,
		}
	}
	if !exactJSONMediaType(response.Header.Get("Content-Type")) {
		return DelegatedAccess{}, ErrInvalidDelegationResponse
	}

	var payload delegationExchangeResponse
	if err := decodeStrictJSONNoDuplicates(encoded, &payload); err != nil {
		return DelegatedAccess{}, ErrInvalidDelegationResponse
	}
	return client.validateDelegationExchangeResponse(payload, client.now().UTC())
}

func (client *Client) validateDelegationExchangeResponse(payload delegationExchangeResponse, now time.Time) (DelegatedAccess, error) {
	if payload.TokenType != "Bearer" || !validTokenString(payload.AccessToken) ||
		payload.ExpiresAtMillis <= now.UnixMilli() {
		return DelegatedAccess{}, ErrInvalidDelegationResponse
	}
	if payload.WorkspaceID != client.workspaceID {
		return DelegatedAccess{}, ErrCrossWorkspaceAccess
	}
	if payload.Resource != RuntimeWorkspaceResource || payload.Action != RuntimeWorkspaceAction ||
		payload.Purpose != string(client.purpose) {
		return DelegatedAccess{}, ErrInvalidDelegationResponse
	}
	claims, err := client.validateDelegatedAccessToken(payload.AccessToken, payload.ExpiresAtMillis, now)
	if err != nil {
		return DelegatedAccess{}, err
	}
	return DelegatedAccess{
		AccessToken:  payload.AccessToken,
		TokenType:    payload.TokenType,
		ExpiresAt:    claims.expiresAt,
		DelegationID: claims.delegationID,
		TenantID:     claims.tenantID,
		UserID:       claims.userID,
		WorkspaceID:  claims.workspaceID,
		Audience:     claims.audience,
		Resource:     claims.resource,
		Action:       claims.action,
		Purpose:      Purpose(claims.purpose),
	}, nil
}

type validatedDelegatedClaims struct {
	delegationID string
	tenantID     string
	userID       string
	workspaceID  string
	audience     string
	resource     string
	action       string
	purpose      string
	expiresAt    time.Time
}

func (client *Client) validateDelegatedAccessToken(token string, responseExpiresAtMillis int64, now time.Time) (validatedDelegatedClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	defer clear(headerJSON)
	if err != nil || len(headerJSON) > maximumDelegatedHeaderBytes {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	var header struct {
		Algorithm string   `json:"alg"`
		KeyID     string   `json:"kid"`
		Type      string   `json:"typ"`
		Critical  []string `json:"crit,omitempty"`
	}
	if decodeStrictJSONNoDuplicates(headerJSON, &header) != nil ||
		header.Algorithm != "EdDSA" || header.Type != delegatedAccessTokenType ||
		!scopeIdentifierPattern.MatchString(header.KeyID) || len(header.Critical) != 0 {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	defer clear(signature)
	if err != nil || len(signature) == 0 {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	defer clear(payloadJSON)
	if err != nil || len(payloadJSON) > maximumDelegatedPayloadBytes {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	var claims struct {
		Issuer                string `json:"iss"`
		Subject               string `json:"sub"`
		Audience              string `json:"aud"`
		ExpiresAt             int64  `json:"exp"`
		IssuedAt              int64  `json:"iat"`
		NotBefore             int64  `json:"nbf"`
		TokenID               string `json:"jti"`
		PrincipalType         string `json:"principal_type"`
		DelegationID          string `json:"delegation_id"`
		DelegationRevision    string `json:"delegation_revision"`
		TenantID              string `json:"tenant_id"`
		UserID                string `json:"user_id"`
		WorkspaceID           string `json:"workspace_id"`
		Resource              string `json:"resource"`
		Action                string `json:"action"`
		Purpose               string `json:"purpose"`
		AuthorizationRevision string `json:"authorization_revision"`
		Actor                 struct {
			Subject               string `json:"sub"`
			ApplicationKey        string `json:"application_key"`
			CredentialID          string `json:"credential_id"`
			AuthorizationRevision string `json:"authorization_revision"`
		} `json:"act"`
		Assurance string   `json:"acr"`
		Methods   []string `json:"amr"`
	}
	if decodeStrictJSONNoDuplicates(payloadJSON, &claims) != nil {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	if _, err := parseServiceOrigin(claims.Issuer); err != nil {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	if claims.WorkspaceID != client.workspaceID {
		return validatedDelegatedClaims{}, ErrCrossWorkspaceAccess
	}
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	notBefore := time.Unix(claims.NotBefore, 0).UTC()
	expiresAt := time.Unix(claims.ExpiresAt, 0).UTC()
	if claims.Audience != ControlAudience ||
		claims.DelegationID != client.delegationID ||
		claims.Resource != RuntimeWorkspaceResource ||
		claims.Action != RuntimeWorkspaceAction ||
		claims.Purpose != string(client.purpose) ||
		claims.PrincipalType != delegatedAccessPrincipalType ||
		claims.Subject != "user:"+claims.UserID ||
		claims.Actor.Subject != "service:"+claims.Actor.ApplicationKey ||
		claims.Assurance != delegatedAccessAssurance ||
		len(claims.Methods) != 2 ||
		claims.Methods[0] != delegatedAccessAuthMethodServiceToken ||
		claims.Methods[1] != delegatedAccessAuthMethodDelegation ||
		notBefore != issuedAt ||
		!expiresAt.After(issuedAt) ||
		expiresAt.Sub(issuedAt) > MaximumDelegatedTokenTTL ||
		now.Before(issuedAt.Add(-delegatedTokenClockSkew)) ||
		!now.Before(expiresAt) ||
		expiresAt.UnixMilli() != responseExpiresAtMillis ||
		!scopeIdentifierPattern.MatchString(claims.TokenID) ||
		!scopeIdentifierPattern.MatchString(claims.TenantID) ||
		!scopeIdentifierPattern.MatchString(claims.UserID) ||
		!scopeIdentifierPattern.MatchString(claims.Actor.ApplicationKey) ||
		!scopeIdentifierPattern.MatchString(claims.Actor.CredentialID) ||
		!authorizationRevisionPattern.MatchString(claims.DelegationRevision) ||
		!authorizationRevisionPattern.MatchString(claims.AuthorizationRevision) ||
		!authorizationRevisionPattern.MatchString(claims.Actor.AuthorizationRevision) {
		return validatedDelegatedClaims{}, ErrInvalidDelegationResponse
	}
	return validatedDelegatedClaims{
		delegationID: claims.DelegationID,
		tenantID:     claims.TenantID,
		userID:       claims.UserID,
		workspaceID:  claims.WorkspaceID,
		audience:     claims.Audience,
		resource:     claims.Resource,
		action:       claims.Action,
		purpose:      claims.Purpose,
		expiresAt:    expiresAt,
	}, nil
}

func exactJSONMediaType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if len(parameters) == 0 {
		return true
	}
	if len(parameters) == 1 && strings.EqualFold(parameters["charset"], "utf-8") {
		return true
	}
	return false
}

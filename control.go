package praxissdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

type delegatedWorkspaceCommandRequest struct {
	Purpose Purpose                   `json:"purpose"`
	Command protocol.WorkspaceCommand `json:"command"`
}

func delegatedWorkspaceCommandsPath(workspaceID string) string {
	return "/api/control-service/v1/resource-delegations/workspaces/" + url.PathEscape(workspaceID) + "/commands"
}

func (client *Client) ExecuteWorkspaceCommand(ctx context.Context, command protocol.WorkspaceCommand) (protocol.WorkspaceCommandResult, error) {
	if err := client.requireConfigured(); err != nil {
		return protocol.WorkspaceCommandResult{}, err
	}
	if ctx == nil {
		return protocol.WorkspaceCommandResult{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return protocol.WorkspaceCommandResult{}, err
	}
	expectedCommandID, err := client.validateDelegatedWorkspaceCommand(command)
	if err != nil {
		return protocol.WorkspaceCommandResult{}, err
	}
	access, err := client.delegatedAccess(ctx)
	if err != nil {
		return protocol.WorkspaceCommandResult{}, err
	}
	return client.executeWorkspaceCommandWithAccess(ctx, access, command, expectedCommandID)
}

func (client *Client) GetWorkspace(ctx context.Context) (protocol.Workspace, error) {
	if err := client.requireConfigured(); err != nil {
		return protocol.Workspace{}, err
	}
	if ctx == nil {
		return protocol.Workspace{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return protocol.Workspace{}, err
	}
	access, err := client.delegatedAccess(ctx)
	if err != nil {
		return protocol.Workspace{}, err
	}
	return client.getWorkspaceWithAccess(ctx, access)
}

func (client *Client) StartWorkspace(ctx context.Context, commandID string) (protocol.WorkspaceCommandAccepted, error) {
	id, err := validScopeIdentifier(commandID, "Command")
	if err != nil {
		return protocol.WorkspaceCommandAccepted{}, err
	}
	return client.executeLifecycleWorkspaceCommand(ctx, protocol.NewStartWorkspaceCommand(protocol.WorkspaceIdentityCommand{
		CommandID:   protocol.CommandID(id),
		WorkspaceID: protocol.WorkspaceID(client.WorkspaceID()),
	}))
}

func (client *Client) StopWorkspace(ctx context.Context, commandID string) (protocol.WorkspaceCommandAccepted, error) {
	id, err := validScopeIdentifier(commandID, "Command")
	if err != nil {
		return protocol.WorkspaceCommandAccepted{}, err
	}
	return client.executeLifecycleWorkspaceCommand(ctx, protocol.NewStopWorkspaceCommand(protocol.WorkspaceIdentityCommand{
		CommandID:   protocol.CommandID(id),
		WorkspaceID: protocol.WorkspaceID(client.WorkspaceID()),
	}))
}

func (client *Client) SleepWorkspace(ctx context.Context, commandID string) (protocol.WorkspaceCommandAccepted, error) {
	id, err := validScopeIdentifier(commandID, "Command")
	if err != nil {
		return protocol.WorkspaceCommandAccepted{}, err
	}
	return client.executeLifecycleWorkspaceCommand(ctx, protocol.NewSleepWorkspaceCommand(protocol.WorkspaceIdentityCommand{
		CommandID:   protocol.CommandID(id),
		WorkspaceID: protocol.WorkspaceID(client.WorkspaceID()),
	}))
}

func (client *Client) ResumeWorkspace(ctx context.Context, commandID string) (protocol.WorkspaceCommandAccepted, error) {
	id, err := validScopeIdentifier(commandID, "Command")
	if err != nil {
		return protocol.WorkspaceCommandAccepted{}, err
	}
	return client.executeLifecycleWorkspaceCommand(ctx, protocol.NewResumeWorkspaceCommand(protocol.WorkspaceIdentityCommand{
		CommandID:   protocol.CommandID(id),
		WorkspaceID: protocol.WorkspaceID(client.WorkspaceID()),
	}))
}

func (client *Client) getWorkspaceWithAccess(ctx context.Context, access DelegatedAccess) (protocol.Workspace, error) {
	command := protocol.NewGetWorkspaceCommand(protocol.GetWorkspaceRequest{
		WorkspaceID: protocol.WorkspaceID(client.workspaceID),
	})
	result, err := client.executeWorkspaceCommandWithAccess(ctx, access, command, "")
	if err != nil {
		return protocol.Workspace{}, err
	}
	switch result.Result() {
	case "workspace":
		workspace, ok := result.Data().(protocol.Workspace)
		if !ok || string(workspace.WorkspaceID) != client.workspaceID {
			return protocol.Workspace{}, ErrCrossWorkspaceAccess
		}
		return workspace, nil
	case "rejected":
		rejected, ok := result.Data().(protocol.CommandRejection)
		if !ok {
			return protocol.Workspace{}, errors.New("Praxis Control returned an invalid Workspace rejection")
		}
		return protocol.Workspace{}, &CommandRejectedError{CommandID: rejected.CommandID, Code: rejected.Code}
	default:
		return protocol.Workspace{}, errors.New("Praxis Control returned an unexpected Workspace query result")
	}
}

func (client *Client) executeLifecycleWorkspaceCommand(ctx context.Context, command protocol.WorkspaceCommand) (protocol.WorkspaceCommandAccepted, error) {
	result, err := client.ExecuteWorkspaceCommand(ctx, command)
	if err != nil {
		return protocol.WorkspaceCommandAccepted{}, err
	}
	switch result.Result() {
	case "accepted":
		accepted, ok := result.Data().(protocol.WorkspaceCommandAccepted)
		if !ok || string(accepted.WorkspaceID) != client.workspaceID {
			return protocol.WorkspaceCommandAccepted{}, ErrCrossWorkspaceAccess
		}
		return accepted, nil
	case "rejected":
		rejected, ok := result.Data().(protocol.CommandRejection)
		if !ok {
			return protocol.WorkspaceCommandAccepted{}, errors.New("Praxis Control returned an invalid Workspace rejection")
		}
		return protocol.WorkspaceCommandAccepted{}, &CommandRejectedError{CommandID: rejected.CommandID, Code: rejected.Code}
	default:
		return protocol.WorkspaceCommandAccepted{}, errors.New("Praxis Control returned an unexpected Workspace command result")
	}
}

func (client *Client) validateDelegatedWorkspaceCommand(command protocol.WorkspaceCommand) (protocol.CommandID, error) {
	switch command.Command() {
	case "get":
		query, ok := command.Params().(protocol.GetWorkspaceRequest)
		if !ok {
			return "", errors.New("Workspace get command parameters are invalid")
		}
		if string(query.WorkspaceID) != client.workspaceID {
			return "", ErrCrossWorkspaceAccess
		}
		return "", nil
	case "start", "stop", "sleep", "resume":
		identity, ok := command.Params().(protocol.WorkspaceIdentityCommand)
		if !ok {
			return "", errors.New("Workspace lifecycle command parameters are invalid")
		}
		if string(identity.WorkspaceID) != client.workspaceID {
			return "", ErrCrossWorkspaceAccess
		}
		if _, err := validScopeIdentifier(string(identity.CommandID), "Command"); err != nil {
			return "", err
		}
		return identity.CommandID, nil
	default:
		return "", errors.New("Workspace command is not permitted under Resource Delegation")
	}
}

func (client *Client) executeWorkspaceCommandWithAccess(
	ctx context.Context,
	access DelegatedAccess,
	command protocol.WorkspaceCommand,
	expectedCommandID protocol.CommandID,
) (protocol.WorkspaceCommandResult, error) {
	body, err := json.Marshal(delegatedWorkspaceCommandRequest{
		Purpose: client.purpose,
		Command: command,
	})
	if err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("encode Praxis Control Workspace command failed")
	}
	if len(body) == 0 || len(body) > maximumControlRequestBytes {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control Workspace command request is too large")
	}
	endpoint := client.controlEndpoint.String() + delegatedWorkspaceCommandsPath(client.workspaceID)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("build Praxis Control Workspace command request failed")
	}
	request.Header.Set("Authorization", "Bearer "+access.AccessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")

	response, err := client.http.Do(request)
	if err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control Workspace command request failed")
	}
	defer response.Body.Close()

	encoded, err := io.ReadAll(io.LimitReader(response.Body, maximumControlResponseBytes+1))
	defer clear(encoded)
	if err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("read Praxis Control Workspace command response failed")
	}
	if len(encoded) > maximumControlResponseBytes {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control Workspace command response is too large")
	}
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			client.invalidateDelegatedAccess()
		}
		return protocol.WorkspaceCommandResult{}, &HTTPError{
			Status:    response.StatusCode,
			Code:      safeErrorCode(encoded),
			Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError,
		}
	}
	if !exactJSONMediaType(response.Header.Get("Content-Type")) {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control returned a non-JSON Workspace command response")
	}
	if err := rejectDuplicateJSONNames(encoded); err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control returned an invalid Workspace command response")
	}
	var result protocol.WorkspaceCommandResult
	if err := protocol.DecodeStrict(encoded, &result); err != nil {
		return protocol.WorkspaceCommandResult{}, errors.New("Praxis Control returned an invalid Workspace command response")
	}
	if err := client.validateCommandResult(result, expectedCommandID); err != nil {
		return protocol.WorkspaceCommandResult{}, err
	}
	return result, nil
}

func (client *Client) validateCommandResult(result protocol.WorkspaceCommandResult, expectedCommandID protocol.CommandID) error {
	switch result.Result() {
	case "workspace":
		workspace, ok := result.Data().(protocol.Workspace)
		if !ok || string(workspace.WorkspaceID) != client.workspaceID {
			return ErrCrossWorkspaceAccess
		}
		return nil
	case "accepted":
		accepted, ok := result.Data().(protocol.WorkspaceCommandAccepted)
		if !ok || string(accepted.WorkspaceID) != client.workspaceID {
			return ErrCrossWorkspaceAccess
		}
		if expectedCommandID != "" && accepted.CommandID != expectedCommandID {
			return errors.New("Praxis Control accepted an unexpected Workspace command ID")
		}
		return nil
	case "rejected":
		rejected, ok := result.Data().(protocol.CommandRejection)
		if !ok {
			return errors.New("Praxis Control returned an invalid Workspace rejection")
		}
		if expectedCommandID != "" && rejected.CommandID != "" && rejected.CommandID != expectedCommandID {
			return errors.New("Praxis Control rejected an unexpected Workspace command ID")
		}
		return nil
	default:
		return errors.New("Praxis Control returned an unexpected Workspace command result")
	}
}

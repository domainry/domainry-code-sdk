package praxissdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

const (
	maximumResultBytes = 64 << 10
	maximumEventBytes  = 4 << 20
)

func (client *Client) NewSession(ctx context.Context, input NewSessionRequest) (NewSessionResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return NewSessionResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return NewSessionResult{}, err
	}
	var session runtimeConversationSession
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationSessionsPath(workspaceID),
		createConversationSessionRequest{Tags: map[string]string{}}, &session)
	if err != nil {
		return NewSessionResult{}, err
	}
	if session.WorkspaceID != workspaceID {
		return NewSessionResult{}, errors.New("Runtime returned a Session for another Workspace")
	}
	session.SessionID, err = validIdentifier(session.SessionID, "Session")
	if err != nil {
		return NewSessionResult{}, errors.New("Runtime returned an invalid Session ID")
	}
	return NewSessionResult{WorkspaceID: workspaceID, SessionID: session.SessionID}, nil
}

func (client *Client) Prompt(ctx context.Context, input PromptRequest) (PromptResult, error) {
	workspaceID, sessionID, messageID, err := client.validateMessageIdentity(input.WorkspaceID, input.SessionID, input.MessageID)
	if err != nil {
		return PromptResult{}, err
	}
	blocks, err := validateContent(input.Content)
	if err != nil {
		return PromptResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return PromptResult{}, err
	}
	var accepted protocol.ConversationRunAccepted
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunsPath(workspaceID, sessionID),
		protocol.SubmitConversationPromptRequest{
			MessageID:         messageID,
			AdmissionArtifact: optionalString(access.AdmissionArtifact),
			Content:           blocks,
		}, &accepted)
	if err != nil {
		return PromptResult{}, err
	}
	if err := validateAcceptedRun(accepted, workspaceID, sessionID, "", messageID); err != nil {
		return PromptResult{}, err
	}
	runID := string(accepted.RunID)
	result := PromptResult{
		WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, MessageID: messageID,
		Status: RunQueued,
	}
	projection := assistantProjection{sessionID: sessionID, runID: runID}
	run, waitErr := client.waitForRun(ctx, access.Connection, workspaceID, sessionID, runID, &projection)
	if run.Status != "" {
		result.Status = run.Status
	}
	result.StopReason = stopReason(result.Status)
	result.AssistantMessageID = projection.messageID
	result.AssistantText = projection.text.String()
	result.OutputTruncated = projection.truncated
	if waitErr != nil {
		return result, waitErr
	}
	return result, nil
}

func (client *Client) Steer(ctx context.Context, input SteerRequest) (SteerResult, error) {
	workspaceID, sessionID, messageID, err := client.validateMessageIdentity(input.WorkspaceID, input.SessionID, input.MessageID)
	if err != nil {
		return SteerResult{}, err
	}
	runID, err := validIdentifier(input.ExpectedRunID, "Run")
	if err != nil {
		return SteerResult{}, err
	}
	blocks, err := validateContent(input.Content)
	if err != nil {
		return SteerResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return SteerResult{}, err
	}
	var accepted protocol.ConversationRunAccepted
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunPath(workspaceID, sessionID, runID)+"/steer",
		protocol.SteerConversationRunRequest{
			MessageID:         messageID,
			AdmissionArtifact: optionalString(access.AdmissionArtifact),
			ExpectedRunID:     protocol.RunID(runID),
			Content:           blocks,
		}, &accepted)
	if err != nil {
		return SteerResult{}, err
	}
	if err := validateAcceptedRun(accepted, workspaceID, sessionID, runID, messageID); err != nil {
		return SteerResult{}, err
	}
	return SteerResult{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, MessageID: messageID}, nil
}

func (client *Client) Stop(ctx context.Context, input StopRequest) (StopResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return StopResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return StopResult{}, err
	}
	runID, err := validIdentifier(input.RunID, "Run")
	if err != nil {
		return StopResult{}, err
	}
	commandID, err := validScopeIdentifier(input.CommandID, "Command")
	if err != nil {
		return StopResult{}, err
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		return StopResult{}, errors.New("Stop reason is required")
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return StopResult{}, err
	}
	var run protocol.Run
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunPath(workspaceID, sessionID, runID)+"/stop",
		protocol.StopConversationRunRequest{CommandID: protocol.CommandID(commandID), Reason: reason}, &run)
	if err != nil {
		return StopResult{}, err
	}
	if err := validateRuntimeRun(run, workspaceID, sessionID, runID); err != nil {
		return StopResult{}, err
	}
	return StopResult{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: run.Status}, nil
}

func (client *Client) GetRun(ctx context.Context, input RunRequest) (RunResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return RunResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return RunResult{}, err
	}
	runID, err := validIdentifier(input.RunID, "Run")
	if err != nil {
		return RunResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return RunResult{}, err
	}
	run, err := client.getRuntimeRun(ctx, access.Connection, workspaceID, sessionID, runID)
	if err != nil {
		return RunResult{}, err
	}
	return publicRun(run), nil
}

func (client *Client) LoadSession(ctx context.Context, input LoadSessionRequest) (LoadSessionResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return LoadSessionResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return LoadSessionResult{}, err
	}
	expectedRunID, err := validIdentifier(input.ExpectedRunID, "Run")
	if err != nil {
		return LoadSessionResult{}, err
	}
	status, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return LoadSessionResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return LoadSessionResult{}, err
	}
	run, err := client.getRuntimeRun(ctx, access.Connection, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return LoadSessionResult{}, err
	}
	if !IsTerminalRunStatus(run.Status) {
		return LoadSessionResult{}, &RunNotTerminalError{Status: run.Status}
	}
	projection := assistantProjection{sessionID: sessionID, runID: expectedRunID}
	if err := client.replayRunEvents(ctx, access.Connection, workspaceID, &projection); err != nil {
		return LoadSessionResult{}, err
	}
	confirmed, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return LoadSessionResult{}, err
	}
	if confirmed.Status != status.Status || confirmed.UpdatedAt != status.UpdatedAt || !sameOptionalTimestamp(confirmed.LastRunAt, status.LastRunAt) {
		return LoadSessionResult{}, errors.New("authoritative Session status changed while loading")
	}
	return LoadSessionResult{
		WorkspaceID: workspaceID, SessionID: sessionID, RunID: expectedRunID, Status: confirmed.Status,
		AssistantMessageID: projection.messageID, AssistantText: projection.text.String(), OutputTruncated: projection.truncated,
	}, nil
}

func (client *Client) GetExecutionEvidence(ctx context.Context, input ExecutionEvidenceRequest) (ExecutionEvidenceResult, error) {
	workspaceID, err := client.requireDelegatedWorkspace(input.WorkspaceID)
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	expectedRunID, err := validIdentifier(input.ExpectedRunID, "Run")
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	status, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	var evidence ExecutionEvidenceResult
	err = client.runtimeJSON(ctx, access.Connection, http.MethodGet,
		conversationRunPath(workspaceID, sessionID, expectedRunID)+"/execution-evidence", nil, &evidence)
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	if err := validateExecutionEvidence(evidence, workspaceID, sessionID, expectedRunID); err != nil {
		return ExecutionEvidenceResult{}, err
	}
	confirmed, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return ExecutionEvidenceResult{}, err
	}
	if confirmed.Status != status.Status || confirmed.UpdatedAt != status.UpdatedAt || !sameOptionalTimestamp(confirmed.LastRunAt, status.LastRunAt) {
		return ExecutionEvidenceResult{}, errors.New("authoritative Session status changed while execution facts were collected")
	}
	if evidence.RunStatus == ExecutionRunFailed && confirmed.Status != SessionFailed && confirmed.Status != SessionClosed ||
		evidence.RunStatus != ExecutionRunFailed && confirmed.Status != SessionIdle && confirmed.Status != SessionClosed {
		return ExecutionEvidenceResult{}, errors.New("Runtime Run status does not match the authoritative Session status")
	}
	return evidence, nil
}

func (client *Client) waitForRun(ctx context.Context, connection protocol.WorkspaceConnection, workspaceID, sessionID, runID string, projection *assistantProjection) (protocol.Run, error) {
	query := url.Values{"afterSequence": {"0"}}
	response, err := client.runtimeRequest(ctx, connection, http.MethodGet,
		workspaceEventsPath(workspaceID)+"/stream?"+query.Encode(), "text/event-stream", nil)
	if err != nil {
		return protocol.Run{WorkspaceID: protocol.WorkspaceID(workspaceID), SessionID: protocol.SessionID(sessionID), RunID: protocol.RunID(runID), Status: RunQueued}, err
	}
	defer response.Body.Close()
	if err := requireRuntimeSuccess(response); err != nil {
		return protocol.Run{WorkspaceID: protocol.WorkspaceID(workspaceID), SessionID: protocol.SessionID(sessionID), RunID: protocol.RunID(runID), Status: RunQueued}, err
	}
	reader := bufio.NewReader(response.Body)
	var eventType string
	var data strings.Builder
	for {
		line, readErr := readBoundedLine(reader, maximumEventBytes)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return protocol.Run{WorkspaceID: protocol.WorkspaceID(workspaceID), SessionID: protocol.SessionID(sessionID), RunID: protocol.RunID(runID), Status: projection.status}, readErr
		}
		if line == "" {
			if eventType == "error" {
				return protocol.Run{WorkspaceID: protocol.WorkspaceID(workspaceID), SessionID: protocol.SessionID(sessionID), RunID: protocol.RunID(runID), Status: projection.status}, errors.New("Runtime event stream reported an error")
			}
			if eventType == "workspace_event" && data.Len() != 0 {
				var event protocol.WorkspaceEvent
				if err := protocol.DecodeStrict([]byte(data.String()), &event); err != nil {
					return protocol.Run{}, errors.New("Runtime returned an invalid Workspace event")
				}
				if string(event.WorkspaceID) != workspaceID {
					return protocol.Run{}, errors.New("Runtime returned a Workspace event for another Workspace")
				}
				projection.observe(event)
				if IsTerminalRunStatus(projection.status) {
					return client.getRuntimeRun(ctx, connection, workspaceID, sessionID, runID)
				}
			}
			eventType = ""
			data.Reset()
		} else if !strings.HasPrefix(line, ":") {
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				eventType = value
			case "data":
				if data.Len() != 0 {
					data.WriteByte('\n')
				}
				if data.Len()+len(value) > maximumEventBytes {
					return protocol.Run{}, errors.New("Runtime Workspace event is too large")
				}
				data.WriteString(value)
			}
		}
		if errors.Is(readErr, io.EOF) {
			return protocol.Run{WorkspaceID: protocol.WorkspaceID(workspaceID), SessionID: protocol.SessionID(sessionID), RunID: protocol.RunID(runID), Status: projection.status}, errors.New("Runtime event stream closed before the Run became terminal")
		}
	}
}

func (client *Client) replayRunEvents(ctx context.Context, connection protocol.WorkspaceConnection, workspaceID string, projection *assistantProjection) error {
	var after uint64
	for {
		query := url.Values{"afterSequence": {strconv.FormatUint(after, 10)}, "limit": {"1000"}}
		var batch protocol.WorkspaceEventBatch
		if err := client.runtimeJSON(ctx, connection, http.MethodGet,
			workspaceEventsPath(workspaceID)+"?"+query.Encode(), nil, &batch); err != nil {
			return err
		}
		if string(batch.WorkspaceID) != workspaceID || uint64(batch.LastSequence) < after {
			return errors.New("Runtime returned an invalid Workspace event batch")
		}
		for _, event := range batch.Events {
			if string(event.WorkspaceID) != workspaceID || uint64(event.Sequence) <= after {
				return errors.New("Runtime returned out-of-order Workspace events")
			}
			after = uint64(event.Sequence)
			projection.observe(event)
		}
		if !batch.HasMore {
			return nil
		}
		if len(batch.Events) == 0 {
			return errors.New("Runtime event pagination made no progress")
		}
	}
}

func (client *Client) getRuntimeRun(ctx context.Context, connection protocol.WorkspaceConnection, workspaceID, sessionID, runID string) (protocol.Run, error) {
	var run protocol.Run
	if err := client.runtimeJSON(ctx, connection, http.MethodGet, conversationRunPath(workspaceID, sessionID, runID), nil, &run); err != nil {
		return protocol.Run{}, err
	}
	if err := validateRuntimeRun(run, workspaceID, sessionID, runID); err != nil {
		return protocol.Run{}, err
	}
	return run, nil
}

func (client *Client) validateMessageIdentity(workspaceID, sessionID, messageID string) (string, string, string, error) {
	workspaceID, err := client.requireDelegatedWorkspace(workspaceID)
	if err != nil {
		return "", "", "", err
	}
	sessionID, err = validIdentifier(sessionID, "Session")
	if err != nil {
		return "", "", "", err
	}
	messageID, err = validIdentifier(messageID, "Message")
	if err != nil {
		return "", "", "", err
	}
	return workspaceID, sessionID, messageID, nil
}

func validateAcceptedRun(accepted protocol.ConversationRunAccepted, workspaceID, sessionID, expectedRunID, messageID string) error {
	if string(accepted.WorkspaceID) != workspaceID || string(accepted.SessionID) != sessionID || accepted.MessageID != messageID {
		return errors.New("Runtime accepted a Run for another Workspace, Session, or Message")
	}
	runID, err := validIdentifier(string(accepted.RunID), "Run")
	if err != nil || expectedRunID != "" && runID != expectedRunID {
		return errors.New("Runtime accepted an invalid or unexpected Run")
	}
	return nil
}

func validateRuntimeRun(run protocol.Run, workspaceID, sessionID, runID string) error {
	if string(run.WorkspaceID) != workspaceID || string(run.SessionID) != sessionID || string(run.RunID) != runID {
		return errors.New("Runtime returned another Workspace, Session, or Run")
	}
	switch run.Status {
	case RunQueued, RunRunning, RunAwaitingInput, RunCompleted, RunFailed, RunCancelled:
		return nil
	default:
		return errors.New("Runtime returned an invalid Run status")
	}
}

func publicRun(run protocol.Run) RunResult {
	return RunResult{
		WorkspaceID: string(run.WorkspaceID), SessionID: string(run.SessionID), RunID: string(run.RunID),
		Status: run.Status, StartedAt: unixMillisPointer(run.StartedAt), FinishedAt: unixMillisPointer(run.FinishedAt), Error: run.Error,
	}
}

func unixMillisPointer(value *protocol.UnixMillis) *int64 {
	if value == nil {
		return nil
	}
	converted := int64(*value)
	return &converted
}

func stopReason(status RunStatus) string {
	switch status {
	case RunCompleted:
		return "end_turn"
	case RunFailed:
		return "failed"
	case RunCancelled:
		return "cancelled"
	default:
		return ""
	}
}

func conversationSessionsPath(workspaceID string) string {
	return "/praxis/v1/workspaces/" + url.PathEscape(workspaceID) + "/sessions"
}

func conversationRunsPath(workspaceID, sessionID string) string {
	return conversationSessionsPath(workspaceID) + "/" + url.PathEscape(sessionID) + "/runs"
}

func conversationRunPath(workspaceID, sessionID, runID string) string {
	return conversationRunsPath(workspaceID, sessionID) + "/" + url.PathEscape(runID)
}

func workspaceEventsPath(workspaceID string) string {
	return "/praxis/v1/workspaces/" + url.PathEscape(workspaceID) + "/events"
}

type createConversationSessionRequest struct {
	Title *string           `json:"title"`
	Tags  map[string]string `json:"tags"`
}

type runtimeConversationSession struct {
	WorkspaceID string `json:"workspaceId"`
	SessionID   string `json:"sessionId"`
}

type assistantProjection struct {
	sessionID string
	runID     string
	status    RunStatus
	messageID string
	text      strings.Builder
	truncated bool
}

func (projection *assistantProjection) observe(event protocol.WorkspaceEvent) {
	if event.SessionID == nil || string(*event.SessionID) != projection.sessionID {
		return
	}
	switch event.Data.Kind() {
	case protocol.WorkspaceEventRunCreated:
		if run, ok := event.Data.RunCreated(); ok && string(run.RunID) == projection.runID {
			projection.status = run.Status
		}
	case protocol.WorkspaceEventRunStatusChanged:
		if changed, ok := event.Data.RunStatusChanged(); ok && string(changed.RunID) == projection.runID {
			projection.status = changed.Current
		}
	case protocol.WorkspaceEventAgentSessionUpdate:
		update, ok := decodeAgentSessionUpdate(event.Data)
		if !ok || string(update.RunID) != projection.runID || update.Update.MediaType != "application/vnd.domainry.goose.message+json" {
			return
		}
		var message struct {
			ID      *string `json:"id"`
			Role    string  `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if json.Unmarshal(update.Update.Body, &message) != nil || message.Role != "assistant" {
			return
		}
		messageID := ""
		if message.ID != nil {
			messageID = strings.TrimSpace(*message.ID)
		}
		if len(messageID) > maximumIdentifierLen {
			messageID = ""
		}
		if messageID != "" && projection.messageID != "" && messageID != projection.messageID {
			projection.text.Reset()
			projection.truncated = false
		}
		if messageID != "" {
			projection.messageID = messageID
		}
		for _, content := range message.Content {
			if content.Type == "text" {
				projection.append(content.Text)
			}
		}
	}
}

func decodeAgentSessionUpdate(data protocol.WorkspaceEventData) (protocol.AgentSessionUpdate, bool) {
	raw, err := data.MarshalJSON()
	if err != nil {
		return protocol.AgentSessionUpdate{}, false
	}
	var envelope struct {
		Event   protocol.WorkspaceEventKind `json:"event"`
		Payload protocol.AgentSessionUpdate `json:"payload"`
	}
	if err := protocol.DecodeStrict(raw, &envelope); err != nil || envelope.Event != protocol.WorkspaceEventAgentSessionUpdate {
		return protocol.AgentSessionUpdate{}, false
	}
	return envelope.Payload, true
}

func (projection *assistantProjection) append(value string) {
	if projection.truncated || value == "" {
		return
	}
	remaining := maximumResultBytes - projection.text.Len()
	if remaining <= 0 {
		projection.truncated = true
		return
	}
	if len(value) <= remaining {
		projection.text.WriteString(value)
		return
	}
	boundary := remaining
	for boundary > 0 && !utf8.ValidString(value[:boundary]) {
		boundary--
	}
	projection.text.WriteString(value[:boundary])
	projection.truncated = true
}

type SessionNotTerminalError struct {
	Status SessionStatus
}

func (failure *SessionNotTerminalError) Error() string {
	return fmt.Sprintf("code Session is not terminal (status %s)", failure.Status)
}

type RunNotTerminalError struct {
	Status RunStatus
}

func (failure *RunNotTerminalError) Error() string {
	return fmt.Sprintf("code Run is not terminal (status %s)", failure.Status)
}

func sameOptionalTimestamp(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func (client *Client) requireTerminalSessionRun(ctx context.Context, workspaceID, sessionID, expectedRunID string) (SessionStatusResult, error) {
	status, err := client.GetSessionStatus(ctx, SessionStatusRequest{WorkspaceID: workspaceID, SessionID: sessionID})
	if err != nil {
		return SessionStatusResult{}, err
	}
	if status.LastRunID != expectedRunID {
		return SessionStatusResult{}, errors.New("authoritative Session status belongs to another Run")
	}
	if !status.Status.Terminal() {
		return SessionStatusResult{}, &SessionNotTerminalError{Status: status.Status}
	}
	return status, nil
}

func validateExecutionEvidence(evidence ExecutionEvidenceResult, workspaceID, sessionID, runID string) error {
	if evidence.ContractVersion != executionEvidenceContractVersion || evidence.WorkspaceID != workspaceID || evidence.SessionID != sessionID || evidence.RunID != runID {
		return errors.New("Runtime execution evidence contract, Workspace, Session, or Run does not match the request")
	}
	if evidence.RunStatus != ExecutionRunCompleted && evidence.RunStatus != ExecutionRunFailed && evidence.RunStatus != ExecutionRunCancelled {
		return errors.New("Runtime returned an invalid execution evidence Run status")
	}
	if evidence.ObservedAt <= 0 || evidence.Repository.Clean != (evidence.Repository.ObservedChangeCount == 0) {
		return errors.New("Runtime returned inconsistent repository execution facts")
	}
	if err := validateOptionalBoundedText(evidence.Repository.Branch, "repository branch", 512); err != nil {
		return err
	}
	if evidence.Repository.Head != "" && !validGitCommit(evidence.Repository.Head) {
		return errors.New("Runtime returned an invalid repository HEAD")
	}
	if err := validatePullRequestObservation(evidence.PullRequest); err != nil {
		return err
	}
	return nil
}

func validatePullRequestObservation(evidence PullRequestObservation) error {
	if evidence.Provider != "github" {
		return errors.New("Runtime returned an unsupported pull request observation provider")
	}
	if evidence.PullRequest == nil {
		return nil
	}
	pullRequest := evidence.PullRequest
	if pullRequest.Number == 0 || pullRequest.State != "OPEN" && pullRequest.State != "CLOSED" && pullRequest.State != "MERGED" {
		return errors.New("Runtime returned invalid pull request execution facts")
	}
	if err := validateOptionalBoundedText(pullRequest.Title, "pull request title", 1024); err != nil || pullRequest.Title == "" {
		return errors.New("Runtime returned invalid pull request title")
	}
	if err := validateOptionalBoundedText(pullRequest.HeadRefName, "pull request head ref", 512); err != nil || pullRequest.HeadRefName == "" {
		return errors.New("Runtime returned invalid pull request head ref")
	}
	if err := validateOptionalBoundedText(pullRequest.BaseRefName, "pull request base ref", 512); err != nil || pullRequest.BaseRefName == "" {
		return errors.New("Runtime returned invalid pull request base ref")
	}
	parsed, err := parseServiceEndpoint(pullRequest.URL)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "github.com") {
		return errors.New("Runtime returned an invalid pull request URL")
	}
	return nil
}

func validateOptionalBoundedText(value, name string, maximum int) error {
	if len(value) > maximum || strings.IndexFunc(value, func(character rune) bool {
		return character < 0x20 || character == 0x7f
	}) >= 0 {
		return fmt.Errorf("Runtime returned an invalid %s", name)
	}
	return nil
}

func validGitCommit(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

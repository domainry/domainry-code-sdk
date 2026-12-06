package codesdk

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
)

const (
	maximumResultBytes = 64 << 10
	maximumEventBytes  = 4 << 20
)

func (client *Client) NewSession(ctx context.Context, input NewSessionRequest) (NewSessionResult, error) {
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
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
	workspaceID, sessionID, messageID, err := validateMessageIdentity(input.WorkspaceID, input.SessionID, input.MessageID)
	if err != nil {
		return PromptResult{}, err
	}
	if err := validateContent(input.Content); err != nil {
		return PromptResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return PromptResult{}, err
	}
	var accepted conversationRunAccepted
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunsPath(workspaceID, sessionID),
		submitConversationPromptRequest{
			MessageID: messageID, ConversationContext: access.ConversationContext.Token, Content: input.Content,
		}, &accepted)
	if err != nil {
		return PromptResult{}, err
	}
	if err := validateAcceptedRun(accepted, workspaceID, sessionID, "", messageID); err != nil {
		return PromptResult{}, err
	}
	result := PromptResult{
		WorkspaceID: workspaceID, SessionID: sessionID, RunID: accepted.RunID, MessageID: messageID,
		Status: RunQueued,
	}
	projection := assistantProjection{sessionID: sessionID, runID: accepted.RunID}
	run, waitErr := client.waitForRun(ctx, access.Connection, workspaceID, sessionID, accepted.RunID, &projection)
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
	workspaceID, sessionID, messageID, err := validateMessageIdentity(input.WorkspaceID, input.SessionID, input.MessageID)
	if err != nil {
		return SteerResult{}, err
	}
	runID, err := validIdentifier(input.ExpectedRunID, "Run")
	if err != nil {
		return SteerResult{}, err
	}
	if err := validateContent(input.Content); err != nil {
		return SteerResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return SteerResult{}, err
	}
	var accepted conversationRunAccepted
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunPath(workspaceID, sessionID, runID)+"/steer",
		steerConversationRunRequest{
			MessageID: messageID, ConversationContext: access.ConversationContext.Token,
			ExpectedRunID: runID, Content: input.Content,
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
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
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
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		return StopResult{}, errors.New("Stop reason is required")
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return StopResult{}, err
	}
	var run runtimeRun
	err = client.runtimeJSON(ctx, access.Connection, http.MethodPost,
		conversationRunPath(workspaceID, sessionID, runID)+"/stop",
		stopConversationRunRequest{Reason: reason}, &run)
	if err != nil {
		return StopResult{}, err
	}
	if err := validateRuntimeRun(run, workspaceID, sessionID, runID); err != nil {
		return StopResult{}, err
	}
	return StopResult{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: run.Status}, nil
}

func (client *Client) GetRun(ctx context.Context, input RunRequest) (RunResult, error) {
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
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
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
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
	if !run.Status.Terminal() {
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

func (client *Client) GetDeliveryEvidence(ctx context.Context, input DeliveryEvidenceRequest) (DeliveryEvidenceResult, error) {
	workspaceID, err := validIdentifier(input.WorkspaceID, "Workspace")
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	sessionID, err := validIdentifier(input.SessionID, "Session")
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	expectedRunID, err := validIdentifier(input.ExpectedRunID, "Run")
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	status, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	access, err := client.serviceAccess(ctx, workspaceID)
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	var evidence DeliveryEvidenceResult
	err = client.runtimeJSON(ctx, access.Connection, http.MethodGet,
		conversationRunPath(workspaceID, sessionID, expectedRunID)+"/delivery-evidence", nil, &evidence)
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	if err := validateDeliveryEvidence(evidence, workspaceID, sessionID, expectedRunID); err != nil {
		return DeliveryEvidenceResult{}, err
	}
	confirmed, err := client.requireTerminalSessionRun(ctx, workspaceID, sessionID, expectedRunID)
	if err != nil {
		return DeliveryEvidenceResult{}, err
	}
	if confirmed.Status != status.Status || confirmed.UpdatedAt != status.UpdatedAt || !sameOptionalTimestamp(confirmed.LastRunAt, status.LastRunAt) {
		return DeliveryEvidenceResult{}, errors.New("authoritative Session status changed while delivery evidence was collected")
	}
	if evidence.RunStatus == DeliveryRunFailed && confirmed.Status != SessionFailed && confirmed.Status != SessionClosed ||
		evidence.RunStatus != DeliveryRunFailed && confirmed.Status != SessionIdle && confirmed.Status != SessionClosed {
		return DeliveryEvidenceResult{}, errors.New("Runtime Run status does not match the authoritative Session status")
	}
	return evidence, nil
}

func (client *Client) waitForRun(ctx context.Context, connection workspaceConnection, workspaceID, sessionID, runID string, projection *assistantProjection) (runtimeRun, error) {
	query := url.Values{"afterSequence": {"0"}}
	response, err := client.runtimeRequest(ctx, connection, http.MethodGet,
		workspaceEventsPath(workspaceID)+"/stream?"+query.Encode(), "text/event-stream", nil)
	if err != nil {
		return runtimeRun{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: RunQueued}, err
	}
	defer response.Body.Close()
	if err := requireRuntimeSuccess(response); err != nil {
		return runtimeRun{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: RunQueued}, err
	}
	reader := bufio.NewReader(response.Body)
	var eventType string
	var data strings.Builder
	for {
		line, readErr := readBoundedLine(reader, maximumEventBytes)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return runtimeRun{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: projection.status}, readErr
		}
		if line == "" {
			if eventType == "error" {
				return runtimeRun{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: projection.status}, errors.New(strings.TrimSpace(data.String()))
			}
			if eventType == "workspace_event" && data.Len() != 0 {
				var event workspaceEvent
				if err := json.Unmarshal([]byte(data.String()), &event); err != nil {
					return runtimeRun{}, errors.New("Runtime returned an invalid Workspace event")
				}
				projection.observe(event)
				if projection.status.Terminal() {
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
					return runtimeRun{}, errors.New("Runtime Workspace event is too large")
				}
				data.WriteString(value)
			}
		}
		if errors.Is(readErr, io.EOF) {
			return runtimeRun{WorkspaceID: workspaceID, SessionID: sessionID, RunID: runID, Status: projection.status}, errors.New("Runtime event stream closed before the Run became terminal")
		}
	}
}

func (client *Client) replayRunEvents(ctx context.Context, connection workspaceConnection, workspaceID string, projection *assistantProjection) error {
	var after uint64
	for {
		query := url.Values{"afterSequence": {strconv.FormatUint(after, 10)}, "limit": {"1000"}}
		var batch workspaceEventBatch
		if err := client.runtimeJSON(ctx, connection, http.MethodGet,
			workspaceEventsPath(workspaceID)+"?"+query.Encode(), nil, &batch); err != nil {
			return err
		}
		if batch.WorkspaceID != workspaceID || batch.LastSequence < after {
			return errors.New("Runtime returned an invalid Workspace event batch")
		}
		for _, event := range batch.Events {
			if event.Sequence <= after {
				return errors.New("Runtime returned out-of-order Workspace events")
			}
			after = event.Sequence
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

func (client *Client) getRuntimeRun(ctx context.Context, connection workspaceConnection, workspaceID, sessionID, runID string) (runtimeRun, error) {
	var run runtimeRun
	if err := client.runtimeJSON(ctx, connection, http.MethodGet, conversationRunPath(workspaceID, sessionID, runID), nil, &run); err != nil {
		return runtimeRun{}, err
	}
	if err := validateRuntimeRun(run, workspaceID, sessionID, runID); err != nil {
		return runtimeRun{}, err
	}
	return run, nil
}

func validateMessageIdentity(workspaceID, sessionID, messageID string) (string, string, string, error) {
	workspaceID, err := validIdentifier(workspaceID, "Workspace")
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

func validateAcceptedRun(accepted conversationRunAccepted, workspaceID, sessionID, expectedRunID, messageID string) error {
	if accepted.WorkspaceID != workspaceID || accepted.SessionID != sessionID || accepted.MessageID != messageID {
		return errors.New("Runtime accepted a Run for another Workspace, Session, or Message")
	}
	runID, err := validIdentifier(accepted.RunID, "Run")
	if err != nil || expectedRunID != "" && runID != expectedRunID {
		return errors.New("Runtime accepted an invalid or unexpected Run")
	}
	return nil
}

func validateRuntimeRun(run runtimeRun, workspaceID, sessionID, runID string) error {
	if run.WorkspaceID != workspaceID || run.SessionID != sessionID || run.RunID != runID {
		return errors.New("Runtime returned another Workspace, Session, or Run")
	}
	switch run.Status {
	case RunQueued, RunRunning, RunAwaitingInput, RunCompleted, RunFailed, RunCancelled:
		return nil
	default:
		return errors.New("Runtime returned an invalid Run status")
	}
}

func publicRun(run runtimeRun) RunResult {
	return RunResult{
		WorkspaceID: run.WorkspaceID, SessionID: run.SessionID, RunID: run.RunID,
		Status: run.Status, StartedAt: run.StartedAt, FinishedAt: run.FinishedAt, Error: run.Error,
	}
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
	return "/domainry/v1/workspaces/" + url.PathEscape(workspaceID) + "/sessions"
}

func conversationRunsPath(workspaceID, sessionID string) string {
	return conversationSessionsPath(workspaceID) + "/" + url.PathEscape(sessionID) + "/runs"
}

func conversationRunPath(workspaceID, sessionID, runID string) string {
	return conversationRunsPath(workspaceID, sessionID) + "/" + url.PathEscape(runID)
}

func workspaceEventsPath(workspaceID string) string {
	return "/domainry/v1/workspaces/" + url.PathEscape(workspaceID) + "/events"
}

type createConversationSessionRequest struct {
	Title *string           `json:"title"`
	Tags  map[string]string `json:"tags"`
}

type runtimeConversationSession struct {
	WorkspaceID string `json:"workspaceId"`
	SessionID   string `json:"sessionId"`
}

type submitConversationPromptRequest struct {
	MessageID           string         `json:"messageId"`
	ConversationContext string         `json:"conversationContext"`
	Content             []ContentBlock `json:"content"`
}

type steerConversationRunRequest struct {
	MessageID           string         `json:"messageId"`
	ConversationContext string         `json:"conversationContext"`
	ExpectedRunID       string         `json:"expectedRunId"`
	Content             []ContentBlock `json:"content"`
}

type stopConversationRunRequest struct {
	Reason string `json:"reason"`
}

type conversationRunAccepted struct {
	WorkspaceID string `json:"workspaceId"`
	SessionID   string `json:"sessionId"`
	RunID       string `json:"runId"`
	MessageID   string `json:"messageId"`
}

type runtimeRun struct {
	RunID       string    `json:"runId"`
	WorkspaceID string    `json:"workspaceId"`
	SessionID   string    `json:"sessionId"`
	Status      RunStatus `json:"status"`
	StartedAt   *int64    `json:"startedAt"`
	FinishedAt  *int64    `json:"finishedAt"`
	Error       *RunError `json:"error"`
}

type workspaceEventBatch struct {
	WorkspaceID  string           `json:"workspaceId"`
	Events       []workspaceEvent `json:"events"`
	LastSequence uint64           `json:"lastSequence"`
	HasMore      bool             `json:"hasMore"`
}

type workspaceEvent struct {
	WorkspaceID string             `json:"workspaceId"`
	Sequence    uint64             `json:"sequence"`
	SessionID   *string            `json:"sessionId"`
	Data        workspaceEventData `json:"data"`
}

type workspaceEventData struct {
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
}

type assistantProjection struct {
	sessionID string
	runID     string
	status    RunStatus
	messageID string
	text      strings.Builder
	truncated bool
}

func (projection *assistantProjection) observe(event workspaceEvent) {
	if event.SessionID == nil || *event.SessionID != projection.sessionID {
		return
	}
	switch event.Data.Event {
	case "run_created":
		var run runtimeRun
		if json.Unmarshal(event.Data.Payload, &run) == nil && run.RunID == projection.runID {
			projection.status = run.Status
		}
	case "run_status_changed":
		var changed struct {
			RunID   string    `json:"runId"`
			Current RunStatus `json:"current"`
		}
		if json.Unmarshal(event.Data.Payload, &changed) == nil && changed.RunID == projection.runID {
			projection.status = changed.Current
		}
	case "agent_session_update":
		var update struct {
			RunID  string `json:"runId"`
			Update struct {
				MediaType string          `json:"mediaType"`
				Body      json.RawMessage `json:"body"`
			} `json:"update"`
		}
		if json.Unmarshal(event.Data.Payload, &update) != nil || update.RunID != projection.runID || update.Update.MediaType != "application/vnd.domainry.goose.message+json" {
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

func validateDeliveryEvidence(evidence DeliveryEvidenceResult, workspaceID, sessionID, runID string) error {
	if evidence.ContractVersion != deliveryEvidenceContractVersion || evidence.WorkspaceID != workspaceID || evidence.SessionID != sessionID || evidence.RunID != runID {
		return errors.New("Runtime delivery evidence contract, Workspace, Session, or Run does not match the request")
	}
	if evidence.RunStatus != DeliveryRunCompleted && evidence.RunStatus != DeliveryRunFailed && evidence.RunStatus != DeliveryRunCancelled {
		return errors.New("Runtime returned an invalid delivery evidence Run status")
	}
	if evidence.ObservedAt <= 0 || evidence.Repository.Clean != (evidence.Repository.ObservedChangeCount == 0) {
		return errors.New("Runtime returned inconsistent repository delivery evidence")
	}
	if err := validateOptionalBoundedText(evidence.Repository.Branch, "repository branch", 512); err != nil {
		return err
	}
	if evidence.Repository.Head != "" && !validGitCommit(evidence.Repository.Head) {
		return errors.New("Runtime returned an invalid repository HEAD")
	}
	if err := validatePullRequestEvidence(evidence.PullRequest); err != nil {
		return err
	}
	if evidence.Tests.VerificationStatus != EvidenceNotVerified || evidence.Deployment.VerificationStatus != EvidenceNotVerified || evidence.Release.VerificationStatus != EvidenceNotVerified {
		return errors.New("Runtime claimed delivery evidence without an authoritative source receipt")
	}
	return nil
}

func validatePullRequestEvidence(evidence PullRequestDeliveryEvidenceStatus) error {
	if evidence.Provider != "github" {
		return errors.New("Runtime returned an unsupported pull request evidence provider")
	}
	if evidence.VerificationStatus == EvidenceNotVerified && evidence.PullRequest == nil {
		return nil
	}
	if evidence.VerificationStatus != EvidenceVerified || evidence.PullRequest == nil {
		return errors.New("Runtime returned inconsistent pull request delivery evidence")
	}
	pullRequest := evidence.PullRequest
	if pullRequest.Number == 0 || pullRequest.State != "OPEN" && pullRequest.State != "CLOSED" && pullRequest.State != "MERGED" {
		return errors.New("Runtime returned invalid pull request delivery evidence")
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

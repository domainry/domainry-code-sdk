package praxissdk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	protocol "github.com/domainry/praxis-protocol/go/v9"
)

const executionEvidenceContractVersion = "praxis-code-execution-evidence-v1"

type RunStatus = protocol.RunStatus

const (
	RunQueued        RunStatus = protocol.RunQueued
	RunRunning       RunStatus = protocol.RunRunning
	RunAwaitingInput RunStatus = protocol.RunAwaitingInput
	RunCompleted     RunStatus = protocol.RunCompleted
	RunFailed        RunStatus = protocol.RunFailed
	RunCancelled     RunStatus = protocol.RunCancelled
)

func IsTerminalRunStatus(status RunStatus) bool {
	switch status {
	case RunCompleted, RunFailed, RunCancelled:
		return true
	default:
		return false
	}
}

type RunError = protocol.RunError

type ContentBlock struct {
	block protocol.ConversationContentBlock
	valid bool
}

func (ContentBlock) String() string { return "ContentBlock{raw:[redacted]}" }

func (value ContentBlock) GoString() string { return value.String() }

func (value ContentBlock) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

func Text(text string) ContentBlock {
	return ContentBlock{block: protocol.NewConversationText(text), valid: true}
}

func Image(mimeType, base64Data string) ContentBlock {
	return ContentBlock{block: protocol.NewConversationImage(mimeType, base64Data), valid: true}
}

func ResourceLink(name, uri string) ContentBlock {
	return ContentBlock{block: protocol.NewConversationResourceLink(name, uri), valid: true}
}

func EmbeddedTextResource(uri, mimeType, text string) ContentBlock {
	var optionalMime *string
	if mimeType != "" {
		copied := mimeType
		optionalMime = &copied
	}
	return ContentBlock{
		block: protocol.NewConversationResource(protocol.ConversationTextResource{
			URI:      uri,
			MimeType: optionalMime,
			Text:     text,
		}),
		valid: true,
	}
}

func RawContentBlock(raw json.RawMessage) (ContentBlock, error) {
	if len(raw) == 0 || !json.Valid(raw) {
		return ContentBlock{}, errors.New("Conversation content block must be valid JSON")
	}
	var decoded protocol.ConversationContentBlock
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return ContentBlock{}, errors.New("Conversation content block is not a valid protocol block")
	}
	return ContentBlock{block: decoded, valid: true}, nil
}

func (block ContentBlock) MarshalJSON() ([]byte, error) {
	if !block.valid {
		return nil, errors.New("Conversation content block is empty or invalid")
	}
	return block.block.MarshalJSON()
}

func (block ContentBlock) protocolBlock() (protocol.ConversationContentBlock, error) {
	if !block.valid {
		return protocol.ConversationContentBlock{}, errors.New("Conversation content block is empty or invalid")
	}
	if _, err := block.block.MarshalJSON(); err != nil {
		return protocol.ConversationContentBlock{}, errors.New("Conversation content block is empty or invalid")
	}
	return block.block, nil
}

func validateContent(content []ContentBlock) ([]protocol.ConversationContentBlock, error) {
	if len(content) == 0 {
		return nil, errors.New("Conversation content is required")
	}
	blocks := make([]protocol.ConversationContentBlock, len(content))
	for index, block := range content {
		converted, err := block.protocolBlock()
		if err != nil {
			return nil, err
		}
		blocks[index] = converted
	}
	return blocks, nil
}

func ContentFingerprint(content []ContentBlock) (string, error) {
	blocks, err := validateContent(content)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(blocks)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

type NewSessionRequest struct {
	WorkspaceID string
}

type NewSessionResult struct {
	WorkspaceID string
	SessionID   string
}

type PromptRequest struct {
	WorkspaceID string
	SessionID   string
	MessageID   string
	Content     []ContentBlock
}

func (value PromptRequest) String() string {
	return "PromptRequest{workspace_id:" + strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) +
		", message_id:" + strconv.Quote(value.MessageID) + ", content:[redacted]}"
}

func (value PromptRequest) GoString() string { return value.String() }

func (value PromptRequest) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type PromptResult struct {
	WorkspaceID        string
	SessionID          string
	RunID              string
	MessageID          string
	Status             RunStatus
	StopReason         string
	AssistantMessageID string
	AssistantText      string
	OutputTruncated    bool
}

func (value PromptResult) String() string {
	return "PromptResult{workspace_id:" + strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) +
		", run_id:" + strconv.Quote(value.RunID) + ", message_id:" + strconv.Quote(value.MessageID) + ", status:" +
		strconv.Quote(string(value.Status)) + ", assistant_text:[redacted], output_truncated:" + strconv.FormatBool(value.OutputTruncated) + "}"
}

func (value PromptResult) GoString() string { return value.String() }

func (value PromptResult) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type RunRequest struct {
	WorkspaceID string
	SessionID   string
	RunID       string
}

type RunResult struct {
	WorkspaceID string
	SessionID   string
	RunID       string
	Status      RunStatus
	StartedAt   *int64
	FinishedAt  *int64
	Error       *RunError
}

type LoadSessionRequest struct {
	WorkspaceID   string
	SessionID     string
	ExpectedRunID string
}

type LoadSessionResult struct {
	WorkspaceID        string
	SessionID          string
	RunID              string
	Status             SessionStatus
	AssistantMessageID string
	AssistantText      string
	OutputTruncated    bool
}

func (value LoadSessionResult) String() string {
	return "LoadSessionResult{workspace_id:" + strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) +
		", run_id:" + strconv.Quote(value.RunID) + ", status:" + strconv.Quote(string(value.Status)) +
		", assistant_text:[redacted], output_truncated:" + strconv.FormatBool(value.OutputTruncated) + "}"
}

func (value LoadSessionResult) GoString() string { return value.String() }

func (value LoadSessionResult) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type SessionStatus string

const (
	SessionActive SessionStatus = "active"
	SessionIdle   SessionStatus = "idle"
	SessionClosed SessionStatus = "closed"
	SessionFailed SessionStatus = "failed"
)

func (status SessionStatus) Terminal() bool {
	switch status {
	case SessionIdle, SessionClosed, SessionFailed:
		return true
	default:
		return false
	}
}

type SessionStatusRequest struct {
	WorkspaceID string
	SessionID   string
}

type SessionStatusResult struct {
	WorkspaceID string
	SessionID   string
	Status      SessionStatus
	LastRunID   string
	UpdatedAt   int64
	LastRunAt   *int64
}

type ExecutionRunStatus string

const (
	ExecutionRunCompleted ExecutionRunStatus = "completed"
	ExecutionRunFailed    ExecutionRunStatus = "failed"
	ExecutionRunCancelled ExecutionRunStatus = "cancelled"
)

type ExecutionEvidenceRequest struct {
	WorkspaceID   string
	SessionID     string
	ExpectedRunID string
}

type RepositoryExecutionFact struct {
	Branch              string `json:"branch,omitempty"`
	Head                string `json:"head,omitempty"`
	Clean               bool   `json:"clean"`
	ObservedChangeCount uint32 `json:"observedChangeCount"`
}

func (value RepositoryExecutionFact) String() string {
	return "RepositoryExecutionFact{branch:[redacted], head:[redacted], clean:" + strconv.FormatBool(value.Clean) +
		", observed_change_count:" + strconv.FormatUint(uint64(value.ObservedChangeCount), 10) + "}"
}

func (value RepositoryExecutionFact) GoString() string { return value.String() }

func (value RepositoryExecutionFact) Format(state fmt.State, _ rune) {
	writeFormatted(state, value.String())
}

type PullRequestExecutionFact struct {
	Number      uint64 `json:"number"`
	Title       string `json:"title"`
	State       string `json:"state"`
	URL         string `json:"url"`
	IsDraft     bool   `json:"isDraft"`
	HeadRefName string `json:"headRefName"`
	BaseRefName string `json:"baseRefName"`
}

func (value PullRequestExecutionFact) String() string {
	return "PullRequestExecutionFact{number:" + strconv.FormatUint(value.Number, 10) + ", title:[redacted], state:" +
		strconv.Quote(value.State) + ", url:[redacted], is_draft:" + strconv.FormatBool(value.IsDraft) + ", refs:[redacted]}"
}

func (value PullRequestExecutionFact) GoString() string { return value.String() }

func (value PullRequestExecutionFact) Format(state fmt.State, _ rune) {
	writeFormatted(state, value.String())
}

type PullRequestObservation struct {
	Provider    string                    `json:"provider"`
	PullRequest *PullRequestExecutionFact `json:"pullRequest,omitempty"`
}

type ExecutionEvidenceResult struct {
	ContractVersion string                  `json:"contractVersion"`
	WorkspaceID     string                  `json:"workspaceId"`
	SessionID       string                  `json:"sessionId"`
	RunID           string                  `json:"runId"`
	RunStatus       ExecutionRunStatus      `json:"runStatus"`
	ObservedAt      int64                   `json:"observedAt"`
	Repository      RepositoryExecutionFact `json:"repository"`
	PullRequest     PullRequestObservation  `json:"pullRequest"`
}

func (value ExecutionEvidenceResult) String() string {
	return "ExecutionEvidenceResult{contract_version:" + strconv.Quote(value.ContractVersion) + ", workspace_id:" +
		strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) + ", run_id:" +
		strconv.Quote(value.RunID) + ", run_status:" + strconv.Quote(string(value.RunStatus)) + ", observed_at:" +
		strconv.FormatInt(value.ObservedAt, 10) + ", repository:" + value.Repository.String() + ", pull_request:[redacted]}"
}

func (value ExecutionEvidenceResult) GoString() string { return value.String() }

func (value ExecutionEvidenceResult) Format(state fmt.State, _ rune) {
	writeFormatted(state, value.String())
}

type SteerRequest struct {
	WorkspaceID   string
	SessionID     string
	ExpectedRunID string
	MessageID     string
	Content       []ContentBlock
}

func (value SteerRequest) String() string {
	return "SteerRequest{workspace_id:" + strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) +
		", expected_run_id:" + strconv.Quote(value.ExpectedRunID) + ", message_id:" + strconv.Quote(value.MessageID) +
		", content:[redacted]}"
}

func (value SteerRequest) GoString() string { return value.String() }

func (value SteerRequest) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type SteerResult struct {
	WorkspaceID string
	SessionID   string
	RunID       string
	MessageID   string
}

type StopRequest struct {
	WorkspaceID string
	SessionID   string
	RunID       string
	CommandID   string
	Reason      string
}

func (value StopRequest) String() string {
	return "StopRequest{workspace_id:" + strconv.Quote(value.WorkspaceID) + ", session_id:" + strconv.Quote(value.SessionID) +
		", run_id:" + strconv.Quote(value.RunID) + ", command_id:" + strconv.Quote(value.CommandID) + ", reason:[redacted]}"
}

func (value StopRequest) GoString() string { return value.String() }

func (value StopRequest) Format(state fmt.State, _ rune) { writeFormatted(state, value.String()) }

type StopResult struct {
	WorkspaceID string
	SessionID   string
	RunID       string
	Status      RunStatus
}

func optionalString(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func writeFormatted(state fmt.State, value string) {
	_, _ = state.Write([]byte(value))
}

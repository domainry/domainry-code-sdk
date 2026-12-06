package codesdk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const serviceConversationContractVersion = "domainry-console-service-conversation-v1"

const deliveryEvidenceContractVersion = "domainry-code-delivery-evidence-v1"

type Source string

const (
	// SourceAgent identifies a concrete business Agent service. It does not
	// identify the generic domainry-agent framework or define Agent routing.
	SourceAgent       Source = "agent"
	SourceAutomation  Source = "automation"
	SourceIntegration Source = "integration"
)

func (source Source) valid() bool {
	switch source {
	case SourceAgent, SourceAutomation, SourceIntegration:
		return true
	default:
		return false
	}
}

type runtimeAccess struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

type relayAccess struct {
	Endpoint  string `json:"endpoint"`
	Ticket    string `json:"ticket"`
	ExpiresAt int64  `json:"expiresAt"`
}

type workspaceConnection struct {
	WorkspaceID string        `json:"workspaceId"`
	RuntimeID   string        `json:"runtimeId"`
	NodeID      string        `json:"nodeId"`
	Endpoint    string        `json:"endpoint"`
	Access      runtimeAccess `json:"access"`
	Relay       *relayAccess  `json:"relay,omitempty"`
}

type serviceConversationAccess struct {
	ContractVersion     string              `json:"contract_version"`
	WorkspaceID         string              `json:"workspace_id"`
	Source              Source              `json:"source"`
	Connection          workspaceConnection `json:"connection"`
	ConversationContext runtimeAccess       `json:"conversation_context"`
}

type ContentBlock struct {
	raw json.RawMessage
}

func Text(text string) ContentBlock {
	raw, _ := json.Marshal(struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{Type: "text", Text: text})
	return ContentBlock{raw: raw}
}

func Image(mimeType, base64Data string) ContentBlock {
	raw, _ := json.Marshal(struct {
		Type     string `json:"type"`
		MimeType string `json:"mimeType"`
		Data     string `json:"data"`
	}{Type: "image", MimeType: mimeType, Data: base64Data})
	return ContentBlock{raw: raw}
}

func ResourceLink(name, uri string) ContentBlock {
	raw, _ := json.Marshal(struct {
		Type string `json:"type"`
		Name string `json:"name"`
		URI  string `json:"uri"`
	}{Type: "resource_link", Name: name, URI: uri})
	return ContentBlock{raw: raw}
}

func EmbeddedTextResource(uri, mimeType, text string) ContentBlock {
	raw, _ := json.Marshal(struct {
		Type     string `json:"type"`
		Resource any    `json:"resource"`
	}{
		Type: "resource",
		Resource: struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType,omitempty"`
			Text     string `json:"text"`
		}{URI: uri, MimeType: mimeType, Text: text},
	})
	return ContentBlock{raw: raw}
}

func RawContentBlock(raw json.RawMessage) (ContentBlock, error) {
	if len(raw) == 0 || !json.Valid(raw) {
		return ContentBlock{}, errors.New("Conversation content block must be valid JSON")
	}
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &header); err != nil || strings.TrimSpace(header.Type) == "" {
		return ContentBlock{}, errors.New("Conversation content block must be an object with a type")
	}
	return ContentBlock{raw: bytes.Clone(raw)}, nil
}

func (block ContentBlock) MarshalJSON() ([]byte, error) {
	if len(block.raw) == 0 || !json.Valid(block.raw) {
		return nil, errors.New("Conversation content block is empty or invalid")
	}
	return bytes.Clone(block.raw), nil
}

func validateContent(content []ContentBlock) error {
	if len(content) == 0 {
		return errors.New("Conversation content is required")
	}
	for _, block := range content {
		if _, err := block.MarshalJSON(); err != nil {
			return err
		}
	}
	return nil
}

func ContentFingerprint(content []ContentBlock) (string, error) {
	if err := validateContent(content); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(content)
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

type RunStatus string

const (
	RunQueued        RunStatus = "queued"
	RunRunning       RunStatus = "running"
	RunAwaitingInput RunStatus = "awaiting_input"
	RunCompleted     RunStatus = "completed"
	RunFailed        RunStatus = "failed"
	RunCancelled     RunStatus = "cancelled"
)

func (status RunStatus) Terminal() bool {
	switch status {
	case RunCompleted, RunFailed, RunCancelled:
		return true
	default:
		return false
	}
}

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

type RunError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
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

type DeliveryRunStatus string

const (
	DeliveryRunCompleted DeliveryRunStatus = "completed"
	DeliveryRunFailed    DeliveryRunStatus = "failed"
	DeliveryRunCancelled DeliveryRunStatus = "cancelled"
)

type EvidenceVerificationStatus string

const (
	EvidenceVerified    EvidenceVerificationStatus = "verified"
	EvidenceNotVerified EvidenceVerificationStatus = "not_verified"
)

type DeliveryEvidenceRequest struct {
	WorkspaceID   string
	SessionID     string
	ExpectedRunID string
}

type RepositoryDeliveryEvidence struct {
	Branch              string `json:"branch,omitempty"`
	Head                string `json:"head,omitempty"`
	Clean               bool   `json:"clean"`
	ObservedChangeCount uint32 `json:"observedChangeCount"`
}

type PullRequestDeliveryEvidence struct {
	Number      uint64 `json:"number"`
	Title       string `json:"title"`
	State       string `json:"state"`
	URL         string `json:"url"`
	IsDraft     bool   `json:"isDraft"`
	HeadRefName string `json:"headRefName"`
	BaseRefName string `json:"baseRefName"`
}

type PullRequestDeliveryEvidenceStatus struct {
	VerificationStatus EvidenceVerificationStatus   `json:"verificationStatus"`
	Provider           string                       `json:"provider"`
	PullRequest        *PullRequestDeliveryEvidence `json:"pullRequest,omitempty"`
}

type DeliveryEvidenceCheck struct {
	VerificationStatus EvidenceVerificationStatus `json:"verificationStatus"`
}

type DeliveryEvidenceResult struct {
	ContractVersion string                            `json:"contractVersion"`
	WorkspaceID     string                            `json:"workspaceId"`
	SessionID       string                            `json:"sessionId"`
	RunID           string                            `json:"runId"`
	RunStatus       DeliveryRunStatus                 `json:"runStatus"`
	ObservedAt      int64                             `json:"observedAt"`
	Repository      RepositoryDeliveryEvidence        `json:"repository"`
	PullRequest     PullRequestDeliveryEvidenceStatus `json:"pullRequest"`
	Tests           DeliveryEvidenceCheck             `json:"tests"`
	Deployment      DeliveryEvidenceCheck             `json:"deployment"`
	Release         DeliveryEvidenceCheck             `json:"release"`
}

type SteerRequest struct {
	WorkspaceID   string
	SessionID     string
	ExpectedRunID string
	MessageID     string
	Content       []ContentBlock
}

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
	Reason      string
}

type StopResult struct {
	WorkspaceID string
	SessionID   string
	RunID       string
	Status      RunStatus
}

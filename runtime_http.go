package codesdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
)

const (
	maximumRuntimeResponseBytes = 16 << 20
	maximumRuntimeErrorBytes    = 64 << 10
	maximumRelayLineBytes       = 24 << 20
)

type runtimeHTTPResponse struct {
	StatusCode  int
	ContentType string
	Body        io.ReadCloser
	Route       string
}

func (client *Client) runtimeJSON(ctx context.Context, connection workspaceConnection, method, requestPath string, input, output any) error {
	var body []byte
	var err error
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	response, err := client.runtimeRequest(ctx, connection, method, requestPath, "application/json", body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if err := requireRuntimeSuccess(response); err != nil {
		return err
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maximumRuntimeResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read Runtime HTTP response through %s route: %w", response.Route, err)
	}
	if len(encoded) > maximumRuntimeResponseBytes {
		return errors.New("Runtime HTTP response is too large")
	}
	if output == nil || len(bytes.TrimSpace(encoded)) == 0 {
		return nil
	}
	if err := json.Unmarshal(encoded, output); err != nil {
		return errors.New("Runtime returned an invalid JSON response")
	}
	return nil
}

func (client *Client) runtimeRequest(ctx context.Context, connection workspaceConnection, method, requestPath, accept string, body []byte) (*runtimeHTTPResponse, error) {
	if err := validateRuntimeRequest(method, requestPath); err != nil {
		return nil, err
	}
	direct, directErr := client.directRuntimeRequest(ctx, connection, method, requestPath, accept, body)
	if directErr == nil {
		return direct, nil
	}
	if connection.Relay == nil {
		return nil, directErr
	}
	relay, relayErr := client.relayRuntimeRequest(ctx, connection, method, requestPath, accept, body)
	if relayErr != nil {
		return nil, errors.Join(directErr, relayErr)
	}
	return relay, nil
}

func (client *Client) directRuntimeRequest(ctx context.Context, connection workspaceConnection, method, requestPath, accept string, body []byte) (*runtimeHTTPResponse, error) {
	endpoint, err := runtimeURL(connection.Endpoint, requestPath)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Secret-Key", connection.Access.Token)
	if len(body) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := client.http.Do(request)
	if err != nil {
		return nil, &RuntimeConnectionError{Route: "direct", Cause: err}
	}
	return &runtimeHTTPResponse{
		StatusCode: response.StatusCode, ContentType: response.Header.Get("Content-Type"),
		Body: response.Body, Route: "direct",
	}, nil
}

func (client *Client) relayRuntimeRequest(ctx context.Context, connection workspaceConnection, method, requestPath, accept string, body []byte) (*runtimeHTTPResponse, error) {
	if connection.Relay == nil {
		return nil, errors.New("Workspace Runtime Relay access is unavailable")
	}
	envelope := relayHTTPRequest{
		Method: method, Path: requestPath, ContentType: nil, Body: nil,
	}
	if len(body) != 0 {
		contentType := "application/json"
		envelope.ContentType = &contentType
		encoded := base64.StdEncoding.EncodeToString(body)
		envelope.Body = &encoded
	}
	plaintext, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	sealed, err := sealRelayFrame(relayKey(connection.Access.Token), "client-http", 0, plaintext)
	if err != nil {
		return nil, err
	}
	endpoint, err := relayProxyURL(connection)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(sealed))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	if accept != "" {
		request.Header.Set("Accept", "application/x-ndjson")
	}
	outer, err := client.http.Do(request)
	if err != nil {
		return nil, &RuntimeConnectionError{Route: "relay", Cause: err}
	}
	if outer.StatusCode < http.StatusOK || outer.StatusCode >= http.StatusMultipleChoices {
		defer outer.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(outer.Body, maximumRuntimeErrorBytes))
		return nil, &RuntimeConnectionError{Route: "relay", Status: outer.StatusCode}
	}
	reader := bufio.NewReader(outer.Body)
	line, err := readBoundedLine(reader, maximumRelayLineBytes)
	if err != nil {
		outer.Body.Close()
		return nil, &RuntimeConnectionError{Route: "relay", Cause: err}
	}
	var first relayHTTPStreamFrame
	if json.Unmarshal([]byte(line), &first) != nil || first.Frame != "start" || first.Data == nil || first.Data.Payload == "" {
		outer.Body.Close()
		return nil, errors.New("Relay HTTP stream did not start with response metadata")
	}
	sealedHead, err := base64.StdEncoding.DecodeString(first.Data.Payload)
	if err != nil {
		outer.Body.Close()
		return nil, errors.New("Relay returned invalid response metadata encoding")
	}
	headBytes, err := openRelayFrame(relayKey(connection.Access.Token), "node-http-start", 0, sealedHead)
	if err != nil {
		outer.Body.Close()
		return nil, err
	}
	var head relayHTTPResponseHead
	if json.Unmarshal(headBytes, &head) != nil || head.Status < 100 || head.Status > 599 {
		outer.Body.Close()
		return nil, errors.New("Relay Runtime response status is invalid")
	}
	contentType := ""
	if head.ContentType != nil {
		contentType = *head.ContentType
	}
	return &runtimeHTTPResponse{
		StatusCode: head.Status, ContentType: contentType, Route: "relay",
		Body: &relayResponseBody{
			outer: outer.Body, reader: reader, key: relayKey(connection.Access.Token),
		},
	}, nil
}

func requireRuntimeSuccess(response *runtimeHTTPResponse) error {
	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, maximumRuntimeErrorBytes+1))
	return &RuntimeHTTPError{
		Route: response.Route, Status: response.StatusCode,
		Detail: strings.TrimSpace(string(body[:min(len(body), maximumRuntimeErrorBytes)])),
	}
}

func validateRuntimeRequest(method, requestPath string) error {
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodPut && method != http.MethodDelete {
		return errors.New("Runtime HTTP method is not allowed")
	}
	parsed, err := url.ParseRequestURI(requestPath)
	if err != nil || !strings.HasPrefix(parsed.Path, "/domainry/v1/") || strings.HasPrefix(parsed.Path, "//") || parsed.Fragment != "" {
		return errors.New("Runtime request path is outside the versioned Domainry API")
	}
	return nil
}

func runtimeURL(base, requestPath string) (string, error) {
	endpoint, err := parseServiceEndpoint(base)
	if err != nil {
		return "", err
	}
	requested, err := url.ParseRequestURI(requestPath)
	if err != nil {
		return "", err
	}
	endpoint.Path = path.Join(strings.TrimSuffix(endpoint.Path, "/"), requested.Path)
	endpoint.RawQuery = requested.RawQuery
	return endpoint.String(), nil
}

func relayProxyURL(connection workspaceConnection) (string, error) {
	if connection.Relay == nil {
		return "", errors.New("Workspace Runtime Relay access is unavailable")
	}
	endpoint, err := parseServiceEndpoint(connection.Relay.Endpoint)
	if err != nil {
		return "", err
	}
	endpoint.Path = path.Join(strings.TrimSuffix(endpoint.Path, "/"), "v1/proxy",
		connection.WorkspaceID, connection.NodeID, connection.RuntimeID)
	query := endpoint.Query()
	query.Set("ticket", connection.Relay.Ticket)
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

func readBoundedLine(reader *bufio.Reader, maximum int) (string, error) {
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > maximum {
			return "", errors.New("stream line is too large")
		}
		line = append(line, fragment...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return "", io.EOF
		}
		return string(line), err
	}
}

type relayHTTPRequest struct {
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	ContentType *string `json:"contentType"`
	Body        *string `json:"body"`
}

type relayHTTPResponseHead struct {
	Status      int     `json:"status"`
	ContentType *string `json:"contentType"`
}

type relayHTTPStreamFrame struct {
	Frame string                    `json:"frame"`
	Data  *relayHTTPStreamFrameData `json:"data,omitempty"`
}

type relayHTTPStreamFrameData struct {
	Payload  string `json:"payload,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type relayResponseBody struct {
	outer    io.ReadCloser
	reader   *bufio.Reader
	key      []byte
	sequence uint64
	pending  []byte
	done     bool
}

func (body *relayResponseBody) Read(target []byte) (int, error) {
	for len(body.pending) == 0 && !body.done {
		line, err := readBoundedLine(body.reader, maximumRelayLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, errors.New("Relay HTTP stream closed before the end frame")
			}
			return 0, err
		}
		if line == "" {
			continue
		}
		var frame relayHTTPStreamFrame
		if json.Unmarshal([]byte(line), &frame) != nil {
			return 0, errors.New("Relay returned an invalid HTTP stream frame")
		}
		switch frame.Frame {
		case "chunk":
			if frame.Data == nil || frame.Data.Sequence != body.sequence {
				return 0, errors.New("Relay HTTP stream sequence is invalid")
			}
			sealed, err := base64.StdEncoding.DecodeString(frame.Data.Payload)
			if err != nil {
				return 0, errors.New("Relay returned an invalid HTTP chunk encoding")
			}
			body.pending, err = openRelayFrame(body.key, "node-http-chunk", body.sequence, sealed)
			if err != nil {
				return 0, err
			}
			body.sequence++
		case "end":
			body.done = true
		case "error":
			if frame.Data == nil {
				return 0, errors.New("Relay Runtime request failed")
			}
			return 0, fmt.Errorf("Relay Runtime request failed: %s", frame.Data.Reason)
		default:
			return 0, errors.New("Relay returned an unexpected HTTP stream frame")
		}
	}
	if len(body.pending) != 0 {
		copied := copy(target, body.pending)
		body.pending = body.pending[copied:]
		return copied, nil
	}
	return 0, io.EOF
}

func (body *relayResponseBody) Close() error {
	body.done = true
	return body.outer.Close()
}

type RuntimeConnectionError struct {
	Route  string
	Status int
	Cause  error
}

func (failure *RuntimeConnectionError) Error() string {
	if failure.Status != 0 {
		return fmt.Sprintf("connect Workspace Runtime through %s route failed with HTTP status %d", failure.Route, failure.Status)
	}
	return fmt.Sprintf("connect Workspace Runtime through %s route failed", failure.Route)
}

func (failure *RuntimeConnectionError) Unwrap() error {
	return failure.Cause
}

type RuntimeHTTPError struct {
	Route  string
	Status int
	Detail string
}

func (failure *RuntimeHTTPError) Error() string {
	if failure.Detail != "" {
		return fmt.Sprintf("Workspace Runtime request through %s route failed with HTTP status %d: %s", failure.Route, failure.Status, failure.Detail)
	}
	return fmt.Sprintf("Workspace Runtime request through %s route failed with HTTP status %d", failure.Route, failure.Status)
}

func (failure *RuntimeHTTPError) Retryable() bool {
	return failure.Status == http.StatusRequestTimeout || failure.Status == http.StatusConflict ||
		failure.Status == http.StatusLocked || failure.Status == http.StatusTooEarly ||
		failure.Status == http.StatusTooManyRequests || failure.Status >= http.StatusInternalServerError
}

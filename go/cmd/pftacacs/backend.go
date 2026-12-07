package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/inverse-inc/packetfence/go/jsonrpc2"
)

// Statuses returned by the backend
const (
	StatusPass        = "pass"
	StatusFail        = "fail"
	StatusOTPRequired = "otp_required"
)

// LoginRequest is an authentication attempt on a device.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// OTP is the verification code typed by the user when the backend asked for it
	OTP string `json:"otp,omitempty"`
	// Interactive tells the backend the user can be prompted for a code
	Interactive bool   `json:"interactive"`
	SwitchID    string `json:"switch_id"`
	SwitchIP    string `json:"switch_ip"`
	RemAddr     string `json:"rem_addr"`
	Port        string `json:"port"`
}

// Result is the backend answer to a login or to a profile lookup.
type Result struct {
	Status  string `json:"status"`
	Profile string `json:"profile"`
	// Message can be shown to the user
	Message string `json:"message"`
	// Prompt is shown when a verification code is required
	Prompt string `json:"prompt"`
	// Reason is kept for the audit log, it is never sent to the device
	Reason string `json:"reason"`
}

// Backend authenticates the users and finds their profile. An error means the
// backend couldn't answer, which is reported to the device as an error rather
// than as a failure so it can use its fallback method.
type Backend interface {
	Login(ctx context.Context, req *LoginRequest) (*Result, error)
	// Lookup finds the profile of a user without authenticating it. It is
	// used to authorize users this server didn't authenticate recently.
	Lookup(ctx context.Context, username, switchID string) (*Result, error)
}

// apiBackend calls the pf::api methods through the JSON-RPC AAA endpoint.
type apiBackend struct {
	url      string
	username string
	password string
	client   *http.Client
	id       atomic.Uint64
}

// newAPIBackend creates the backend from the webservices configuration.
func newAPIBackend(ctx context.Context) *apiBackend {
	c := jsonrpc2.NewAAAClientFromConfig(ctx)
	b := &apiBackend{
		url: fmt.Sprintf("%s://%s", c.Proto, net.JoinHostPort(c.Host, c.Port)),
		client: &http.Client{
			// A login can wait for the user to approve a push notification
			Timeout: 90 * time.Second,
			Transport: &http.Transport{
				// The AAA endpoint is local and uses the self-signed
				// certificate of the server, like the other AAA clients.
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				TLSHandshakeTimeout: 5 * time.Second,
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 100,
				IdleConnTimeout:     2 * time.Minute,
				DisableCompression:  true,
			},
		},
	}
	if c.Proto == "https" {
		b.username, b.password = c.Username, c.Password
	}
	return b
}

func (b *apiBackend) call(ctx context.Context, method string, params interface{}) (*Result, error) {
	payload, err := json.Marshal(jsonrpc2.JsonRPC2Request{Method: method, JsonRPC: "2.0", Params: params, Id: uint(b.id.Add(1))})
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json-rpc")
	r.Header.Set("Request", method)
	if b.username != "" {
		r.SetBasicAuth(b.username, b.password)
	}
	resp, err := b.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Result json.RawMessage         `json:"result"`
		Error  *jsonrpc2.JsonRPC2Error `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("%s: invalid answer (HTTP %d): %w", method, resp.StatusCode, err)
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("%s: %w", method, envelope.Error)
	}
	return decodeResult(method, envelope.Result)
}

// decodeResult accepts the result as an object or as the single element list
// the Perl JSON-RPC server produces.
func decodeResult(method string, raw json.RawMessage) (*Result, error) {
	res := &Result{}
	if err := json.Unmarshal(raw, res); err != nil {
		var list []Result
		if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
			return nil, fmt.Errorf("%s: unexpected result %.200s", method, raw)
		}
		*res = list[0]
	}
	switch res.Status {
	case StatusPass, StatusFail, StatusOTPRequired:
		return res, nil
	case "":
		return nil, fmt.Errorf("%s: the answer has no status", method)
	}
	if res.Reason != "" {
		return nil, errors.New(res.Reason)
	}
	return nil, fmt.Errorf("%s: backend status %q", method, res.Status)
}

func (b *apiBackend) Login(ctx context.Context, req *LoginRequest) (*Result, error) {
	return b.call(ctx, "tacacs_login", req)
}

func (b *apiBackend) Lookup(ctx context.Context, username, switchID string) (*Result, error) {
	return b.call(ctx, "tacacs_authorize", map[string]string{"username": username, "switch_id": switchID})
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package artex is a small, dependency-free client for the subset of the ARTEX
// HTTP API that the guardIAn bridge consumes: login, companies + scope, task
// creation/control, findings, egress and the Markdown report.
//
// It never follows redirects (so the Bearer token is never replayed to another
// host), caps every response body, and returns typed errors with the HTTP
// status so the caller can react (e.g. 409 on company name conflict).
package artex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxBody = 16 << 20 // 16 MiB: the JSON findings export can be large

// Client talks to one ARTEX instance.
type Client struct {
	base  *url.URL
	Token string
	HTTP  *http.Client
}

// APIError is a non-2xx answer from ARTEX.
type APIError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("artex %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Message)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// New builds a client for baseURL (http or https, no path/query besides an
// optional prefix). token may be empty and set later by Login.
func New(baseURL, token string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil {
		return nil, fmt.Errorf("ARTEX_URL invalida: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("ARTEX_URL precisa ser http(s)://, recebido %q", baseURL)
	}
	if u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("ARTEX_URL invalida: %q", baseURL)
	}
	return &Client{
		base:  u,
		Token: strings.TrimSpace(token),
		HTTP: &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	raw, _, err := c.raw(ctx, method, path, q, in)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("artex %s %s: resposta JSON invalida: %w", method, path, err)
	}
	return nil
}

func (c *Client) raw(ctx context.Context, method, path string, q url.Values, in any) ([]byte, string, error) {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	if q != nil {
		u.RawQuery = q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, "", err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("artex %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxBody {
		return nil, "", fmt.Errorf("artex %s %s: resposta maior que %d bytes", method, path, maxBody)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(b))
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		if len(msg) > 500 {
			msg = msg[:500] + "…"
		}
		return nil, "", &APIError{Method: method, Path: path, Status: resp.StatusCode, Message: msg}
	}
	return b, resp.Header.Get("Content-Type"), nil
}

// Health calls GET /api/health (no auth).
func (c *Client) Health(ctx context.Context) error {
	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/health", nil, nil, &out); err != nil {
		return err
	}
	if !out.OK {
		return errors.New("artex /api/health respondeu ok=false")
	}
	return nil
}

// Login exchanges console credentials for a session Bearer token
// (POST /api/auth/login) and stores it on the client.
func (c *Client) Login(ctx context.Context, username, password string) error {
	var out struct {
		Token string `json:"token"`
	}
	in := map[string]string{"username": username, "password": password}
	if err := c.do(ctx, http.MethodPost, "/api/auth/login", nil, in, &out); err != nil {
		return err
	}
	if out.Token == "" {
		return errors.New("artex login: token vazio")
	}
	c.Token = out.Token
	return nil
}

// ScopeInput mirrors db.ScopeInput: kind is domain | ip | cidr (icp/keyword
// exist in ARTEX but the bridge never sends them).
type ScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

// ScopeResult is the answer of the company scope mutations.
type ScopeResult struct {
	ID       int64    `json:"id,omitempty"`
	Added    int      `json:"added"`
	Skipped  int      `json:"skipped"`
	Invalid  int      `json:"invalid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Company is the subset of db.Company the bridge reads.
type Company struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// ListCompanies calls GET /api/companies.
func (c *Client) ListCompanies(ctx context.Context) ([]Company, error) {
	var out []Company
	return out, c.do(ctx, http.MethodGet, "/api/companies", nil, nil, &out)
}

// CreateCompany calls POST /api/companies with the scope rules. The operator
// API marks those rules as operator-approved, so they feed the task egress
// allow-list. A name conflict returns an APIError with status 409.
func (c *Client) CreateCompany(ctx context.Context, name string, scope []ScopeInput) (ScopeResult, error) {
	var out struct {
		ID      int64    `json:"id"`
		Added   int      `json:"scope_added"`
		Skipped int      `json:"scope_skipped"`
		Invalid int      `json:"scope_invalid"`
		Errors  []string `json:"scope_errors"`
	}
	in := map[string]any{"name": name, "scope": scope}
	err := c.do(ctx, http.MethodPost, "/api/companies", nil, in, &out)
	return ScopeResult{ID: out.ID, Added: out.Added, Skipped: out.Skipped, Invalid: out.Invalid, Errors: out.Errors}, err
}

// ReplaceCompanyScope calls POST /api/companies/{id}/scope with reset=true so
// the company scope becomes exactly the given rules (nothing left over from an
// earlier authorization).
func (c *Client) ReplaceCompanyScope(ctx context.Context, id int64, scope []ScopeInput, reason string) (ScopeResult, error) {
	var out ScopeResult
	in := map[string]any{"scope": scope, "reason": reason, "reset": true}
	err := c.do(ctx, http.MethodPost, "/api/companies/"+strconv.FormatInt(id, 10)+"/scope", nil, in, &out)
	return out, err
}

// CreateTaskRequest is the subset of server.createTaskReq the bridge sends.
type CreateTaskRequest struct {
	Name            string  `json:"name,omitempty"`
	Description     string  `json:"description"`
	Goal            string  `json:"goal"`
	CompanyIDs      []int64 `json:"company_ids"`
	TimeoutSeconds  int     `json:"timeout_seconds"`
	TargetGate      *bool   `json:"target_gate"`
	Turbo           *bool   `json:"turbo"`
	TaskMode        string  `json:"task_mode,omitempty"`
	CoverageProfile string  `json:"coverage_profile,omitempty"`
	LLMProfileID    *int64  `json:"llm_profile_id,omitempty"`
}

// Task is the subset of server.TaskDTO the bridge reads.
type Task struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Status      string  `json:"status"` // created | running | paused | done | failed
	Paused      bool    `json:"paused"`
	CreatedAt   string  `json:"created_at"`
	CompletedAt string  `json:"completed_at"`
	CompanyIDs  []int64 `json:"company_ids"`
	TargetGate  bool    `json:"target_gate"`
	Turbo       bool    `json:"turbo"`
	Findings    struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
	} `json:"findings"`
}

// Finished reports whether the task reached a terminal state.
func (t Task) Finished() bool { return t.Status == "done" || t.Status == "failed" }

// CreateTask calls POST /api/tasks.
func (c *Client) CreateTask(ctx context.Context, req CreateTaskRequest) (Task, error) {
	var out Task
	return out, c.do(ctx, http.MethodPost, "/api/tasks", nil, req, &out)
}

// GetTask calls GET /api/tasks/{id}.
func (c *Client) GetTask(ctx context.Context, id string) (Task, error) {
	var out Task
	return out, c.do(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id), nil, nil, &out)
}

// PauseTask calls POST /api/tasks/{id}/control {"action":"pause"}.
func (c *Client) PauseTask(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/control", nil, map[string]string{"action": "pause"}, nil)
}

// Egress is the subset of GET /api/tasks/{id}/egress the bridge checks.
type Egress struct {
	SandboxMode    string   `json:"sandbox_mode"`
	Domains        []string `json:"domains"`
	CIDRs          []string `json:"cidrs"`
	AllowRuleCount int      `json:"allow_rule_count"`
	ScopeError     string   `json:"scope_error"`
}

// TaskEgress calls GET /api/tasks/{id}/egress.
func (c *Client) TaskEgress(ctx context.Context, id string) (Egress, error) {
	var out Egress
	return out, c.do(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id)+"/egress", nil, nil, &out)
}

// Asset is server.FindingAssetDTO.
type Asset struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// Finding is the subset of server.FindingDTO the translator uses.
type Finding struct {
	ID                  string  `json:"id"`
	FindingID           string  `json:"finding_id,omitempty"`
	VulnClass           string  `json:"vulnclass"`
	Name                string  `json:"name"`
	Severity            string  `json:"severity"` // critical | high | medium | low
	Status              string  `json:"status"`
	Summary             string  `json:"summary"`
	Evidence            string  `json:"evidence"`
	Report              string  `json:"report,omitempty"`
	PoELevel            int     `json:"poe_level"`
	VerificationStatus  string  `json:"verification_status"`
	VerificationNote    string  `json:"verification_note"`
	Counterevidence     string  `json:"counterevidence,omitempty"`
	ConfidenceRationale string  `json:"confidence_rationale,omitempty"`
	TrafficCount        int     `json:"traffic_count"`
	TaskID              string  `json:"task_id,omitempty"`
	Inherited           bool    `json:"inherited,omitempty"`
	Assets              []Asset `json:"assets,omitempty"`
	TS                  string  `json:"ts"`
}

// ListTaskFindings calls GET /api/exploration/findings?task={id}. ARTEX
// answers a bare array for the task view; a paginated {items} envelope is
// accepted too for forward compatibility.
func (c *Client) ListTaskFindings(ctx context.Context, taskID string) ([]Finding, error) {
	raw, _, err := c.raw(ctx, http.MethodGet, "/api/exploration/findings", url.Values{"task": {taskID}}, nil)
	if err != nil {
		return nil, err
	}
	var arr []Finding
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var env struct {
		Items []Finding `json:"items"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("artex findings: formato inesperado: %w", err)
	}
	return env.Items, nil
}

// GetFinding calls GET /api/exploration/findings/{id} (findings-table id),
// which also returns the detailed Markdown report of the finding.
func (c *Client) GetFinding(ctx context.Context, findingID, contextTask string) (Finding, error) {
	var out Finding
	var q url.Values
	if contextTask != "" {
		q = url.Values{"context_task": {contextTask}}
	}
	return out, c.do(ctx, http.MethodGet, "/api/exploration/findings/"+url.PathEscape(findingID), q, nil, &out)
}

// TaskReport calls GET /api/report?task={id} and returns the Markdown body.
func (c *Client) TaskReport(ctx context.Context, taskID string) (string, error) {
	raw, _, err := c.raw(ctx, http.MethodGet, "/api/report", url.Values{"task": {taskID}}, nil)
	return string(raw), err
}

package onepassword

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

const (
	defaultUserAgent   = "1password2otel/dev"
	maxEventsBodyBytes = 16 << 20 // 16 MiB per page of up to 1,000 events
	maxPageSizeLimit   = 1000
)

var (
	// ErrInvalidQuery indicates conflicting or out-of-range query parameters.
	ErrInvalidQuery = errors.New("onepassword: invalid audit-events query")
)

// APIError captures a non-200 HTTP response from the Events API v3 endpoint.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	EmptyBody  bool
	RetryAfter time.Duration
	RateLimit  RateLimit
}

// Error implements error without exposing tokens or raw payloads.
func (e *APIError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("onepassword events api: HTTP %d (%s: %s)", e.StatusCode, e.Code, e.Message)
	}
	if e.Code != "" {
		return fmt.Sprintf("onepassword events api: HTTP %d (%s)", e.StatusCode, e.Code)
	}
	if e.EmptyBody {
		return fmt.Sprintf("onepassword events api: HTTP %d (empty body)", e.StatusCode)
	}
	return fmt.Sprintf("onepassword events api: HTTP %d", e.StatusCode)
}

// RateLimit holds parsed RateLimit-* headers when present on a response.
type RateLimit struct {
	Present   bool
	Limit     int
	Remaining int
	Reset     time.Time
}

// ListAuditEventsRequest specifies parameters for GET /v3/accounts/{account}/audit-events.
type ListAuditEventsRequest struct {
	MaxPageSize int
	PageToken   string
	StartTime   *time.Time
	EndTime     *time.Time
}

// ListAuditEventsResponse holds one page of raw Events API v3 records and response metadata.
type ListAuditEventsResponse struct {
	Results             []json.RawMessage
	NextPageToken       string
	RateLimit           RateLimit
	ServerTime          time.Time
	ExpiredTokenRetried bool
}

// Client calls the 1Password Events API v3 using a TokenManager.
type Client struct {
	baseURL    string
	accountID  string
	userAgent  string
	httpClient *http.Client
	tokens     *TokenManager
	onRequest  func(statusClass string, rl RateLimit)
}

// ClientConfig configures a read-only Events API v3 Client.
type ClientConfig struct {
	BaseURL    string
	AccountID  string
	UserAgent  string
	HTTPClient *http.Client
	Tokens     *TokenManager
	// OnRequest, when set, is notified for each Events API HTTP request.
	// Recovered expired-token retries report "expired_token_retry" followed by "2xx".
	OnRequest func(statusClass string, rl RateLimit)
}

// NewClient validates cfg and returns an Events API v3 Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL, err := ValidateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	accountID, err := ValidateAccountID(cfg.AccountID)
	if err != nil {
		return nil, err
	}
	if cfg.Tokens == nil {
		return nil, errors.New("onepassword: token manager is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	hc = withoutRedirects(hc)
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}
	return &Client{
		baseURL:    baseURL,
		accountID:  accountID,
		userAgent:  ua,
		httpClient: hc,
		tokens:     cfg.Tokens,
		onRequest:  cfg.OnRequest,
	}, nil
}

// ListAuditEvents retrieves a single page of audit events. If the upstream API
// rejects an expired access token with 401 or an empty-body 403, the client
// refreshes the token and retries once.
func (c *Client) ListAuditEvents(ctx context.Context, req ListAuditEventsRequest) (ListAuditEventsResponse, error) {
	endpoint, err := c.buildListURL(req)
	if err != nil {
		return ListAuditEventsResponse{}, err
	}

	token, _, err := c.tokens.Token(ctx)
	if err != nil {
		return ListAuditEventsResponse{}, err
	}

	resp, err := c.doListRequest(ctx, endpoint, token)
	if err == nil {
		c.notifyRequest("2xx", resp.RateLimit)
		return resp, nil
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) && shouldRetryWithFreshToken(apiErr) {
		freshToken, _, refreshErr := c.tokens.Refresh(ctx, token)
		if refreshErr != nil {
			c.notifyRequest(statusClassForCode(apiErr.StatusCode), apiErr.RateLimit)
			return ListAuditEventsResponse{}, refreshErr
		}
		retryResp, retryErr := c.doListRequest(ctx, endpoint, freshToken)
		if retryErr != nil {
			c.notifyRequest(statusClassForError(retryErr), rateLimitFromError(retryErr))
			return ListAuditEventsResponse{}, retryErr
		}
		// Recovered expired-token retry: report expired_token_retry instead of 401/403
		// so AuthFailure alerts never false-fire on routine 15-minute token expiry.
		c.notifyRequest("expired_token_retry", apiErr.RateLimit)
		c.notifyRequest("2xx", retryResp.RateLimit)
		retryResp.ExpiredTokenRetried = true
		return retryResp, nil
	}

	c.notifyRequest(statusClassForError(err), rateLimitFromError(err))
	return ListAuditEventsResponse{}, err
}

func (c *Client) notifyRequest(statusClass string, rl RateLimit) {
	if c.onRequest != nil {
		c.onRequest(statusClass, rl)
	}
}

func statusClassForError(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return statusClassForCode(apiErr.StatusCode)
	}
	return "network"
}

func rateLimitFromError(err error) RateLimit {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.RateLimit
	}
	return RateLimit{}
}

func shouldRetryWithFreshToken(err *APIError) bool {
	if err == nil {
		return false
	}
	if err.StatusCode == http.StatusUnauthorized {
		return true
	}
	// Documented 1Password v3 quirk: an expired access token may return
	// 403 Forbidden with an empty body. Non-empty JSON permission_denied or
	// HTML/WAF 403 responses must not trigger a token refresh.
	return err.StatusCode == http.StatusForbidden && err.EmptyBody
}

func (c *Client) buildListURL(req ListAuditEventsRequest) (string, error) {
	if req.MaxPageSize < 0 || req.MaxPageSize > maxPageSizeLimit {
		return "", fmt.Errorf("%w: max_page_size must be in 0..%d, got %d", ErrInvalidQuery, maxPageSizeLimit, req.MaxPageSize)
	}
	pageToken := strings.TrimSpace(req.PageToken)
	if pageToken != "" && (req.StartTime != nil || req.EndTime != nil) {
		return "", fmt.Errorf("%w: start_time and end_time must be omitted when page_token is set", ErrInvalidQuery)
	}
	if req.StartTime != nil && req.EndTime != nil && !req.StartTime.Before(*req.EndTime) {
		return "", fmt.Errorf("%w: start_time must be earlier than end_time", ErrInvalidQuery)
	}

	q := url.Values{}
	if req.MaxPageSize > 0 {
		q.Set("max_page_size", strconv.Itoa(req.MaxPageSize))
	}
	if pageToken != "" {
		q.Set("page_token", pageToken)
	}
	if req.StartTime != nil {
		q.Set("start_time", req.StartTime.UTC().Format(time.RFC3339Nano))
	}
	if req.EndTime != nil {
		q.Set("end_time", req.EndTime.UTC().Format(time.RFC3339Nano))
	}

	u := fmt.Sprintf("%s/v3/accounts/%s/audit-events", c.baseURL, url.PathEscape(c.accountID))
	if encoded := q.Encode(); encoded != "" {
		u += "?" + encoded
	}
	return u, nil
}

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type rawListResponse struct {
	Results       []json.RawMessage `json:"results"`
	NextPageToken string            `json:"next_page_token"`
}

func (c *Client) doListRequest(ctx context.Context, endpoint, accessToken string) (ListAuditEventsResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ListAuditEventsResponse{}, fmt.Errorf("onepassword: build request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+accessToken)
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ListAuditEventsResponse{}, fmt.Errorf("onepassword: request audit events: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rl := parseRateLimitHeaders(resp.Header)
	serverTime, _ := http.ParseTime(resp.Header.Get("Date"))

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEventsBodyBytes+1))
	if err != nil {
		return ListAuditEventsResponse{}, fmt.Errorf("onepassword: read audit events response: %w", err)
	}
	if len(body) > maxEventsBodyBytes {
		return ListAuditEventsResponse{}, fmt.Errorf("onepassword: response exceeded %d bytes", maxEventsBodyBytes)
	}

	if resp.StatusCode != http.StatusOK {
		trimmed := bytes.TrimSpace(body)
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			EmptyBody:  len(trimmed) == 0,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			RateLimit:  rl,
		}
		if len(trimmed) > 0 {
			var eb apiErrorBody
			if json.Unmarshal(trimmed, &eb) == nil {
				apiErr.Code = strings.TrimSpace(eb.Code)
				apiErr.Message = strings.TrimSpace(eb.Message)
			}
		}
		return ListAuditEventsResponse{}, apiErr
	}

	var parsed rawListResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ListAuditEventsResponse{}, fmt.Errorf("onepassword: decode audit events response: %w", err)
	}

	return ListAuditEventsResponse{
		Results:       parsed.Results,
		NextPageToken: strings.TrimSpace(parsed.NextPageToken),
		RateLimit:     rl,
		ServerTime:    serverTime.UTC(),
	}, nil
}

func parseRateLimitHeaders(h http.Header) RateLimit {
	limitStr := strings.TrimSpace(h.Get("RateLimit-Limit"))
	remStr := strings.TrimSpace(h.Get("RateLimit-Remaining"))
	resetStr := strings.TrimSpace(h.Get("RateLimit-Reset"))
	if limitStr == "" && remStr == "" && resetStr == "" {
		return RateLimit{}
	}
	rl := RateLimit{Present: true}
	if v, err := strconv.Atoi(limitStr); err == nil {
		rl.Limit = v
	}
	if v, err := strconv.Atoi(remStr); err == nil {
		rl.Remaining = v
	}
	if v, err := strconv.ParseInt(resetStr, 10, 64); err == nil && v > 0 {
		rl.Reset = time.Unix(v, 0).UTC()
	}
	return rl
}

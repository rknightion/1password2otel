package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// RequiredScope is the single read-only OAuth scope required by Events API v3.
	RequiredScope = "audit-events.view"

	defaultRefreshMargin = 90 * time.Second
	maxOAuthBodyBytes    = 1 << 20           // 1 MiB
	oauthEndpointPath    = "/v1/oauth/token" //nolint:gosec // URL path constant, not a credential.
)

// OAuthError represents a failed call to the 1Password OAuth API.
type OAuthError struct {
	StatusCode  int
	Code        string
	Description string
	RetryAfter  time.Duration
}

// Error implements error without exposing credentials.
func (e *OAuthError) Error() string {
	if e.Code != "" && e.Description != "" {
		return fmt.Sprintf("onepassword oauth: HTTP %d (%s: %s)", e.StatusCode, e.Code, e.Description)
	}
	if e.Code != "" {
		return fmt.Sprintf("onepassword oauth: HTTP %d (%s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("onepassword oauth: HTTP %d", e.StatusCode)
}

// TokenInfo describes an active OAuth access token without exposing its secret value.
type TokenInfo struct {
	TokenType string
	Scope     string
	ExpiresAt time.Time
}

// HasScope reports whether the space-separated scope string includes want.
func (t TokenInfo) HasScope(want string) bool {
	for field := range strings.FieldsSeq(t.Scope) {
		if field == want {
			return true
		}
	}
	return false
}

// TokenManager obtains and caches short-lived OAuth 2.0 client-credentials
// access tokens in memory.
type TokenManager struct {
	baseURL       string
	clientID      string
	clientSecret  string
	userAgent     string
	httpClient    *http.Client
	clock         func() time.Time
	refreshMargin time.Duration
	onRefresh     func(result, statusClass string)

	mu          sync.Mutex
	cachedToken string
	cachedInfo  TokenInfo
}

// TokenManagerConfig configures a TokenManager.
type TokenManagerConfig struct {
	BaseURL       string
	ClientID      string
	ClientSecret  string
	UserAgent     string
	HTTPClient    *http.Client
	Clock         func() time.Time
	RefreshMargin time.Duration
	// OnRefresh, when set, is notified after each OAuth token endpoint request.
	// result is one of "ok", "invalid_client", "rate_limited", or "error".
	// statusClass is one of "2xx", "400", "401", "403", "429", "5xx", or "network".
	OnRefresh func(result, statusClass string)
}

// withoutRedirects returns a copy of hc that hands 3xx responses back to the
// caller, so credentials are only ever sent to the configured URL.
func withoutRedirects(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// NewTokenManager validates cfg and builds a TokenManager.
func NewTokenManager(cfg TokenManagerConfig) (*TokenManager, error) {
	baseURL, err := ValidateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errors.New("onepassword oauth: client_id must not be empty")
	}
	clientSecret := strings.TrimSpace(cfg.ClientSecret)
	if clientSecret == "" {
		return nil, errors.New("onepassword oauth: client_secret must not be empty")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	hc = withoutRedirects(hc)
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	margin := cfg.RefreshMargin
	if margin <= 0 {
		margin = defaultRefreshMargin
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}
	return &TokenManager{
		baseURL:       baseURL,
		clientID:      clientID,
		clientSecret:  clientSecret,
		userAgent:     ua,
		httpClient:    hc,
		clock:         clk,
		refreshMargin: margin,
		onRefresh:     cfg.OnRefresh,
	}, nil
}

// Token returns a valid cached access token, or exchanges client credentials
// for a fresh one when absent or within RefreshMargin of expiry.
func (m *TokenManager) Token(ctx context.Context) (string, TokenInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.clock()
	if m.cachedToken != "" && now.Add(m.refreshMargin).Before(m.cachedInfo.ExpiresAt) {
		return m.cachedToken, m.cachedInfo, nil
	}
	return m.fetchLocked(ctx)
}

// Refresh forces a fresh token exchange if the caller's token matches the
// currently cached token (preventing duplicate refreshes under concurrency).
func (m *TokenManager) Refresh(ctx context.Context, staleToken string) (string, TokenInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cachedToken != "" && staleToken != "" && m.cachedToken != staleToken {
		now := m.clock()
		if now.Add(m.refreshMargin).Before(m.cachedInfo.ExpiresAt) {
			return m.cachedToken, m.cachedInfo, nil
		}
	}
	m.cachedToken = ""
	m.cachedInfo = TokenInfo{}
	return m.fetchLocked(ctx)
}

type oauthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (m *TokenManager) fetchLocked(ctx context.Context) (string, TokenInfo, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.baseURL+oauthEndpointPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: build request: %w", err)
	}
	req.SetBasicAuth(m.clientID, m.clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", m.userAgent)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		m.notifyRefresh("error", "network")
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: request token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthBodyBytes+1))
	if err != nil {
		m.notifyRefresh("error", "network")
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: read response: %w", err)
	}
	if len(body) > maxOAuthBodyBytes {
		m.notifyRefresh("error", statusClassForCode(resp.StatusCode))
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: response exceeded %d bytes", maxOAuthBodyBytes)
	}

	if resp.StatusCode != http.StatusOK {
		var oe oauthErrorResponse
		_ = json.Unmarshal(body, &oe)
		code := strings.TrimSpace(oe.Error)
		m.notifyRefresh(classifyOAuthRefreshError(resp.StatusCode, code), statusClassForCode(resp.StatusCode))
		return "", TokenInfo{}, &OAuthError{
			StatusCode:  resp.StatusCode,
			Code:        code,
			Description: strings.TrimSpace(oe.ErrorDescription),
			RetryAfter:  parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}

	var tr oauthTokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		m.notifyRefresh("error", "2xx")
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: decode token response: %w", err)
	}
	if strings.TrimSpace(tr.AccessToken) == "" {
		m.notifyRefresh("error", "2xx")
		return "", TokenInfo{}, errors.New("onepassword oauth: token response missing access_token")
	}
	if tr.ExpiresIn <= 0 {
		m.notifyRefresh("error", "2xx")
		return "", TokenInfo{}, fmt.Errorf("onepassword oauth: invalid expires_in %d", tr.ExpiresIn)
	}

	info := TokenInfo{
		TokenType: strings.TrimSpace(tr.TokenType),
		Scope:     strings.TrimSpace(tr.Scope),
		ExpiresAt: m.clock().Add(time.Duration(tr.ExpiresIn) * time.Second),
	}
	m.cachedToken = tr.AccessToken
	m.cachedInfo = info
	m.notifyRefresh("ok", "2xx")
	return m.cachedToken, info, nil
}

func (m *TokenManager) notifyRefresh(result, statusClass string) {
	if m.onRefresh != nil {
		m.onRefresh(result, statusClass)
	}
}

func classifyOAuthRefreshError(statusCode int, code string) string {
	switch {
	case statusCode == http.StatusTooManyRequests || code == "slow_down":
		return "rate_limited"
	case statusCode == http.StatusUnauthorized || code == "invalid_client" || code == "unauthorized_client":
		return "invalid_client"
	default:
		return "error"
	}
}

func statusClassForCode(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code == http.StatusBadRequest:
		return "400"
	case code == http.StatusUnauthorized:
		return "401"
	case code == http.StatusForbidden:
		return "403"
	case code == http.StatusTooManyRequests:
		return "429"
	case code >= 500:
		return "5xx"
	default:
		return "400"
	}
}

func parseRetryAfter(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	secs, err := strconv.Atoi(trimmed)
	if err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

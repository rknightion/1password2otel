package onepassword

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegionBaseURL(t *testing.T) {
	tests := []struct {
		region Region
		want   string
		ok     bool
	}{
		{RegionEU, "https://api.1password.eu", true},
		{RegionUS, "https://api.1password.com", true},
		{RegionCA, "https://api.1password.ca", true},
		{RegionEnt, "https://api.ent.1password.com", true},
		{Region("EU"), "https://api.1password.eu", true},
		{Region(""), "", false},
		{Region("uk"), "", false},
	}
	for _, tc := range tests {
		got, err := tc.region.BaseURL()
		if tc.ok {
			if err != nil || got != tc.want {
				t.Errorf("Region(%q).BaseURL() = (%q, %v), want (%q, nil)", tc.region, got, err, tc.want)
			}
		} else if !errors.Is(err, ErrInvalidRegion) {
			t.Errorf("Region(%q).BaseURL() err = %v, want ErrInvalidRegion", tc.region, err)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	valid := []string{
		"https://api.1password.eu",
		"https://api.1password.eu/",
		"http://127.0.0.1:18080",
		"http://localhost:8080/",
	}
	for _, raw := range valid {
		if _, err := ValidateBaseURL(raw); err != nil {
			t.Errorf("ValidateBaseURL(%q) unexpected error: %v", raw, err)
		}
	}

	invalid := []string{
		"",
		"http://api.1password.eu",
		"ftp://api.1password.eu",
		"https://actor@example.com",
		"https://api.1password.eu?foo=bar",
	}
	for _, raw := range invalid {
		if _, err := ValidateBaseURL(raw); !errors.Is(err, ErrInvalidBaseURL) {
			t.Errorf("ValidateBaseURL(%q) err = %v, want ErrInvalidBaseURL", raw, err)
		}
	}
}

func TestValidateAccountID(t *testing.T) {
	if got, err := ValidateAccountID(""); err != nil || got != "-" {
		t.Fatalf("empty accountID = (%q, %v), want ('-', nil)", got, err)
	}
	if got, err := ValidateAccountID("-"); err != nil || got != "-" {
		t.Fatalf("dash accountID = (%q, %v), want ('-', nil)", got, err)
	}
	validID := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if got, err := ValidateAccountID(validID); err != nil || got != validID {
		t.Fatalf("valid accountID = (%q, %v), want (%q, nil)", got, err, validID)
	}
	if _, err := ValidateAccountID("too-short"); !errors.Is(err, ErrInvalidAccountID) {
		t.Fatalf("invalid accountID err = %v, want ErrInvalidAccountID", err)
	}
}

func TestClientOAuthCachingAndEmpty403Retry(t *testing.T) {
	var tokenCalls atomic.Int32
	var eventCalls atomic.Int32
	expectedBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("test-client-id:test-client-secret"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			if r.Method != http.MethodPost {
				t.Errorf("oauth method = %s, want POST", r.Method)
			}
			if got := r.Header.Get("Authorization"); got != expectedBasic {
				t.Errorf("oauth auth header = %q, want %q", got, expectedBasic)
			}
			if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" {
				t.Errorf("unexpected form: %v", r.Form)
			}
			n := tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"access_token":"tok-first","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
			} else {
				_, _ = w.Write([]byte(`{"access_token":"tok-second","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
			}
		case "/v3/accounts/-/audit-events":
			c := eventCalls.Add(1)
			auth := r.Header.Get("Authorization")
			if c == 1 {
				if auth != "Bearer tok-first" {
					t.Errorf("first call auth = %q, want Bearer tok-first", auth)
				}
				// Simulate 1Password's documented empty-body 403 expired-token quirk.
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if auth != "Bearer tok-second" {
				t.Errorf("retry call auth = %q, want Bearer tok-second", auth)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Date", "Sat, 12 Dec 2026 19:00:00 GMT")
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "598")
			w.Header().Set("RateLimit-Reset", "1797102060")
			_, _ = w.Write([]byte(`{"results":[{"id":"EVT1","insert_time":"2026-12-12T18:59:59Z"}],"next_page_token":"page-2"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 12, 19, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(TokenManagerConfig{
		BaseURL:      srv.URL,
		ClientID:     "test-client-id",
		ClientSecret: "test-client-secret",
		HTTPClient:   srv.Client(),
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	client, err := NewClient(ClientConfig{
		BaseURL:    srv.URL,
		AccountID:  "-",
		HTTPClient: srv.Client(),
		Tokens:     tm,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	resp, err := client.ListAuditEvents(context.Background(), ListAuditEventsRequest{MaxPageSize: 10})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if !resp.ExpiredTokenRetried {
		t.Fatal("expected ExpiredTokenRetried=true after empty-body 403")
	}
	if len(resp.Results) != 1 || resp.NextPageToken != "page-2" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if !resp.RateLimit.Present || resp.RateLimit.Limit != 600 || resp.RateLimit.Remaining != 598 {
		t.Fatalf("unexpected rate limit: %+v", resp.RateLimit)
	}
	if resp.ServerTime.IsZero() {
		t.Fatal("expected parsed ServerTime from Date header")
	}
	if tokenCalls.Load() != 2 || eventCalls.Load() != 2 {
		t.Fatalf("calls token=%d event=%d, want 2/2", tokenCalls.Load(), eventCalls.Load())
	}
}

func TestClientNonRetryable403And429(t *testing.T) {
	tests := []struct {
		name           string
		status         int
		body           string
		retryAfter     string
		wantTokenCalls int32
		wantCode       string
		wantRetryAfter time.Duration
	}{
		{
			name:           "json permission_denied does not refresh token",
			status:         http.StatusForbidden,
			body:           `{"code":"permission_denied","message":"missing audit-events.view"}`,
			wantTokenCalls: 1,
			wantCode:       "permission_denied",
		},
		{
			name:           "html waf 403 does not refresh token",
			status:         http.StatusForbidden,
			body:           `<html><body>Blocked</body></html>`,
			wantTokenCalls: 1,
		},
		{
			name:           "429 parses Retry-After",
			status:         http.StatusTooManyRequests,
			body:           `{"code":"resource_exhausted","message":"rate limit"}`,
			retryAfter:     "42",
			wantTokenCalls: 1,
			wantCode:       "resource_exhausted",
			wantRetryAfter: 42 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tokenCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/oauth/token" {
					tokenCalls.Add(1)
					_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
					return
				}
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			tm, err := NewTokenManager(TokenManagerConfig{
				BaseURL:      srv.URL,
				ClientID:     "cid",
				ClientSecret: "csec",
				HTTPClient:   srv.Client(),
			})
			if err != nil {
				t.Fatalf("NewTokenManager: %v", err)
			}
			client, err := NewClient(ClientConfig{
				BaseURL:    srv.URL,
				HTTPClient: srv.Client(),
				Tokens:     tm,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			_, err = client.ListAuditEvents(context.Background(), ListAuditEventsRequest{MaxPageSize: 1})
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *APIError", err)
			}
			if apiErr.StatusCode != tc.status || apiErr.Code != tc.wantCode || apiErr.RetryAfter != tc.wantRetryAfter {
				t.Fatalf("apiErr = %+v", apiErr)
			}
			if tokenCalls.Load() != tc.wantTokenCalls {
				t.Fatalf("tokenCalls = %d, want %d", tokenCalls.Load(), tc.wantTokenCalls)
			}
		})
	}
}

func TestClientQueryValidation(t *testing.T) {
	tm, err := NewTokenManager(TokenManagerConfig{
		BaseURL:      "https://api.1password.eu",
		ClientID:     "cid",
		ClientSecret: "csec",
	})
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	client, err := NewClient(ClientConfig{
		BaseURL: "https://api.1password.eu",
		Tokens:  tm,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	now := time.Now().UTC()
	earlier := now.Add(-time.Hour)

	badReqs := []ListAuditEventsRequest{
		{MaxPageSize: 1001},
		{MaxPageSize: -1},
		{PageToken: "tok", StartTime: &earlier},
		{PageToken: "tok", EndTime: &now},
		{StartTime: &now, EndTime: &earlier},
	}
	for _, req := range badReqs {
		if _, err := client.ListAuditEvents(context.Background(), req); !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("req %+v: err = %v, want ErrInvalidQuery", req, err)
		}
	}
}

func TestClientObserverSeparatesExpiredTokenRetryFromAuthErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
		case "/v3/accounts/-/audit-events":
			n := calls.Add(1)
			switch n {
			case 1:
				// Empty-body 403 -> recovered expired_token_retry
				w.WriteHeader(http.StatusForbidden)
			case 2:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"results":[]}`))
			default:
				// JSON 403 permission_denied -> real 403 auth failure
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"permission_denied","message":"missing scope"}`))
			}
		}
	}))
	defer srv.Close()

	var refreshResults []string
	var reqClasses []string

	tm, err := NewTokenManager(TokenManagerConfig{
		BaseURL:      srv.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		HTTPClient:   srv.Client(),
		OnRefresh: func(result, _ string) {
			refreshResults = append(refreshResults, result)
		},
	})
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	client, err := NewClient(ClientConfig{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     tm,
		OnRequest: func(statusClass string, _ RateLimit) {
			reqClasses = append(reqClasses, statusClass)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if _, err := client.ListAuditEvents(context.Background(), ListAuditEventsRequest{MaxPageSize: 1}); err != nil {
		t.Fatalf("first ListAuditEvents (recovered empty-403): %v", err)
	}
	if _, err := client.ListAuditEvents(context.Background(), ListAuditEventsRequest{MaxPageSize: 1}); err == nil {
		t.Fatalf("second ListAuditEvents expected permission_denied error")
	}

	wantClasses := []string{"expired_token_retry", "2xx", "403"}
	if len(reqClasses) != len(wantClasses) {
		t.Fatalf("reqClasses = %v, want %v", reqClasses, wantClasses)
	}
	for i := range wantClasses {
		if reqClasses[i] != wantClasses[i] {
			t.Fatalf("reqClasses[%d] = %q, want %q (all: %v)", i, reqClasses[i], wantClasses[i], reqClasses)
		}
	}
	if len(refreshResults) != 2 || refreshResults[0] != "ok" || refreshResults[1] != "ok" {
		t.Fatalf("refreshResults = %v, want [ok ok]", refreshResults)
	}
}

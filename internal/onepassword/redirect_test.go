package onepassword

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func countingServer(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"synthetic","token_type":"Bearer","expires_in":900,"results":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTokenManagerDoesNotFollowRedirects(t *testing.T) {
	for name, client := range map[string]*http.Client{"default": nil, "supplied": {}} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			target := countingServer(t, &hits)
			srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
			defer srv.Close()

			tm, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, ClientID: "id", ClientSecret: "secret", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := tm.Token(context.Background()); err == nil {
				t.Error("Token succeeded through a redirect")
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("redirect target received %d requests, want 0", n)
			}
		})
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	for name, client := range map[string]*http.Client{"default": nil, "supplied": {}} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			target := countingServer(t, &hits)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == oauthEndpointPath {
					_, _ = w.Write([]byte(`{"access_token":"synthetic","token_type":"Bearer","expires_in":900}`))
					return
				}
				http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			}))
			defer srv.Close()

			tm, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, ClientID: "id", ClientSecret: "secret"})
			if err != nil {
				t.Fatal(err)
			}
			c, err := NewClient(ClientConfig{BaseURL: srv.URL, Tokens: tm, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ListAuditEvents(context.Background(), ListAuditEventsRequest{MaxPageSize: 1}); err == nil {
				t.Error("ListAuditEvents succeeded through a redirect")
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("redirect target received %d requests, want 0", n)
			}
		})
	}
}

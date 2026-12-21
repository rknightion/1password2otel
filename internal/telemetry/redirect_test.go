package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMetricsExporterDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	ctx := context.Background()
	m, err := New(ctx, Config{
		Region:          "eu",
		MetricsEndpoint: srv.URL + "/v1/metrics",
		AuthHeader:      "Bearer synthetic",
		Headers:         map[string]string{"X-Api-Key": "synthetic"},
		Timeout:         5 * time.Second,
		Interval:        time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Shutdown(ctx) }()

	if err := m.ForceFlush(ctx); err == nil {
		t.Error("ForceFlush succeeded through a redirect")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("redirect target received %d requests, want 0", n)
	}
}

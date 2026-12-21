package otlp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/rknightion/1password2otel/internal/events"
)

func TestLogExporterDoesNotFollowRedirects(t *testing.T) {
	for name, client := range map[string]*http.Client{"default": nil, "supplied": {}} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			defer target.Close()
			srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
			defer srv.Close()

			exp, err := NewLogExporter(LogExporterConfig{
				Endpoint:   srv.URL + "/v1/logs",
				AuthHeader: "Bearer synthetic",
				Headers:    map[string]string{"X-Api-Key": "synthetic"},
				HTTPClient: client,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("a")}); err == nil {
				t.Error("ExportBatch succeeded through a redirect")
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("redirect target received %d requests, want 0", n)
			}
		})
	}
}

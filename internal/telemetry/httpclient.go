package telemetry

import "net/http"

// WithoutRedirects returns a copy of hc that hands 3xx responses back to the
// caller, so OTLP headers and payloads are only ever sent to the configured
// endpoint.
func WithoutRedirects(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

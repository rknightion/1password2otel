package health

import (
	"context"
	"testing"
	"time"
)

func TestHealthServerAndProbe(t *testing.T) {
	srv, err := Start("127.0.0.1:0", "v0.1.0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := Probe(context.Background(), srv.Addr()); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}

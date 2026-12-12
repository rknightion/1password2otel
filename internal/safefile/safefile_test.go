package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecret(t *testing.T) {
	dir := t.TempDir()

	t.Run("trims newline and BOM", func(t *testing.T) {
		p := filepath.Join(dir, "secret.txt")
		if err := os.WriteFile(p, []byte("\xef\xbb\xbf  synthetic-secret-value \n"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		got, err := ReadSecret(p)
		if err != nil {
			t.Fatalf("ReadSecret: %v", err)
		}
		if got != "synthetic-secret-value" {
			t.Fatalf("got %q, want %q", got, "synthetic-secret-value")
		}
	})

	t.Run("follows symlink to regular file", func(t *testing.T) {
		target := filepath.Join(dir, "real-secret")
		link := filepath.Join(dir, "mounted-secret")
		if err := os.WriteFile(target, []byte("projected-value\n"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		got, err := ReadSecret(link)
		if err != nil {
			t.Fatalf("ReadSecret(symlink): %v", err)
		}
		if got != "projected-value" {
			t.Fatalf("got %q, want %q", got, "projected-value")
		}
	})

	t.Run("rejects empty path", func(t *testing.T) {
		if _, err := ReadSecret("   "); !errors.Is(err, ErrEmptyPath) {
			t.Fatalf("err = %v, want ErrEmptyPath", err)
		}
	})

	t.Run("rejects directory", func(t *testing.T) {
		if _, err := ReadSecret(dir); !errors.Is(err, ErrNotRegular) {
			t.Fatalf("err = %v, want ErrNotRegular", err)
		}
	})

	t.Run("rejects empty secret file", func(t *testing.T) {
		p := filepath.Join(dir, "empty.txt")
		if err := os.WriteFile(p, []byte(" \n\t "), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadSecret(p); err == nil {
			t.Fatal("expected error for empty secret file")
		}
	})

	t.Run("rejects oversized file", func(t *testing.T) {
		p := filepath.Join(dir, "large.txt")
		if err := os.WriteFile(p, []byte(strings.Repeat("a", MaxSecretBytes+1)), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadSecret(p); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
	})
}

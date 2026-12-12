// Package safefile provides bounded regular-file readers for operator-supplied
// secret and configuration files.
package safefile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MaxSecretBytes bounds secret file reads so an accidental device or large file
// cannot exhaust memory.
const MaxSecretBytes = 64 * 1024

var (
	// ErrEmptyPath indicates a blank file path was supplied.
	ErrEmptyPath = errors.New("safefile: path must not be empty")
	// ErrNotRegular indicates the target path is not a regular file.
	ErrNotRegular = errors.New("safefile: path is not a regular file")
	// ErrTooLarge indicates the file exceeds the configured byte limit.
	ErrTooLarge = errors.New("safefile: file exceeds maximum allowed size")
)

// ReadRegular reads a regular file up to maxBytes without traversing beyond the
// size bound. Symlinks are followed via os.Open/Stat to support projected secret
// mounts (such as Kubernetes secret volumes); the resolved target must still be
// a regular file.
func ReadRegular(path string, maxBytes int64) ([]byte, error) {
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, ErrEmptyPath
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("safefile: maxBytes must be positive, got %d", maxBytes)
	}
	cleaned = filepath.Clean(cleaned)

	f, err := os.Open(cleaned) //nolint:gosec // Operator-configured file path; target type and size are verified on the opened descriptor.
	if err != nil {
		return nil, fmt.Errorf("safefile: open %s: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("safefile: stat %s: %w", cleaned, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, cleaned)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s (%d > %d bytes)", ErrTooLarge, cleaned, info.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("safefile: read %s: %w", cleaned, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s (> %d bytes)", ErrTooLarge, cleaned, maxBytes)
	}
	return data, nil
}

// ReadSecret reads a regular secret file up to MaxSecretBytes and trims
// surrounding whitespace and newlines. Empty secret files return an error.
func ReadSecret(path string) (string, error) {
	data, err := ReadRegular(path, MaxSecretBytes)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	if trimmed == "" {
		return "", fmt.Errorf("safefile: secret file %s is empty", filepath.Clean(path))
	}
	return trimmed, nil
}

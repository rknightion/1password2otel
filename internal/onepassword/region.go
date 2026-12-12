// Package onepassword implements the 1Password Events API v3 client,
// OAuth 2.0 client-credentials token manager, and redacted schema probe.
package onepassword

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Region identifies a 1Password regional API server.
type Region string

const (
	// RegionEU targets 1password.eu accounts.
	RegionEU Region = "eu"
	// RegionUS targets 1password.com accounts.
	RegionUS Region = "us"
	// RegionCA targets 1password.ca accounts.
	RegionCA Region = "ca"
	// RegionEnt targets ent.1password.com accounts.
	RegionEnt Region = "ent"
)

var regionalBaseURLs = map[Region]string{
	RegionEU:  "https://api.1password.eu",
	RegionUS:  "https://api.1password.com",
	RegionCA:  "https://api.1password.ca",
	RegionEnt: "https://api.ent.1password.com",
}

var (
	// ErrInvalidRegion indicates an unsupported or missing 1Password region.
	ErrInvalidRegion = errors.New("onepassword: invalid region")
	// ErrInvalidBaseURL indicates an unsafe or malformed base URL override.
	ErrInvalidBaseURL = errors.New("onepassword: invalid base URL")
	// ErrInvalidAccountID indicates a malformed account path parameter.
	ErrInvalidAccountID = errors.New("onepassword: invalid account ID")
)

// BaseURL returns the official regional API base URL without a trailing slash.
func (r Region) BaseURL() (string, error) {
	u, ok := regionalBaseURLs[Region(strings.ToLower(strings.TrimSpace(string(r))))]
	if !ok {
		return "", fmt.Errorf("%w: %q (must be one of eu, us, ca, ent)", ErrInvalidRegion, string(r))
	}
	return u, nil
}

// ValidateBaseURL verifies a base URL override. HTTPS is required except on
// literal loopback addresses (used by local test fixtures). Trailing slashes,
// query strings, fragments, and embedded credentials are rejected.
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty URL", ErrInvalidBaseURL)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidBaseURL, err)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("%w: missing host", ErrInvalidBaseURL)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: embedded userinfo is not allowed", ErrInvalidBaseURL)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: query and fragment are not allowed", ErrInvalidBaseURL)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return "", fmt.Errorf("%w: plaintext http is permitted only on loopback", ErrInvalidBaseURL)
		}
	default:
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidBaseURL, parsed.Scheme)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// ValidateAccountID checks that accountID is either "-" (token's own account)
// or a 26-character uppercase alphanumeric 1Password account identifier.
func ValidateAccountID(accountID string) (string, error) {
	trimmed := strings.TrimSpace(accountID)
	if trimmed == "" || trimmed == "-" {
		return "-", nil
	}
	if len(trimmed) != 26 {
		return "", fmt.Errorf("%w: must be '-' or 26 uppercase alphanumeric characters", ErrInvalidAccountID)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return "", fmt.Errorf("%w: contains invalid character", ErrInvalidAccountID)
		}
	}
	return trimmed, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

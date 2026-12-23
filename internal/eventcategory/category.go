// Package eventcategory classifies Events API v3 audit event categories.
package eventcategory

import "strings"

// Kind distinguishes the scope policies for a category.
type Kind uint8

const (
	Unknown Kind = iota
	Vault
	IdentityLifecycle
	ControlPlane
)

// Classify returns the canonical spelling and policy kind for an upstream category.
func Classify(raw string) (string, Kind) {
	name := strings.ToLower(strings.TrimSpace(raw))
	switch name {
	case "vault", "vault-item", "vault-item-usage":
		return name, Vault
	case "credential-broker", "machine-identity", "service-account":
		return name, IdentityLifecycle
	case "access-token",
		"account",
		"billing",
		"custom-email-template",
		"developer-watchtower",
		"device",
		"file",
		"group",
		"integration",
		"invitation",
		"item-share-settings",
		"managed-account",
		"managed-credential",
		"mfa",
		"msp-integration",
		"oauth-app",
		"oauth-grant",
		"oidc-issuer",
		"policy",
		"policy-template",
		"receiver",
		"recovery-key",
		"report",
		"settings",
		"sign-in",
		"sso-settings",
		"user",
		"vault-item-template":
		return name, ControlPlane
	default:
		return name, Unknown
	}
}

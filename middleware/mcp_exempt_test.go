package middleware

import "testing"

func TestOnlyAWellKnownMetadataPathIsExempted(t *testing.T) {
	for url, want := range map[string]string{
		"https://mcp.example.com/.well-known/oauth-protected-resource":     "/.well-known/oauth-protected-resource",
		"https://mcp.example.com/.well-known/oauth-protected-resource/mcp": "/.well-known/oauth-protected-resource/mcp",
		"https://mcp.example.com/.well-known/oauth-protected-resourcex":    "",
		"https://mcp.example.com/api/admin":                                "",
		"https://mcp.example.com":                                          "",
	} {
		if got := mcpMetadataPathOf(url); got != want {
			t.Errorf("%s: exempt path %q, want %q", url, got, want)
		}
	}
}

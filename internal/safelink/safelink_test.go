package safelink

import "testing"

func TestClean(t *testing.T) {
	ok := map[string]string{
		"https://acme.slack.com/archives/C1/p1": "https://acme.slack.com/archives/C1/p1",
		"  https://example.com/x?y=1#z ":        "https://example.com/x?y=1#z",
		"HTTPS://Example.com/":                  "https://Example.com/",
		"slack://channel?team=T1&id=C1":         "slack://channel?team=T1&id=C1",
		"mailto:casey@example.com":              "mailto:casey@example.com",
	}
	for in, want := range ok {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	bad := []string{
		"javascript:alert(1)",
		"JaVaScRiPt:alert(1)",
		"java\tscript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox",
		"http://example.com/",
		"https://user:pass@example.com/",
		"//evil.example/",
		"/relative",
		"https://",
		"https://exa mple.com/",
		"file:///etc/passwd",
		"https://example.com/\x00",
		"https://example.com/" + string(make([]byte, 3000)),
	}
	for _, in := range bad {
		if got := Clean(in); got != "" {
			t.Errorf("Clean(%q) = %q, want empty", in, got)
		}
	}
}

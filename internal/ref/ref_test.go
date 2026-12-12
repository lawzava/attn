package ref

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"MAIL:<AbC@EXAMPLE.COM>", "mail:AbC@example.com"},
		{"github:Owner/Repo#0012", "github:owner/repo/12"},
		{"github:Owner/Repo/0012", "github:owner/repo/12"},
		{"donetick:0012", "donetick:12"},
		{"mail:é@EXAMPLE.COM", "mail:é@example.com"},
	} {
		got, err := Parse(tc.in)
		if err != nil || got.String() != tc.want {
			t.Fatalf("%q: %+v %v", tc.in, got, err)
		}
	}
	for _, in := range []string{"mail:", "mail:a b@c", "mail:a\n@b", "mail:a@b\x7f", "other:thing", "github:a/b/0", "github:../b/1", "github:a#b#12", "github:a#b/12", "github:a/b/#12", "donetick:0", "mail:" + strings.Repeat("x", 252)} {
		if _, err := Parse(in); err == nil {
			t.Errorf("accepted invalid reference %q", in)
		}
	}
	if _, err := Normalize(make([]string, 9)); err == nil {
		t.Fatal("accepted nine references")
	}
	if _, err := Parse("mail:" + strings.Repeat("a", 249) + "@x"); err != nil {
		t.Fatal("rejected 256-byte reference", err)
	}
	if _, err := Parse("mail:" + strings.Repeat("a", 250) + "@x"); err == nil {
		t.Fatal("accepted 257-byte reference")
	}
	if refs, err := Normalize([]string{"mail:<A@EXAMPLE.COM>", "MAIL:A@example.com"}); err != nil || len(refs) != 1 {
		t.Fatalf("dedup: %+v %v", refs, err)
	}
}

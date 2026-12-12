package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestUsageDocumentsReferenceFlags(t *testing.T) {
	var out bytes.Buffer
	if code := realMain(nil, strings.NewReader(""), &out); code != 2 {
		t.Fatal(code)
	}
	for _, want := range []string{"alert|session|webhook: [--ref <reference>]... [--until <RFC3339|duration>]", "resolve: --name <unit> | --ref <reference> [--ref <reference>]..."} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("usage missing %q: %s", want, &out)
		}
	}
}

func TestReferenceFlagsAndUntil(t *testing.T) {
	for _, cmd := range []string{"alert", "session", "webhook", "resolve"} {
		t.Run(cmd, func(t *testing.T) {
			srv := newServer(t)
			args := []string{cmd, "--ref", "mail:<x@example.com>", "--ref", "github:owner/repo/12"}
			if cmd == "webhook" {
				args = append(args, "--sender", "ci", "--title", "x")
			} else if cmd != "resolve" {
				args = append(args, "--name", "x")
			}
			if cmd != "resolve" {
				args = append(args, "--until", "1h")
			}
			before := time.Now()
			if code, out := run(t, srv, args...); code != 0 {
				t.Fatalf("exit %d: %s", code, out)
			}
			b := srv.bodies[0]
			if refs, ok := b["refs"].([]any); !ok || len(refs) != 2 {
				t.Fatalf("refs: %v", b)
			}
			if cmd != "resolve" {
				until, err := time.Parse(time.RFC3339, b["expires_at"].(string))
				if err != nil || until.Before(before.Add(59*time.Minute)) || until.After(time.Now().Add(61*time.Minute)) {
					t.Fatalf("until: %v %v", until, err)
				}
			} else {
				if code, out := run(t, srv, args...); code != 0 {
					t.Fatalf("repeat: %d %s", code, out)
				}
				if srv.bodies[0]["id"] == srv.bodies[1]["id"] {
					t.Fatal("resolve reused default id")
				}
			}
		})
	}
}

func TestUntilRFC3339AndInvalid(t *testing.T) {
	srv := newServer(t)
	if code, out := run(t, srv, "alert", "--name", "x", "--until", "2027-01-01T00:00:00Z"); code != 0 {
		t.Fatal(code, out)
	}
	if srv.bodies[0]["expires_at"] != "2027-01-01T00:00:00Z" {
		t.Fatal(srv.bodies[0])
	}
	for _, until := range []string{"bad", "-1h", "0s"} {
		if code, _ := run(t, srv, "alert", "--name", "x", "--until", until); code != 2 {
			t.Fatalf("accepted %q", until)
		}
	}
}

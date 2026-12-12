// Command attn-send signs and posts one event to attn.
//
//	attn-send alert     --name <unit> [--severity urgent|attention|fyi] [--summary <text>] [--link <url>] [--ref <reference>]... [--until <RFC3339|duration>]
//	attn-send resolve   --name <unit> | --ref <reference> [--ref <reference>]...
//	attn-send heartbeat --name <job>
//	attn-send session   --name <id> --summary <text> [--severity fyi] [--ref <reference>]... [--until <RFC3339|duration>]
//	attn-send disk      [--path /] [--warn 85] [--crit 95] [--name disk-root] [--state-file ...]
//	attn-send webhook   --sender <name> --title <text> [--severity ..] [--link ..] [--group ..] [--state open|resolved] [--ref <reference>]... [--until <RFC3339|duration>]
//	attn-send relay-signal   (reads signal-cli JSON-RPC lines on stdin)
//	attn-send app --sender ci --op open|resolve|status --group KEY [--title TITLE] [--severity LEVEL] [--link URL] [--until TIME] [--id ID]
//
// It reads ATTN_URL (else from /etc/attn/send.env, else http://127.0.0.1:7800)
// and the HMAC secret from
// ATTN_SECRET or --secret-file (default /etc/attn/send.secret). It retries
// network errors, 429 and 5xx with the same idempotency key, so a delivery
// during a redeploy is not lost; 200 and 409 (already stored) both succeed.
//
// Exit codes: 0 delivered, 1 gave up retrying, 2 refused or misused.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/lawzava/attn/internal/ref"
	"github.com/lawzava/attn/internal/sig"
)

func main() { os.Exit(realMain(os.Args[1:], os.Stdin, os.Stdout)) }

type sender struct {
	appOp    string
	base     string
	secret   []byte
	retryFor time.Duration
	minWait  time.Duration
	out      io.Writer
	client   *http.Client
}

var errRefused = errors.New("refused")

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// post sends body to path until it is stored, refused, or retryFor passes.
func (s *sender) post(path string, body []byte) error {
	deadline := time.Now().Add(s.retryFor)
	wait := s.minWait
	for attempt := 1; ; attempt++ {
		req, err := http.NewRequest(http.MethodPost, s.base+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		sig.Sign(req.Header, s.secret, body, time.Now()) // re-signed each try: the window is five minutes
		resp, err := s.client.Do(req)
		status := 0
		if err == nil {
			status = resp.StatusCode
			if s.appOp != "" && (status == http.StatusOK || status == http.StatusConflict) {
				err = s.appReply(resp)
				if err != nil {
					status = 0
				}
			}
			resp.Body.Close()
		}
		switch {
		case status == http.StatusOK:
			return nil
		case status == http.StatusConflict:
			if s.appOp == "" {
				fmt.Fprintln(s.out, "already stored")
			}
			return nil
		case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
			return fmt.Errorf("%w with HTTP %d", errRefused, status)
		}
		if time.Now().Add(wait).After(deadline) {
			if err != nil {
				return fmt.Errorf("gave up after %d attempts: %v", attempt, err)
			}
			return fmt.Errorf("gave up after %d attempts: HTTP %d", attempt, status)
		}
		time.Sleep(wait)
		wait = min(wait*2, 30*time.Second)
	}
}

// Never echo arbitrary response bodies from an ingest endpoint.
func (s *sender) appReply(resp *http.Response) error {
	var m map[string]string
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil || json.Unmarshal(b, &m) != nil || len(m) != 1 {
		return errors.New("invalid app response")
	}
	switch {
	case s.appOp == "status":
		if resp.StatusCode != http.StatusOK || (m["state"] != "active" && m["state"] != "resolved") {
			return errors.New("invalid app state")
		}
	case resp.StatusCode == http.StatusConflict:
		if m["status"] != "duplicate" {
			return errors.New("invalid app conflict")
		}
	default:
		if m["status"] != "ok" {
			return errors.New("invalid app status")
		}
	}
	return json.NewEncoder(s.out).Encode(m)
}

func readSecret(file string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("ATTN_SECRET")); v != "" {
		return []byte(v), nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("no ATTN_SECRET and %s unreadable: %w", file, err)
	}
	return []byte(strings.TrimSpace(string(b))), nil
}

// diskLevel maps a usage percentage to an event type and severity.
func diskLevel(used, warn, crit float64) (typ, severity string) {
	switch {
	case used >= crit:
		return "alert", "urgent"
	case used >= warn:
		return "alert", "attention"
	}
	return "resolve", ""
}

func diskUsed(path string) (float64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, err
	}
	total := float64(fs.Blocks) * float64(fs.Bsize)
	avail := float64(fs.Bavail) * float64(fs.Bsize)
	if total == 0 {
		return 0, errors.New("filesystem reports zero size")
	}
	return 100 * (total - avail) / total, nil
}

// Keep in sync with senderName in config.go.
var appSenderName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func realMain(args []string, stdin io.Reader, out io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(out, "usage: attn-send alert|resolve|heartbeat|session|disk|webhook|app|relay-signal [flags]")
		fmt.Fprintln(out, "  alert|session|webhook: [--ref <reference>]... [--until <RFC3339|duration>]")
		fmt.Fprintln(out, "  resolve: --name <unit> | --ref <reference> [--ref <reference>]...")
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(out)
	secretFile := fs.String("secret-file", "/etc/attn/send.secret", "file holding the HMAC secret")
	retryFor := fs.Duration("retry-for", 3*time.Minute, "how long to keep retrying")
	minWait := fs.Duration("min-wait", time.Second, "first retry delay")
	name := fs.String("name", "", "unit, job or check name")
	severity := fs.String("severity", "", "urgent, attention or fyi")
	summary := fs.String("summary", "", "one line, at most 200 characters")
	link := fs.String("link", "", "https, slack: or mailto: link")
	id := fs.String("id", "", "idempotency key (default: random)")
	var refs []string
	fs.Func("ref", "source reference (repeatable, at most 8)", func(v string) error { refs = append(refs, v); return nil })
	until := fs.String("until", "", "expiry: RFC3339 timestamp or positive duration")
	path := fs.String("path", "/", "disk: filesystem to check")
	warn := fs.Float64("warn", 85, "disk: attention threshold, percent used")
	crit := fs.Float64("crit", 95, "disk: urgent threshold, percent used")
	stateFile := fs.String("state-file", "/var/lib/attn-send/disk.state", "disk: remembers the last level per path")
	senderName := fs.String("sender", "", "webhook/app: sender name")
	title := fs.String("title", "", "webhook/app: title")
	group := fs.String("group", "", "webhook/app: collapse key")
	var op string
	if cmd == "app" {
		fs.StringVar(&op, "op", "", "app: open, resolve or status")
	}
	state := fs.String("state", "", "webhook: open or resolved")
	envFile := fs.String("env-file", "/etc/attn/send.env", "read ATTN_URL from this file when it is not set")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if _, err := ref.Normalize(refs); err != nil {
		fmt.Fprintln(out, "attn-send:", err)
		return 2
	}
	expires := ""
	if *until != "" {
		t, err := time.Parse(time.RFC3339, *until)
		if err != nil {
			d, e := time.ParseDuration(*until)
			if e != nil || d <= 0 {
				fmt.Fprintln(out, "attn-send: --until needs RFC3339 or a positive duration")
				return 2
			}
			t = time.Now().Add(d)
		}
		expires = t.UTC().Format(time.RFC3339)
	}
	if (len(refs) > 0 && cmd != "alert" && cmd != "session" && cmd != "webhook" && cmd != "resolve") || (expires != "" && cmd != "alert" && cmd != "session" && cmd != "webhook" && cmd != "app") {
		fmt.Fprintln(out, "attn-send: refs or expiry not supported for this command")
		return 2
	}
	secret, err := readSecret(*secretFile)
	if err != nil {
		fmt.Fprintln(out, "attn-send:", err)
		return 2
	}
	base := strings.TrimRight(os.Getenv("ATTN_URL"), "/")
	if base == "" {
		base = strings.TrimRight(urlFromEnvFile(*envFile), "/")
	}
	if base == "" {
		base = "http://127.0.0.1:7800"
	}
	s := &sender{base: base, secret: secret, retryFor: *retryFor, minWait: *minWait, out: out,
		client: &http.Client{Timeout: 10 * time.Second}}
	if *id == "" && op != "status" {
		*id = newID()
	}

	var endpoint string
	var body any
	switch cmd {
	case "alert", "resolve", "heartbeat", "session":
		if *name == "" && !(cmd == "resolve" && len(refs) > 0) {
			fmt.Fprintln(out, "attn-send: --name is required")
			return 2
		}
		endpoint = "/in/vps"
		body = map[string]any{"id": *id, "type": cmd, "name": *name, "severity": *severity,
			"summary": *summary, "link": *link}
	case "disk":
		used, err := diskUsed(*path)
		if err != nil {
			fmt.Fprintln(out, "attn-send:", err)
			return 2
		}
		n := *name
		if n == "" {
			n = "disk " + *path
		}
		typ, sev := diskLevel(used, *warn, *crit)
		endpoint = "/in/vps"
		key, err := transitionID(*stateFile, *path, typ+"/"+sev)
		if err != nil {
			fmt.Fprintln(out, "attn-send: state file:", err, "(sending with a fresh id)")
		}
		body = map[string]string{"id": key, "type": typ, "name": n, "severity": sev,
			"summary": fmt.Sprintf("%s is %.0f%% full", *path, used)}
	case "app":
		invalid := fs.NArg() != 0
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "sender", "group", "op", "secret-file", "env-file", "retry-for", "min-wait":
				return
			case "id":
				if op != "status" {
					return
				}
			case "title", "severity", "link", "until":
				if op == "open" {
					return
				}
			}
			invalid = true
		})
		if invalid || !appSenderName.MatchString(*senderName) || *group == "" ||
			op != "open" && op != "resolve" && op != "status" ||
			op == "open" && strings.TrimSpace(*title) == "" {
			fmt.Fprintln(out, "attn-send: invalid app flags; use --sender, --group, --op open|resolve|status and --title for open")
			return 2
		}
		s.appOp = op
		endpoint = "/in/app/" + *senderName
		m := map[string]any{"op": op, "group": *group}
		for k, v := range map[string]string{"id": *id, "title": *title, "severity": *severity, "link": *link} {
			if v != "" {
				m[k] = v
			}
		}
		body = m
	case "webhook":
		if *senderName == "" || (*title == "" && *state != "resolved") {
			fmt.Fprintln(out, "attn-send: --sender and --title are required")
			return 2
		}
		endpoint = "/in/webhook/" + *senderName
		body = map[string]any{"id": *id, "title": *title, "severity": *severity, "link": *link,
			"group": *group, "state": *state}
	case "relay-signal":
		return relaySignal(s, stdin, out)
	default:
		fmt.Fprintf(out, "attn-send: unknown command %q\n", cmd)
		return 2
	}
	if m, ok := body.(map[string]any); ok {
		if len(refs) > 0 {
			m["refs"] = refs
		}
		if expires != "" {
			m["expires_at"] = expires
		}
	}
	b, _ := json.Marshal(body)
	if err := s.post(endpoint, b); err != nil {
		fmt.Fprintln(out, "attn-send:", err)
		if errors.Is(err, errRefused) {
			return 2
		}
		return 1
	}
	return 0
}

// signalEnvelope is the part of signal-cli's JSON-RPC "receive" notification
// the relay reads.
type signalEnvelope struct {
	Method string `json:"method"`
	Params struct {
		Envelope struct {
			Source      string `json:"source"`
			SourceName  string `json:"sourceName"`
			SourceUUID  string `json:"sourceUuid"`
			Timestamp   int64  `json:"timestamp"`
			DataMessage *struct {
				Message   string `json:"message"`
				GroupInfo *struct {
					GroupID string `json:"groupId"`
				} `json:"groupInfo"`
			} `json:"dataMessage"`
		} `json:"envelope"`
	} `json:"params"`
}

// relaySignal forwards incoming Signal messages, first line only, to /in/signal.
func relaySignal(s *sender, stdin io.Reader, out io.Writer) int {
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	sent, failed := 0, 0
	for sc.Scan() {
		var e signalEnvelope
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Method != "receive" {
			continue
		}
		env := e.Params.Envelope
		dm := env.DataMessage
		if dm == nil || strings.TrimSpace(dm.Message) == "" {
			continue
		}
		who := env.SourceUUID
		if who == "" {
			who = env.Source
		}
		from := env.SourceName
		if from == "" {
			from = env.Source
		}
		line, _, _ := strings.Cut(strings.TrimSpace(dm.Message), "\n")
		if r := []rune(line); len(r) > 200 {
			line = string(r[:199]) + "…"
		}
		msg := map[string]string{"id": fmt.Sprintf("%s:%d", who, env.Timestamp), "from": from, "text": line, "thread": who}
		if dm.GroupInfo != nil && dm.GroupInfo.GroupID != "" {
			msg["group"], msg["thread"] = dm.GroupInfo.GroupID, dm.GroupInfo.GroupID
		}
		b, _ := json.Marshal(msg)
		if err := s.post("/in/signal", b); err != nil {
			failed++
			fmt.Fprintln(out, "attn-send: relay:", err)
			continue
		}
		sent++
	}
	fmt.Fprintf(out, "relay-signal: %d sent, %d failed\n", sent, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// transitionID returns the delivery id for a disk level. The same level as
// the previous run keeps its id, so a disk that stays full does not reopen
// an acknowledged item; any change of level gets a fresh id, so a disk that
// fills again after recovering raises again.
func transitionID(stateFile, path, level string) (string, error) {
	// One run at a time: read, update and rename under an exclusive lock, so
	// a concurrent run for another path cannot restore a stale level.
	lock, err := os.OpenFile(stateFile+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "disk/" + newID(), err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "disk/" + newID(), err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	state := map[string]struct{ Level, ID string }{}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &state)
	}
	if prev, ok := state[path]; ok && prev.Level == level {
		return prev.ID, nil
	}
	id := "disk/" + newID()
	state[path] = struct{ Level, ID string }{level, id}
	b, _ := json.Marshal(state)
	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return id, err
	}
	return id, os.Rename(tmp, stateFile)
}

// urlFromEnvFile reads ATTN_URL from a KEY=value file such as
// /etc/attn/send.env, so hooks and manual runs need no extra setup.
func urlFromEnvFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ATTN_URL="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

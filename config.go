package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/ingest"
	"github.com/lawzava/attn/internal/model"
	"github.com/lawzava/attn/internal/scorer"
	"github.com/lawzava/attn/internal/seal"
)

// Config is everything the server reads from the environment.
type Config struct {
	Sealer  *seal.Sealer
	DataDir string
	Loc     *time.Location

	InternalPort int
	OwnerPort    int

	RPID           string
	Origin         string
	TailscaleLogin string
	OwnerName      string
	OwnerCounts    bool
	HouseholdMax   int

	VPSSecret      []byte
	VPSAccount     string
	CoolifyToken   string
	CoolifyAccount string
	DonetickToken  string
	SignalSecret   []byte
	Senders        map[string]ingest.Sender
	Apps           map[string]ingest.Sender
	Heartbeats     map[string]time.Duration
	RefCheckEvery  time.Duration

	BackupHour, BackupMinute int

	// PublicIngest lists the /in/ endpoints also served on the owner listener,
	// for producers outside the Docker network: "vps", "webhook", "signal",
	// "coolify", "app".
	PublicIngest []string

	NtfyURL   string
	NtfyToken string
	Scorer    scorer.Mode
}

// minSecret is the shortest HMAC secret or path token accepted.
const minSecret = 32

var senderName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// loadConfig reads the environment and reports every problem at once. Tool
// subcommands (serve=false) only need the key and data directory. Errors
// name variables, never their values.
func loadConfig(getenv func(string) string, serve bool) (*Config, error) {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	get := func(k string) string { return strings.TrimSpace(getenv(k)) }
	def := func(k, d string) string {
		if v := get(k); v != "" {
			return v
		}
		return d
	}
	intIn := func(k string, d, lo, hi int) int {
		v := get(k)
		if v == "" {
			return d
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			bad("%s: want a whole number from %d to %d", k, lo, hi)
			return d
		}
		return n
	}
	secret := func(k string) []byte {
		v := get(k)
		if v != "" && len(v) < minSecret {
			bad("%s: at least %d characters (generate with: openssl rand -hex 32)", k, minSecret)
			return nil
		}
		return []byte(v)
	}

	c := &Config{DataDir: def("ATTN_DATA_DIR", "/data")}
	if s, err := seal.New(get("ATTN_MASTER_KEY")); err != nil {
		bad("ATTN_MASTER_KEY: %v (generate with: openssl rand -base64 32)", err)
	} else {
		c.Sealer = s
	}
	if info, err := os.Stat(c.DataDir); err != nil || !info.IsDir() {
		bad("ATTN_DATA_DIR=%q: not an existing directory", c.DataDir)
	}
	tz := def("ATTN_TIMEZONE", "UTC")
	loc, err := time.LoadLocation(tz)
	if err != nil {
		bad("ATTN_TIMEZONE=%q: not an IANA zone such as Europe/Helsinki", tz)
		loc = time.UTC
	}
	c.Loc = loc

	if serve {
		c.RefCheckEvery = 10 * time.Minute
		if v := get("ATTN_REF_CHECK_EVERY"); v != "" {
			if d, err := time.ParseDuration(v); err != nil || d < time.Minute || d > 24*time.Hour {
				bad("ATTN_REF_CHECK_EVERY: want a duration from 1m to 24h")
			} else {
				c.RefCheckEvery = d
			}
		}
		c.InternalPort = intIn("ATTN_INTERNAL_PORT", 8080, 1, 65535)
		c.OwnerPort = intIn("ATTN_OWNER_PORT", 8081, 1, 65535)
		if c.InternalPort == c.OwnerPort {
			bad("ATTN_INTERNAL_PORT and ATTN_OWNER_PORT must differ")
		}
		c.RPID = get("ATTN_RP_ID")
		if c.RPID == "" {
			bad("ATTN_RP_ID is required: the owner UI host name, e.g. attn.example.org")
		}
		c.Origin = strings.TrimRight(get("ATTN_ORIGIN"), "/")
		if u, err := url.Parse(c.Origin); err != nil || !(u.Scheme == "https" || u.Scheme == "http" && u.Hostname() == "localhost") || u.Host == "" || u.Path != "" {
			bad("ATTN_ORIGIN must be the owner UI's https origin, e.g. https://attn.example.org:9443")
		} else if c.RPID != "" && u.Hostname() != c.RPID && !strings.HasSuffix(u.Hostname(), "."+c.RPID) {
			bad("ATTN_ORIGIN host must be ATTN_RP_ID or a subdomain of it")
		}
		c.TailscaleLogin = get("ATTN_TAILSCALE_LOGIN")
		c.OwnerName = def("ATTN_OWNER_NAME", "Owner")
		switch v := strings.ToLower(get("ATTN_OWNER_COUNTS")); v {
		case "", "false", "0", "off":
		case "true", "1", "on":
			c.OwnerCounts = true
		default:
			bad("ATTN_OWNER_COUNTS: want true or false")
		}
		c.HouseholdMax = intIn("ATTN_HOUSEHOLD_MAX", 5, 1, 20)

		c.VPSSecret = secret("ATTN_VPS_SECRET")
		c.VPSAccount = "vps:" + def("ATTN_VPS_NAME", "default")
		c.CoolifyToken = string(secret("ATTN_COOLIFY_TOKEN"))
		c.CoolifyAccount = "coolify:" + def("ATTN_COOLIFY_NAME", "default")
		c.DonetickToken = string(secret("ATTN_DONETICK_HOOK_TOKEN"))
		c.SignalSecret = secret("ATTN_SIGNAL_SECRET")

		// Signatures cover the timestamp and body, not the route. An app
		// must never share a signing key with another endpoint.
		used := map[string]bool{
			string(c.VPSSecret): true, string(c.SignalSecret): true,
			c.CoolifyToken: true, c.DonetickToken: true,
		}
		senders := func(list, prefix, kind string) map[string]ingest.Sender {
			out := map[string]ingest.Sender{}
			for i, part := range splitList(get(list)) {
				name, sev, ok := strings.Cut(part, ":")
				name = strings.TrimSpace(name)
				if !ok || !senderName.MatchString(name) || !model.Severity(sev).Valid() {
					bad("%s: entry %d: want name:max-severity, e.g. ci:attention", list, i+1)
					continue
				}
				key := prefix + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
				s := secret(key)
				if len(s) == 0 {
					bad("%s is required for %s sender %s", key, kind, name)
					continue
				}
				if kind == "app" && used[string(s)] {
					bad("%s must be unique across ingest secrets and path tokens", key)
				}
				used[string(s)] = true
				out[name] = ingest.Sender{Secret: s, MaxSeverity: model.Severity(sev)}
			}
			return out
		}
		c.Senders = senders("ATTN_WEBHOOK_SENDERS", "ATTN_WEBHOOK_SECRET_", "webhook")
		c.Apps = senders("ATTN_APPS", "ATTN_APP_SECRET_", "app")

		c.Heartbeats = map[string]time.Duration{}
		for _, part := range splitList(get("ATTN_HEARTBEATS")) {
			name, every, ok := strings.Cut(part, ":")
			d, err := time.ParseDuration(strings.TrimSpace(every))
			if !ok || strings.TrimSpace(name) == "" || err != nil || d < time.Minute {
				bad("ATTN_HEARTBEATS: want name:duration entries, e.g. vps-backup:26h")
				continue
			}
			c.Heartbeats[strings.TrimSpace(name)] = d
		}

		at := def("ATTN_BACKUP_AT", "03:00")
		if t, err := time.Parse("15:04", at); err != nil {
			bad("ATTN_BACKUP_AT=%q: want HH:MM in ATTN_TIMEZONE", at)
		} else {
			c.BackupHour, c.BackupMinute = t.Hour(), t.Minute()
		}

		for _, p := range splitList(get("ATTN_PUBLIC_INGEST")) {
			switch p {
			case "vps", "webhook", "signal", "coolify", "app":
				c.PublicIngest = append(c.PublicIngest, p)
			default:
				bad("ATTN_PUBLIC_INGEST: %q cannot be public; choose from vps, webhook, signal, coolify, app", p)
			}
		}

		c.NtfyURL = get("ATTN_NTFY_URL")
		if c.NtfyURL != "" {
			if u, err := url.Parse(c.NtfyURL); err != nil || u.Scheme != "https" || u.Host == "" {
				bad("ATTN_NTFY_URL: want https://<server>/<topic>")
			}
		}
		c.NtfyToken = get("ATTN_NTFY_TOKEN")

		switch m := scorer.Mode(def("ATTN_SCORER", "off")); m {
		case scorer.Off, scorer.Shadow, scorer.Apply:
			c.Scorer = m
		default:
			bad("ATTN_SCORER: want off, shadow or apply")
		}
	}

	if len(problems) > 0 {
		return nil, errors.New("  " + strings.Join(problems, "\n  "))
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

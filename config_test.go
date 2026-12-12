package main

import (
	"strings"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/model"
)

const goodKey = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func base() map[string]string {
	return map[string]string{
		"ATTN_MASTER_KEY": goodKey,
		"ATTN_DATA_DIR":   ".",
		"ATTN_RP_ID":      "attn.example.org",
		"ATTN_ORIGIN":     "https://attn.example.org:9443",
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(env(base()), true)
	if err != nil {
		t.Fatal(err)
	}
	if c.InternalPort != 8080 || c.OwnerPort != 8081 || c.Loc.String() != "UTC" || c.HouseholdMax != 5 ||
		c.BackupHour != 3 || c.BackupMinute != 0 || c.OwnerCounts ||
		c.VPSAccount != "vps:default" || c.CoolifyAccount != "coolify:default" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestReferenceCheckInterval(t *testing.T) {
	c, err := loadConfig(env(base()), true)
	if err != nil || c.RefCheckEvery != 10*time.Minute {
		t.Fatalf("default: %+v %v", c, err)
	}
	for _, v := range []string{"0s", "-1h", "bad", "1ms", "25h"} {
		m := base()
		m["ATTN_REF_CHECK_EVERY"] = v
		if _, err := loadConfig(env(m), true); err == nil || !strings.Contains(err.Error(), "ATTN_REF_CHECK_EVERY") {
			t.Fatalf("accepted invalid interval %q: %v", v, err)
		}
	}
	m := base()
	m["ATTN_REF_CHECK_EVERY"] = "15m"
	if c, err := loadConfig(env(m), true); err != nil || c.RefCheckEvery != 15*time.Minute {
		t.Fatalf("override: %+v %v", c, err)
	}
}

func TestConfigListsEveryProblem(t *testing.T) {
	m := map[string]string{
		"ATTN_MASTER_KEY":      "short",
		"ATTN_DATA_DIR":        "/does/not/exist",
		"ATTN_ORIGIN":          "http://insecure.example",
		"ATTN_TIMEZONE":        "Mars/Olympus",
		"ATTN_HOUSEHOLD_MAX":   "500",
		"ATTN_VPS_SECRET":      "tooshort",
		"ATTN_WEBHOOK_SENDERS": "ci:urgent,bad",
		"ATTN_HEARTBEATS":      "vps-backup:soon",
		"ATTN_BACKUP_AT":       "25:00",
		"ATTN_SCORER":          "llm",
	}
	_, err := loadConfig(env(m), true)
	if err == nil {
		t.Fatal("bad config accepted")
	}
	for _, want := range []string{"ATTN_MASTER_KEY", "ATTN_DATA_DIR", "ATTN_RP_ID", "ATTN_ORIGIN", "ATTN_TIMEZONE",
		"ATTN_HOUSEHOLD_MAX", "ATTN_VPS_SECRET", "ATTN_WEBHOOK_SENDERS", "ATTN_WEBHOOK_SECRET_CI", "ATTN_HEARTBEATS",
		"ATTN_BACKUP_AT", "ATTN_SCORER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "short") && strings.Contains(err.Error(), `"short"`) {
		t.Error("error echoes the master key")
	}
}

func TestConfigSendersAndHeartbeats(t *testing.T) {
	m := base()
	m["ATTN_WEBHOOK_SENDERS"] = "ci:attention, github:fyi"
	m["ATTN_WEBHOOK_SECRET_CI"] = strings.Repeat("c", 32)
	m["ATTN_WEBHOOK_SECRET_GITHUB"] = strings.Repeat("g", 32)
	m["ATTN_HEARTBEATS"] = "vps-backup:26h,server-mirror:26h"
	m["ATTN_OWNER_COUNTS"] = "true"
	c, err := loadConfig(env(m), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Senders) != 2 || c.Senders["ci"].MaxSeverity != model.Attention || string(c.Senders["github"].Secret) != strings.Repeat("g", 32) {
		t.Fatalf("senders %+v", c.Senders)
	}
	if c.Heartbeats["server-mirror"] != 26*time.Hour || !c.OwnerCounts {
		t.Fatalf("heartbeats %+v", c.Heartbeats)
	}
}

func TestToolConfigNeedsOnlyTheKey(t *testing.T) {
	_, err := loadConfig(env(map[string]string{"ATTN_MASTER_KEY": goodKey, "ATTN_DATA_DIR": "."}), false)
	if err != nil {
		t.Fatal(err)
	}
}

func TestConfigPublicIngest(t *testing.T) {
	m := base()
	m["ATTN_PUBLIC_INGEST"] = "vps, webhook"
	c, err := loadConfig(env(m), true)
	if err != nil || strings.Join(c.PublicIngest, ",") != "vps,webhook" {
		t.Fatalf("%v %v", c, err)
	}
	// Coolify's path token may be public (owner decision 2026-10-27); Donetick's
	// unsigned refetch hook may not.
	m["ATTN_PUBLIC_INGEST"] = "vps,coolify"
	if _, err := loadConfig(env(m), true); err != nil {
		t.Fatalf("coolify refused as public ingest: %v", err)
	}
	m["ATTN_PUBLIC_INGEST"] = "vps,donetick"
	if _, err := loadConfig(env(m), true); err == nil || !strings.Contains(err.Error(), "ATTN_PUBLIC_INGEST") {
		t.Fatalf("donetick accepted as public ingest: %v", err)
	}
}

// Browsers treat http://localhost as a secure context, so local runs may use it;
// any other plain-http origin is refused.
func TestConfigOriginLocalhostOnly(t *testing.T) {
	m := base()
	m["ATTN_RP_ID"], m["ATTN_ORIGIN"] = "localhost", "http://localhost:18081"
	if _, err := loadConfig(env(m), true); err != nil {
		t.Fatalf("localhost: %v", err)
	}
	m["ATTN_RP_ID"], m["ATTN_ORIGIN"] = "example.com", "http://example.com"
	if _, err := loadConfig(env(m), true); err == nil {
		t.Fatal("plain http origin accepted")
	}
}

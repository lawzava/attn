package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lawzava/attn/internal/connector/gcal"
	"github.com/lawzava/attn/internal/connector/githubc"
	"github.com/lawzava/attn/internal/web"
)

func TestDonetickRequiresOwnAddress(t *testing.T) {
	for _, st := range sourceTypes(testConfig(t)) {
		if st.ID != "donetick" {
			continue
		}
		for _, step := range st.Steps {
			if step.Link != "" {
				t.Error("settings must not link to an operator instance")
			}
		}
		for _, field := range st.Fields {
			if field.Key == "url" || field.Key == "web_url" {
				if field.Default != "" || !strings.Contains(field.Placeholder, "example") || (field.Key == "url" && !field.Required) {
					t.Errorf("unexpected destination field: %+v", field)
				}
			}
		}
		return
	}
	t.Fatal("missing Donetick form")
}

// Every guided form must produce credentials its connector accepts.
func TestSourceFormsMatchConnectors(t *testing.T) {
	cfg := testConfig(t)
	f := factories(cfg)
	for _, st := range sourceTypes(cfg) {
		m := map[string]any{}
		for _, fl := range st.Fields {
			switch {
			case fl.Default != "" && fl.Kind == web.KindList:
				m[fl.Key] = []string{fl.Default}
			case fl.Default != "":
				m[fl.Key] = fl.Default
			case fl.Kind == web.KindNumber:
				m[fl.Key] = 7
			case fl.Kind == web.KindList:
				m[fl.Key] = []string{"x@example.com"}
			case fl.Key == "url":
				m[fl.Key] = "https://calendar.example/feed.ics"
			case fl.Key == "app_token":
				m[fl.Key] = "xapp-1"
			case fl.Key == "user_token":
				m[fl.Key] = "xoxp-1"
			default:
				m[fl.Key] = "value"
			}
		}
		raw, _ := json.Marshal(m)
		if st.ID == "github" {
			if _, err := githubc.New(raw); err != nil {
				t.Errorf("github reference form: %v", err)
			}
			if !st.StartDisabled || st.Check == nil {
				t.Error("GitHub must default disabled with a connection test")
			}
			continue // reference-only: no streaming/polling connector
		}
		if st.ID == "gcal" {
			if _, err := gcal.ParseCreds(raw); err != nil {
				t.Errorf("gcal form: %v", err)
			}
			continue
		}
		factory, ok := f[st.ID]
		if !ok {
			t.Errorf("%s: no connector", st.ID)
			continue
		}
		if _, err := factory(raw); err != nil {
			t.Errorf("%s form produces creds the connector refuses: %v", st.ID, err)
		}
		if st.Check == nil {
			t.Errorf("%s: no connection test", st.ID)
		}
	}
}

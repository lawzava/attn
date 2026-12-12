package ingest

import (
	"testing"
	"time"
)

func TestAppRateAndOptIn(t *testing.T) {
	const path = "/in/app/ci"
	const body = `{"op":"status","group":"x"}`
	f := &fixture{h: New(Config{}, nil)}
	if w := f.post(path, body, ciSecret); w.Code != 404 {
		t.Fatalf("disabled: %d", w.Code)
	}
	f.h = New(Config{
		Apps: map[string]Sender{"ci": {Secret: ciSecret}},
		Now:  func() time.Time { return now },
	}, nil)
	for range 60 {
		if w := f.post(path, body, nil); w.Code != 401 {
			t.Fatalf("unsigned: %d", w.Code)
		}
	}
	if w := f.post(path, body, ciSecret); w.Code != 429 {
		t.Fatalf("rate: %d", w.Code)
	}
}

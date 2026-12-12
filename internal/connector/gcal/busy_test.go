package gcal

import (
	"context"
	"testing"
	"time"
)

func TestBusyBlocks(t *testing.T) {
	f, srv, _ := setup(t)
	now := time.Now()
	opaque := ev("o1", "Doctor", now.Add(time.Hour), now, "accepted")
	free := ev("f1", "Birthday", now.Add(2*time.Hour), now, "accepted")
	free["transparency"] = "transparent"
	declined := ev("d1", "Skipped", now.Add(3*time.Hour), now, "declined")
	cancelled := ev("c1", "Gone", now.Add(4*time.Hour), now, "accepted")
	cancelled["status"] = "cancelled"
	f.soon = []map[string]any{opaque, free, declined, cancelled} // served for singleEvents=true queries

	raw := []byte(`{"client_id":"cid","client_secret":"cs","refresh_token":"refresh-1","api_base":"` + srv.URL + `/calendar/v3","token_url":"` + srv.URL + `/token"}`)
	blocks, err := Busy(context.Background(), raw, time.UTC, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || !blocks[0].Start.Equal(now.Add(time.Hour).Truncate(time.Second)) {
		t.Fatalf("blocks %+v", blocks)
	}
}

// Busy refuses to answer rather than report a partial calendar as free.
func TestBusyFailsWhenPagesRunOut(t *testing.T) {
	f, srv, _ := setup(t)
	f.soonNext = "more"
	raw := []byte(`{"client_id":"cid","client_secret":"cs","refresh_token":"refresh-1","api_base":"` + srv.URL + `/calendar/v3","token_url":"` + srv.URL + `/token"}`)
	if _, err := Busy(context.Background(), raw, time.UTC, time.Now(), time.Now().Add(time.Hour)); err == nil {
		t.Fatal("an incomplete calendar was reported")
	}
}

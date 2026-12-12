package donetick

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawzava/attn/internal/connector/connectortest"
	"github.com/lawzava/attn/internal/model"
)

type fakeDonetick struct {
	mu     sync.Mutex
	chores []map[string]any
	hits   int
	auth   string
}

func (f *fakeDonetick) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	f.auth = r.Header.Get("secretkey")
	if r.URL.Path != "/api/v1/chores/" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"res": f.chores})
}

func (f *fakeDonetick) set(chores ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chores = chores
}

func fixtureChore(id int, name string, due time.Time, assignee int) map[string]any {
	return map[string]any{"id": id, "name": name, "nextDueDate": due.UTC().Format(time.RFC3339), "assignedTo": assignee, "status": 0}
}

func TestDonetick(t *testing.T) {
	now := time.Now()
	f := &fakeDonetick{}
	f.set(
		fixtureChore(1, "Take out trash", now.Add(-2*time.Hour), 3),
		fixtureChore(2, "Water plants", now.Add(48*time.Hour), 3),  // not due yet
		fixtureChore(3, "Partner's chore", now.Add(-time.Hour), 4), // someone else's
	)
	srv := httptest.NewServer(f)
	defer srv.Close()

	raw := fmt.Sprintf(`{"url":%q,"token":"read-only-token","assignee_id":3,"web_url":"https://chores.example.org"}`, srv.URL)
	c, err := New([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	c.(*Conn).every = 50 * time.Millisecond
	sink := connectortest.New(t, "donetick", "donetick:home")
	kick := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, sink.Env("", kick)) }()

	connectortest.Eventually(t, "overdue chore", func() bool { return len(sink.Open(t)) == 1 })
	it := sink.Open(t)[0]
	if it.Kind != model.KindTaskDue || it.Summary != "Take out trash" || it.Link != "https://chores.example.org/chores/1" || it.DueAt.IsZero() {
		t.Fatalf("item %+v", it)
	}
	if f.auth != "read-only-token" {
		t.Fatal("token not sent")
	}

	// Done upstream: the chore moves to its next due date and the item resolves.
	f.set(fixtureChore(1, "Take out trash", now.Add(7*24*time.Hour), 3), fixtureChore(2, "Water plants", now.Add(48*time.Hour), 3))
	connectortest.Eventually(t, "resolution", func() bool { return len(sink.Open(t)) == 0 })

	// Repeated polls of the same overdue chore keep one item.
	f.set(fixtureChore(5, "Vacuum", now.Add(-time.Minute), 3))
	connectortest.Eventually(t, "new chore", func() bool { return len(sink.Open(t)) == 1 })
	time.Sleep(200 * time.Millisecond)
	if items := sink.Open(t); len(items) != 1 || items[0].Count != 1 {
		t.Fatalf("repeat polls: %+v", items)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDonetickUpstreamErrorReturns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	c, _ := New([]byte(fmt.Sprintf(`{"url":%q,"token":"bad"}`, srv.URL)))
	sink := connectortest.New(t, "donetick", "donetick:home")
	err := c.Run(context.Background(), sink.Env("", nil))
	if err == nil || err.Error() != "GET /api/v1/chores/: HTTP 401" {
		t.Fatalf("err %v", err)
	}
}

func TestCreds(t *testing.T) {
	for _, c := range []string{`{}`, `{"url":"http://x"}`, `{"url":"ftp://x","token":"t"}`} {
		if _, err := New([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}

func TestCheck(t *testing.T) {
	f := &fakeDonetick{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q,"token":"t"}`, srv.URL))); err != nil {
		t.Fatal(err)
	}
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer deny.Close()
	if err := Check(context.Background(), []byte(fmt.Sprintf(`{"url":%q,"token":"t"}`, deny.URL))); err == nil {
		t.Fatal("401 accepted")
	}
}

func TestLateNonrollingCompletionPreservesNextOverdueOccurrence(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	due1, due2 := now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	c, err := New([]byte(`{"url":"https://donetick.invalid","token":"fixture"}`))
	if err != nil {
		t.Fatal(err)
	}
	k := c.(*Conn)
	due := due1
	k.client.Transport = refTransport(func(*http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"res":[{"id":12,"name":"Daily chore","nextDueDate":%q}]}`, due.Format(time.RFC3339))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	sink := connectortest.New(t, "donetick", "donetick:home")
	env := sink.Env("", nil)
	env.Now = func() time.Time { return now }
	if err := k.sync(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	first := sink.Open(t)
	if len(first) != 1 {
		t.Fatalf("first occurrence: %+v", first)
	}
	// Completing due1 late advances a nonrolling daily chore to due2, still overdue.
	due = due2
	for i := 0; i < 2; i++ {
		if err := k.sync(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		open := sink.Open(t)
		if len(open) != 1 || open[0].ID == first[0].ID || !open[0].DueAt.Equal(due2) || open[0].Count != 1 {
			t.Fatalf("poll %d lost next occurrence: %+v", i, open)
		}
	}
	it, err := sink.Store.Item(context.Background(), first[0].ID)
	if err != nil || it.State != model.ItemResolved {
		t.Fatalf("previous occurrence: %+v %v", it, err)
	}
}

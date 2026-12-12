package donetick

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/lawzava/attn/internal/ref"
)

// Reference checks the object before its history. Missing from an overdue
// list, rescheduled, skipped, and pending approval are not completion.
func (k *Conn) Reference(ctx context.Context, locator string, created time.Time, before ref.Before) ref.Result {
	r, err := ref.Parse("donetick:" + locator)
	if err != nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	path := "/api/v1/chores/" + r.Locator
	code, body, ok := k.refGet(ctx, path, before)
	if !ok {
		return ref.Result{Outcome: ref.Unknown}
	}
	if code == http.StatusNotFound {
		var e struct {
			Error string `json:"error"`
		}
		// A proxy/router 404 is not evidence that a chore disappeared.
		if json.Unmarshal(body, &e) == nil && e.Error == "Chore not found" {
			return ref.Result{Outcome: ref.Unknown, Absent: true}
		}
		return ref.Result{Outcome: ref.Unknown}
	}
	var object struct {
		Res *struct {
			ID json.Number `json:"id"`
		} `json:"res"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &object) != nil || object.Res == nil || string(object.Res.ID) != r.Locator {
		return ref.Result{Outcome: ref.Unknown}
	}
	code, body, ok = k.refGet(ctx, path+"/history", before)
	if !ok || code != http.StatusOK {
		return ref.Result{Outcome: ref.Unknown}
	}
	var history struct {
		Res *[]struct {
			ChoreID     json.Number `json:"choreId"`
			Status      *int        `json:"status"`
			PerformedAt *time.Time  `json:"performedAt"`
		} `json:"res"`
	}
	if json.Unmarshal(body, &history) != nil || history.Res == nil {
		return ref.Result{Outcome: ref.Unknown}
	}
	for _, h := range *history.Res {
		if string(h.ChoreID) != r.Locator || h.Status == nil || *h.Status < 0 || *h.Status > 6 {
			return ref.Result{Outcome: ref.Unknown}
		}
		if *h.Status == 1 {
			if h.PerformedAt == nil {
				return ref.Result{Outcome: ref.Unknown}
			}
			if h.PerformedAt.After(created) {
				return ref.Result{Outcome: ref.Done}
			}
		}
	}
	return ref.Result{Outcome: ref.Open}
}

func (k *Conn) refGet(ctx context.Context, path string, before ref.Before) (int, []byte, bool) {
	if !ref.Wait(ctx, before) {
		return 0, nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.c.URL+path, nil)
	if err != nil {
		return 0, nil, false
	}
	req.Header.Set("secretkey", k.c.Token)
	resp, err := k.client.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	return resp.StatusCode, body, err == nil && len(body) <= 1<<20 && ctx.Err() == nil
}

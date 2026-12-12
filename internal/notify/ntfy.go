// Package notify pushes urgent items to ntfy.
//
// The push names only the kind of item. Summary, actor and account label
// stay in attn: an ntfy server, self-hosted or not, is outside the boundary.
package notify

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lawzava/attn/internal/model"
)

var kindText = map[model.Kind]string{
	model.KindDM: "a direct message", model.KindMention: "a mention", model.KindMail: "an email",
	model.KindInvite: "an invite", model.KindEventSoon: "an event starting soon",
	model.KindEventChanged: "a changed event", model.KindTaskDue: "a chore", model.KindVPSAlert: "a VPS alert",
	model.KindHeartbeatMissed: "a missed heartbeat", model.KindCustom: "an alert",
}

// Ntfy posts to one topic URL.
type Ntfy struct {
	url, token, click string
	client            *http.Client
}

// NewNtfy returns a notifier for https://<server>/<topic>.
func NewNtfy(topicURL, token, ownerOrigin string) *Ntfy {
	return &Ntfy{url: topicURL, token: token, click: strings.TrimRight(ownerOrigin, "/") + "/",
		client: &http.Client{Timeout: 10 * time.Second}}
}

// Notify implements pipeline.Notifier.
func (n *Ntfy) Notify(ctx context.Context, it model.Item) {
	what := kindText[it.Kind]
	if what == "" {
		what = "an item"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, strings.NewReader("Urgent: "+what+" needs you."))
	if err != nil {
		log.Printf("ntfy: %v", err)
		return
	}
	req.Header.Set("Title", "attn")
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "rotating_light")
	if n.click != "/" {
		req.Header.Set("Click", n.click)
	}
	if n.token != "" {
		req.Header.Set("Authorization", "Bearer "+n.token)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		log.Printf("ntfy: item %d: push failed", it.ID)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("ntfy: item %d: status %d", it.ID, resp.StatusCode)
	}
}

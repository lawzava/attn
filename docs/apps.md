# Send alerts from an app

Give each producer its own signing secret, not an owner token or session.
Unlike the legacy `/in/webhook/{sender}` endpoint, the app endpoint requires
a stable group, supports a scoped status read and never returns item IDs.
It does not accept refs, upstream IDs, account overrides or sharing settings.
Webhook credentials and groups do not carry over.

## Server setup

```dotenv
ATTN_APPS=ci:attention,nightly-job:fyi
ATTN_APP_SECRET_CI=<independent random secret>
ATTN_APP_SECRET_NIGHTLY_JOB=<another independent random secret>
```

Generate each value separately with `openssl rand -hex 32`. Use the literal
text, not hex-decoded bytes. Secrets must be at least 32 bytes after trimming
and distinct from all other app, webhook, VPS and Signal signing secrets
and from the Coolify and Donetick path tokens.
Names match `[a-z0-9][a-z0-9-]{0,31}`. Uppercase the name and replace `-`
with `_` for the variable suffix. The value after `:` is the severity ceiling:
`fyi` < `attention` < `urgent`. Restart after changing configuration.

Without `ATTN_APPS` the route is disabled. Configured apps post to the
internal listener by default. To expose **all configured apps** on the owner
listener too, add `app` to `ATTN_PUBLIC_INGEST` (for example,
`ATTN_PUBLIC_INGEST=webhook,app`). Signatures remain mandatory. Use HTTPS
outside a trusted private network. Signing authenticates but does not encrypt.

## CLI

Set `ATTN_URL` to the server origin and inject the app's key as `ATTN_SECRET`
or use `--secret-file /run/secrets/ci` (`ATTN_SECRET` takes precedence).

```sh
export ATTN_URL=http://127.0.0.1:8080
attn-send app --sender ci --op open --group build --id run42.1 \
  --title "Build failed" --severity urgent --link https://ci.example/runs/42 --until 2h
attn-send app --sender ci --op open --group build --id run42.2 --title "Retry failed"
attn-send app --sender ci --op status --group build
attn-send app --sender ci --op resolve --group build --id run42.3
```

`--until` accepts RFC3339 or a positive Go duration. The CLI generates a
random write ID if omitted and keeps it across automatic retries. Supply your
own ID and absolute expiry to replay the same event across restarts. On exit
0 stdout contains the JSON success or duplicate response. Exit 2 means invalid
input, configuration or a permanent refusal (including missing status).
Exit 1 means retries ran out. Default retry window: 3 minutes.

## HTTP contract

`POST /in/app/{sender}` with `Content-Type: application/json`. Send one UTF-8
object of at most 65,536 bytes. Field names are case-sensitive. All values
are nonempty strings. No nulls, duplicate fields, extra fields or trailing JSON.

Examples, one request per line:

```jsonl
{"op":"open","id":"run42.1","group":"build","title":"Build failed","severity":"urgent","link":"https://ci.example/runs/42"}
{"op":"resolve","id":"run42.3","group":"build"}
{"op":"status","group":"build"}
```

* `group` is required for every operation. Use one stable key per alert.
  `id` is required only for writes. Both match `[A-Za-z0-9._:-]{1,128}`.
  Use a fresh ID for every change, unique across all groups and operations
  for that sender. Retrying an ID does not apply changes to the payload.
* `open` requires a nonblank `title` of at most 200 Unicode code points.
  Optional: `severity` (defaults to `fyi`, capped by server configuration),
  `link` (safe `https`, `slack` or `mailto`, at most 2048 bytes),
  `expires_at` (nonzero RFC3339 timestamp). Omit unused fields.
* `resolve` takes only `op`, `group`, `id`. A missing group is a successful
  no-op and does not create an item. `status` takes only `op` and `group`.

Set `X-Attn-Timestamp` to decimal Unix seconds within five minutes of server
time. Set `X-Attn-Signature` to `v1=` followed by the lowercase hex
HMAC-SHA256 of `timestamp + "." + exact body bytes` with the app secret.
Re-sign on retry. Do not reserialize the body after signing.

Python 3, standard library only, using the same environment variables:

```python
import hashlib, hmac, json, os, time, urllib.error, urllib.request

def send(event):
    body = json.dumps(event, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    mac = hmac.new(os.environ["ATTN_SECRET"].strip().encode(),
                   ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(os.environ["ATTN_URL"].rstrip("/") + "/in/app/ci",
        data=body, headers={"Content-Type": "application/json",
                            "X-Attn-Timestamp": ts, "X-Attn-Signature": "v1=" + mac})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 409:
            return json.load(error)
        raise

print(send(dict(op="open", group="build", id="run43.1", title="Build failed")))
print(send(dict(op="status", group="build")))
```

| HTTP | Result |
|---|---|
| 200 | Write: `{"status":"ok"}`. Status: `{"state":"active"}` or `{"state":"resolved"}`. |
| 409 | `{"status":"duplicate"}`. Treat a retried write as delivered. |
| 400 | Invalid JSON, fields or operation. Fix before retrying. |
| 401 | Unknown app, incorrect signature or stale timestamp. |
| 404 | No retained generation for this group, or route unavailable. |
| 413 | Body too large. |
| 429 | Rate limited per sender and client address (2 requests/s, burst 60). |
| 500 | Storage failed. |

Retry network failures, 429 and 5xx with backoff and the same write ID.
Send changes in order. A new `open` updates the active generation, wakes
an acknowledged item and respects snooze. Severity does not decrease within
a generation. Omitting the link clears it. Omitting expiry keeps the previous
expiry. Resolution, owner dismissal or expiry processing
ends that generation. A fresh `open` then starts another.

Status covers only the latest generation of the exact group in `app:<sender>`.
The app sees closure and may infer you chose Done. Done, an app resolution
and expiry (once swept) all report `resolved`. The app cannot see who closed
the item or why. Open, waiting and snoozed items all report `active`, so
status reveals neither reading nor a choice to wait or snooze. The response
includes no sharing flag, timestamp, title, list or global identifier.
Items start private. Only the owner can share an owner-written line.
Titles and links are encrypted at rest. Treat sender, group, ID, severity and
timestamps as **plaintext metadata**. Use opaque keys, never secrets or personal
data. Retention clears content 30 days after resolution and removes old resolved
items and deduplication records on the 90-day retention schedule.

# attn

A private, self-hosted inbox for things that still need you.

Suppose your nightly backup fails three times. You want **one** item, not
three notifications. If the next run succeeds, the item should close even
if you never opened it. If you fix it yourself, you can mark it **Done**.

attn runs as one Go server with SQLite. It's for one owner, not a team
on-call rotation. You can use it with just a script. No mailbox, calendar,
cloud service or AI provider is required.

[Try it](#try-it-locally) · [Self-host and upgrade](docs/deployment.md) ·
[App API](docs/apps.md) · [Connect accounts](docs/owner-setup.md) ·
[Configuration](#configuration) · [Contribute](CONTRIBUTING.md) ·
[Security](SECURITY.md) · [MIT license](LICENSE)

<img src="docs/images/inbox.png" width="640" alt="The demo inbox with three sample items. A failed nightly backup is marked urgent and shows 3 updates in one item, above a Slack message and a calendar invite.">

## Try it locally

With Git and Go 1.27.5 or newer:

```sh
git clone https://github.com/lawzava/attn.git
cd attn
go run . demo
```

Open the printed **localhost** URL on the same computer. Use the one-time
code to create a passkey. The demo uses a temporary database and sample
items, not your configured accounts. It cannot connect to external sources.
Stop it with Ctrl+C. The demo and the local Docker example both register
passkeys under `localhost`. Remove the demo passkey afterwards so you
don't accidentally choose it when signing in to your permanent inbox.

Both localhost examples need a browser that accepts secure cookies on
`http://localhost`. Passkey sign-in was tested in Chromium with a virtual
authenticator. If your browser returns you to sign-in, try Chromium or
serve a persistent instance over HTTPS.

1. Pick **Later** on an item. Wait for the next update, or **Snooze** to
   keep it out of the inbox until a specific time. Try **Return to inbox**.
2. In a second terminal in this checkout, paste the complete command
   printed by the demo. It checks the `backup` group. Run it again with
   `--op status` changed to `--op resolve`. Refresh the inbox and find
   the backup under **Done**.

## Choose an input

| What you have | Where to start | How an item closes |
|---|---|---|
| An app, script or CI job | [App API and CLI](docs/apps.md), including a Python example | The app resolves its own group, the item expires, or you choose Done |
| A mailbox, calendar, chat account or chore list | **Sources** in the owner UI, then [connector setup](docs/owner-setup.md) | Depends on the source, e.g. a chore is no longer overdue |
| A trusted automation following work across systems | [Source references](#source-references-and-expiry) | attn checks the linked mail, chore, issue or PR |
| A host or scheduled job | [Host commands](#commands) and heartbeat checks | Recovery or the next successful heartbeat |

Prefer the app API for new integrations. Give each app a separate key.
It can check whether its own group is active or resolved, not read the
inbox. **Done** is visible as resolved, so the app may infer you closed an
item. Reading it, snoozing it or waiting for new activity gives no receipt.
Legacy webhooks with references can close items across accounts. Use them
only for trusted producers.

## What leaves the inbox?

- **Household feed:** Opt in one item at a time. Readers see your note,
  item ID, type, priority and arrival time, not the original title or link.
  Even with no shared items, readers see service health and which source
  types are stale. Owner counts are off by default.
- **Free/busy links:** Anyone with the link can see your name, time zone,
  busy times and last refresh, not event titles or guests. Choose specific accounts or
  explicitly include all current and future ones. Revoke links in **Sharing**.
- **Push:** Optional ntfy notifications describe the kind of urgent item,
  not its summary. Source checks contact the services you configure.

## Run a persistent instance

See [deployment](docs/deployment.md) for HTTPS, host monitoring, backups
and restore. **Upgrading?** Check the [changed defaults](docs/deployment.md#upgrade-and-rollback)
before starting a new image.

Example for a single computer with Docker and OpenSSL. Run from the
repository root. Choose a new volume name for a fresh installation.
Keep the master key outside the repo and back it up separately. Losing
the key makes encrypted data unreadable. Never generate a replacement
for an existing volume.

```sh
docker build -t attn:local .
umask 077
mkdir -p "$HOME/.config/attn"
(set -C; openssl rand -hex 32 > "$HOME/.config/attn/master.key")
```

```sh
export ATTN_MASTER_KEY="$(cat "$HOME/.config/attn/master.key")"
docker run -d --name attn-local --restart unless-stopped \
  -p 127.0.0.1:8081:8081 -p 127.0.0.1:8080:8080 \
  -v attn-local-data:/data -e ATTN_MASTER_KEY \
  -e ATTN_RP_ID=localhost -e ATTN_ORIGIN=http://localhost:8081 \
  -e ATTN_TIMEZONE=UTC attn:local
docker exec attn-local /app/server enroll
```

Open `http://localhost:8081/enroll` on that computer and enter the code.
For apps, configure [sender keys](docs/apps.md) when starting the container
and set `ATTN_URL=http://127.0.0.1:8080` on the sending host. For other
hosts use HTTPS and a stable hostname from the start. Passkeys are tied
to the relying party, not portable between unrelated domains.

## Listeners

| Default port | Purpose | Access |
|---|---|---|
| 8080 | Internal ingest, `GET /v1/household` and health | Signed requests or producer-specific path tokens for ingest, scoped bearer token for the feed |
| 8081 | Inbox, Sources, Sharing, published calendars, optional ingest | Passkey for the owner, secret link for a calendar, producer authentication for enabled ingest routes |

Keep the internal port private. Only expose the owner listener behind
HTTPS outside localhost. Set `ATTN_PUBLIC_INGEST` only for producers that
need this second route. Requests still need their own credentials.

## Data and security

- Observations keep at most a 200-character summary; raw payloads, bodies and
  attachments are never stored.
- AES-256-GCM on credentials, refresh tokens, actor and summary fields, each
  bound to its column. The key is `ATTN_MASTER_KEY`, provided through the
  environment. Keep it separate from the database volume.
- Source-reference locators are sealed too. Mail correlation keys and IMAP
  thread roots use domain-separated HMAC-SHA256 identities derived from the
  master key. New Message-IDs never appear in plaintext database columns.
  An unkeyed hash would allow guesses from a database copy. Sealed locators
  let the checker search upstream without storing a recoverable plaintext key.
- Content is purged 30 days after an item resolves; dedup keys after 90 days.
  `server purge --account X` removes one account entirely.
- `VACUUM INTO /data/backup/attn.db` daily at the configured local time.
  Back this copy up off-host. `server verify-backup <path>` proves a copy
  decrypts with the current key.
- Logs carry ids, counts and errors only. `TestLogsCarryNoContent` greps them.
- Links render only for `https:`, `slack:` and `mailto:`.

## Commands

These are separate examples, not a setup script. `purge` deletes an account.
For `creds set`, prefer piping JSON from a password manager. If you use
`creds.json`, keep it outside the checkout and delete it after import.

```sh
docker exec <c> /app/server enroll                      # one-time passkey code
docker exec -i <c> /app/server creds set imap:mailbox < creds.json
docker exec <c> /app/server accounts enable imap:mailbox
docker exec <c> /app/server token create --principal kitchen
docker exec <c> /app/server purge --account slack:acme
docker exec <c> /app/server verify-backup /data/backup/attn.db
```

`attn-send` (in the image at `/app/attn-send`) signs host events. Set
`ATTN_SECRET` to the server's `ATTN_VPS_SECRET` or use the
[sender files](docs/deployment.md#host-monitoring). These are separate
from app keys. Set `ATTN_URL` explicitly: the CLI fallback uses port
7800, not the server's default internal port 8080.

```sh
export ATTN_URL=http://127.0.0.1:8080
attn-send alert --name vps-backup.service --severity urgent --summary "vps-backup failed"
attn-send heartbeat --name vps-backup
attn-send resolve --name vps-backup.service
attn-send disk --path / --warn 85 --crit 95
attn-send alert --name reply-needed --summary "Reply needed" --ref 'mail:<message@example.com>' --until 48h
attn-send session --name review --summary "Review PR" --ref github:owner/repo/123 --until 24h
attn-send resolve --ref 'mail:message@example.com' --ref github:owner/repo/123
```

### Source references and expiry

`alert`, `session` and `webhook` accept repeatable `--ref` and optional
`--until`. Expiry accepts RFC3339 or a positive Go duration, such as `48h`.
The server's existing minute sweep resolves expired items, including parked
ones. Expiry does not change anything upstream.

Each delivery accepts at most eight references, each at most 256 bytes,
printable and without whitespace. Supported forms:

| Reference | Identity and completion |
|---|---|
| `mail:<message@example.com>` | Message-ID, with optional angle brackets. The domain is lowercased; the local part remains case-sensitive. Resolves once attn has seen the mail in a watched folder, then sees it gone from all enabled accounts' watched folders. A typo, wrong folder or not-yet-delivered mail stays unknown. Read-only EXAMINE and envelope fetches; Seen alone does not resolve a reference item. |
| `donetick:123` | Positive chore id. Done after a history entry with completed status occurs after the latest explicit reference raise, without requiring prior presence. A definitive object-not-found 404 resolves only after attn previously checked the attachment as open. Rescheduling, skipping and disappearance from the overdue list do not count. Versions that return 500 for missing chores leave deleted chores unknown. |
| `github:owner/repo/123` | Issue or pull request number. `owner/repo#123` also works. Owner/repository names are lowercased and leading zeroes are removed from numbers. Closed issues and closed or merged pull requests are done. |

References correlate globally across producer accounts through
`ref:<scheme>:<normalized locator>` keys. Mail uses the keyed digest in place
of the locator. IMAP mail gets the same correlation key from its envelope
when available. Native Donetick occurrences keep separate chore-id/due-date
identities and do not correlate by reference. Native read/overdue
reconciliation cannot resolve items with explicit references;
the reference checker must confirm completion.

The checker runs at startup and every ten minutes. It reads existing enabled
IMAP and Donetick accounts and optional `github:<label>` token accounts.
Missing or disabled accounts, failed authentication, network errors, timeouts,
rate limits and unreadable responses mean unknown and leave items unchanged.
GitHub 404s also mean unknown because private repositories can hide behind them.
Mail and Donetick require all enabled accounts to agree before marking done.
Use one Donetick installation when chore ids can overlap between installations.

Checks cover open, acknowledged and snoozed items. A pass reads at most 60
references, checks at most 20 per source, and lasts at most two minutes.
Each reference has a 20-second timeout. Requests use a separate one-request
per-second budget per source, with a burst of two. At most eight enabled
accounts are consulted per source; more accounts produce unknown. Backlogs
continue from the previous pass. Sources shows each scheme's last successful
check and content-free error status. Completion goes through the normal
pipeline and records `upstream resolved <scheme>` in the audit log.
Each completion applies only to the checked reference attachments. Alerts
created or explicitly reattached during a check wait for a fresh check.
Prior open presence persists across restarts for each attachment generation.
Every explicit re-raise resets that proof. New attachments never inherit it.
Closed GitHub issues or pull requests need no prior open check.

Manual `resolve --ref` closes every unresolved item matching any supplied
reference, across accounts. `resolve --name` still closes a named host alert.
Every invocation gets a fresh idempotency id by default; retries keep it.
Do not reuse the alert's `--id` for a resolve.

Signed VPS events and custom webhooks accept `refs` and an RFC3339
`expires_at` timestamp. A webhook with `state: "resolved"` and `refs` resolves
all matching unresolved items, even those raised by another account:

```json
{"id":"new-delivery-id","state":"resolved","refs":["github:owner/repo/123"]}
```

Reference rows and their sealed locators are deleted with items by account
purge and the existing 90-day retention sweep. Existing pre-upgrade IMAP
thread keys are not rewritten; newly stored thread roots use HMAC identities.

## Configuration

Configuration errors are reported together at startup. The examples below
assume the default data directory and ports.

| Variable | Default | Notes |
|---|---|---|
| `ATTN_MASTER_KEY` | required | 32 bytes, base64 or hex |
| `ATTN_DATA_DIR` | `/data` | existing writable directory for SQLite and backups |
| `ATTN_INTERNAL_PORT`, `ATTN_OWNER_PORT` | `8080`, `8081` | internal and owner listeners |
| `ATTN_RP_ID`, `ATTN_ORIGIN` | required | passkey relying party, e.g. `inbox.example.org`, `https://inbox.example.org` |
| `ATTN_PUBLIC_INGEST` | empty | `/in/` endpoints also served on the owner listener: `app`, `vps`, `webhook`, `signal`, `coolify` |
| `ATTN_TAILSCALE_LOGIN` | empty | require this `Tailscale-User-Login` on the owner listener |
| `ATTN_OWNER_NAME`, `ATTN_OWNER_COUNTS` | `Owner`, `false` | counts in the household feed only when true |
| `ATTN_HOUSEHOLD_MAX` | 5 | feed is truncated server side |
| `ATTN_VPS_SECRET` | empty | HMAC for `/in/vps` (`attn-send`) |
| `ATTN_VPS_NAME`, `ATTN_COOLIFY_NAME` | `default`, `default` | stable account suffixes for host and Coolify correlations |
| `ATTN_COOLIFY_TOKEN` | empty | path token for `/in/coolify/{token}` |
| `ATTN_DONETICK_HOOK_TOKEN` | empty | path token for `/in/donetick/{token}` (refetch only) |
| `ATTN_SIGNAL_SECRET` | empty | HMAC for `/in/signal` |
| `ATTN_APPS` | empty | `name:max-severity,...` plus `ATTN_APP_SECRET_<NAME>`. See [app contract](docs/apps.md). |
| `ATTN_WEBHOOK_SENDERS` | empty | `name:max-severity,...` plus `ATTN_WEBHOOK_SECRET_<NAME>` |
| `ATTN_HEARTBEATS` | empty | `name:duration,...`, e.g. `vps-backup:26h` |
| `ATTN_REF_CHECK_EVERY` | `10m` | source-reference check interval, from `1m` to `24h` |
| `ATTN_BACKUP_AT`, `ATTN_TIMEZONE` | `03:00`, `UTC` | local backup time and IANA time zone |
| `ATTN_NTFY_URL`, `ATTN_NTFY_TOKEN` | empty | push for new urgent items; carries no content |
| `ATTN_SCORER` | `off` | `off`, `shadow`, `apply`; no provider is wired in |

Connector accounts (`imap:*`, `caldav:*`, `ics:*`, `gcal:*`, `slack:*`,
`donetick:*`, `telegram:*`, `github:*`) are created with `creds set` or the Sources page.
CLI-created accounts start disabled. Guided forms can opt into starting after
saving; the GitHub form defaults to off. GitHub accounts only serve reference
checks. Formats are in [docs/owner-setup.md](docs/owner-setup.md).

## Development

```sh
go test -race ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
docker build .
```

CI runs gofmt, tidy check, vet, staticcheck, govulncheck, race tests, build
and a Docker build.

## Optional pieces

- **Telegram** (`telegram:*`): a bot attached to a Telegram Business account
  reads private chats; only the owner's business connection is used.
- **Signal**: a sidecar contract on `/in/signal` and a signal-cli relay in
  `attn-send relay-signal`; see [Signal setup](docs/signal.md).
- **ntfy**: `ATTN_NTFY_URL` pushes "Urgent: a direct message needs you"
  for new urgent items, never the content.
- **Free/busy links**: the Sharing page creates `/busy/<token>` links that
  show 14 days of merged busy times from enabled calendars, or from the ones
  chosen for that link, nothing else. `/busy/<token>/calendar.ics` serves the
  same blocks as a calendar feed; `deploy/apps-script/busy-mirror.gs` copies
  them into a Google work calendar (owner setup §14).
- **LLM scorer**: `internal/scorer` defines the interface and a no-op
  implementation. `ATTN_SCORER=shadow` records scores without changing
  severity; `apply` moves severity only within the rules' floor and ceiling.
  A scorer cannot change visibility. No provider is wired in.

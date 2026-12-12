# Owner setup

Start with a [persistent instance](deployment.md). The demo cannot connect
accounts. For a script or job, use the [app API](apps.md) instead of
connecting an account.

Open **Sources** on your own instance. Choose one service. Check the
destination before you enter credentials. Testing sends credentials to that
service. You can save without testing and clear the option to start syncing.
Use dedicated, read-only credentials where possible. Never paste secrets into chat.

Paste the JSON below into the form's **Advanced** box or pipe it from
a password manager to `docker exec -i <container> /app/server creds set <account>`.
If you use a temporary credentials file, delete it after import.

Use `docker ps` to find your container name. Replace `<c>` below with
that name. CLI-created accounts start disabled. Guided forms can start after saving;
GitHub defaults to disabled. Enable an account on the Sources page, or with
`docker exec <c> /app/server accounts enable <account>`.

---

## 1. Save `ATTN_MASTER_KEY` in your password manager

- **What:** copy the `ATTN_MASTER_KEY` value from the attn app's environment
  variables into your password manager.
- **Why:** it encrypts every credential, refresh token, sender name and summary.
  You need the same key to read a restored database. Back it up separately
  from the database, including if you use a managed container host.

## 2. Enroll your passkey

- **What:** create the owner passkey on your phone or laptop.
- **Why:** the inbox needs a passkey session.
- **Where:** on your Docker host, then in a browser on the device that should hold the
  passkey:
  ```sh
  sudo docker exec <c> /app/server enroll
  ```
  Open `/enroll` on your instance, paste the code
  (valid 15 minutes, works once) and follow the passkey prompt. Repeat for a
  second device to have a spare.

## 3. Keep your passkeys safe

- **What:** register a passkey on two devices you control.
- **Why:** the passkey protects your inbox. Protect access to the server too.
  An administrator can print a new enrollment code.
- **Where:** after enrolling, sign out all other sessions if a device is
  lost: `sudo docker exec <c> /app/server sessions revoke`. To remove every
  passkey and enroll again: `sudo docker exec <c> /app/server passkeys reset`.

## 4. mailbox.org: IMAP-only app password

- **What:** an application password that only allows IMAP.
- **Why:** attn reads INBOX headers read-only (EXAMINE, BODY.PEEK). It never
  needs SMTP, CalDAV or your account password.
- **Where:** <https://login.mailbox.org> → Settings → Security → Application
  passwords → Add → type IMAP. Name it `attn`.
- **Draft** (`imap:mailbox`):
  ```json
  {
    "host": "imap.mailbox.org:993",
    "username": "user@example.org",
    "password": "<the app password>",
    "folder": "INBOX",
    "vip": ["alerts@example.org", "@team.example.org"]
  }
  ```
  `vip` lists senders whose mail is raised to attention even from a mailing
  list. Use `@domain` for a whole domain.
  ```sh
  sudo docker exec -i <c> /app/server creds set imap:mailbox
  ```
  For a Slack workspace whose API is blocked, turn on Slack email
  notifications to this mailbox; attn raises them as DMs and mentions.

  A `mail:` reference resolves once attn has seen the mail in a watched folder,
  then sees it gone from all enabled IMAP accounts' watched folders. A typo,
  wrong folder or not-yet-delivered message stays unknown and leaves the alert
  unchanged. Seen alone does not count. Presence persists across restarts for
  that attachment, but a new attachment or explicit re-raise needs a new check.

## 5. Donetick: read-only user and token

- **What:** a separate Donetick user `attn` in your circle, as a member, and
  its access token.
- **Why:** attn only reads chores. A member token cannot act as anyone else,
  so you do not need an administrator token. Donetick's own webhook is unsigned, so it
  only triggers a refetch.
- **Where:** your Donetick instance → Settings → Circle → invite
  `attn` as Member. Sign in as `attn` → Settings → Access Token → Generate.
  Find your own user id in Settings → Profile (or leave `assignee_id` at 0 to
  see every overdue chore).
- **Draft** (`donetick:home`):
  ```json
  {
    "url": "https://chores.example.org",
    "token": "<attn user's access token>",
    "assignee_id": 0,
    "web_url": "https://chores.example.org"
  }
  ```
  Replace both example addresses with your server's URLs. For instant
  refetches, configure a webhook to the internal listener reachable from
  Donetick. For example, on a private Docker network with a service named
  `attn`, use `http://attn:8080/in/donetick/<ATTN_DONETICK_HOOK_TOKEN>`.

  Explicit `donetick:` references require a completed history entry after the
  latest reference raise, without requiring prior presence. A structured
  object-not-found 404 resolves only after attn checked that attachment as open.
  Deletion on the first check stays unknown. New attachments and explicit
  re-raises reset prior presence. Some Donetick versions return 500 for missing
  chores; deleted chores then stay unknown. A 500 never proves completion.
  Native overdue occurrences remain separate by chore id and due date, without
  reference correlation.

## 6. Google Calendar: OAuth client per org (Production)

- **What:** an OAuth client of type Web application, with the consent screen
  set to Internal (Workspace org) or In production (personal Google).
- **Why:** in Testing, refresh tokens expire after 7 days and the connector
  stops. attn asks only for `calendar.events.readonly` and
  `calendar.calendarlist.readonly`.
- **Where:** <https://console.cloud.google.com/apis/credentials> in a project
  owned by that org:
  1. APIs & Services → Library → enable **Google Calendar API**.
  2. OAuth consent screen → User type **Internal** for a Workspace org
     (no verification needed). For a personal account choose External and
     press **Publish app**; you will see an "unverified app" warning once.
  3. Credentials → Create credentials → OAuth client ID → **Web application**.
     Name `attn`. Authorized redirect URI:
     `https://inbox.example.org/oauth/google/callback` (replace the example
     origin with your own, including its port if nonstandard).
- **Draft** (`gcal:<org>`, e.g. `gcal:work`):
  ```json
  {
    "client_id": "<...apps.googleusercontent.com>",
    "client_secret": "<client secret>",
    "calendars": ["primary"]
  }
  ```
  Save it on the Sources page, press **Connect account**, approve in Google,
  then **Enable**. Connect one account at a time.

## 7. Slack: one app per workspace

- **What:** a custom Slack app created inside each workspace, installed to
  your user, with Socket Mode.
- **Why:** user-token events deliver your DMs and group DMs; `search.messages`
  finds mentions. No public URL is needed with Socket Mode.
- **Where:** <https://api.slack.com/apps?new_app=1> → From a manifest → pick
  the workspace → paste the manifest below → Create. Then:
  1. Basic Information → App-Level Tokens → Generate, scope
     `connections:write` → copy the `xapp-` token.
  2. Install App → Install to Workspace → copy the User OAuth Token (`xoxp-`).
- **Manifest** (change the name per workspace):
  ```yaml
  display_information:
    name: attn inbox
    description: Private attention inbox
  features:
    bot_user:
      display_name: attn
      always_online: false
  oauth_config:
    scopes:
      user:
        - im:history
        - im:read
        - mpim:history
        - mpim:read
        - search:read
        - users:read
      bot:
        - users:read
  settings:
    event_subscriptions:
      user_events:
        - message.im
        - message.mpim
    interactivity:
      is_enabled: false
    org_deploy_enabled: false
    socket_mode_enabled: true
    token_rotation_enabled: false
  ```
- **Draft** (`slack:<workspace>`):
  ```json
  { "app_token": "xapp-...", "user_token": "xoxp-...", "team_url": "https://<workspace>.slack.com" }
  ```

## 8. Coolify notification channel

- **What:** Coolify's Webhook notification channel pointing at attn.
- **Why:** deploy failures, backup failures and unreachable servers become
  items. Configure heartbeats separately to detect missed runs.
- **Where:** configure `ATTN_COOLIFY_TOKEN`. If Coolify needs the owner
  listener, include `coolify` in `ATTN_PUBLIC_INGEST`. Use your own origin
  in `https://inbox.example.org/in/coolify/<ATTN_COOLIFY_TOKEN>`. To check it,
  Coolify dashboard → Notifications → Webhook → **Send test**: an FYI item
  "This is a test webhook notification from Coolify" appears in attn.

## 9. Telegram (optional)

- **What:** a bot connected to your Telegram Business account.
- **Why:** Business connections deliver your private chats to the bot. This
  requires Telegram Premium.
- **Where:** <https://t.me/BotFather> → `/newbot` → copy the token. In
  Telegram → Settings → Telegram Business → Chatbots → add the bot, with
  access to the chats you want.
- **Draft** (`telegram:me`):
  ```json
  { "bot_token": "<bot token>", "owner_id": 12345 }
  ```

  Replace `12345` with your numeric Telegram user ID.

## 10. Signal (optional)

Set up the [Signal relay](signal.md) separately from the server.

## 11. Share your busy times

- **What:** a link that shows when you are busy for the next two weeks, as a
  page and as a calendar feed (`<link>/calendar.ics`).
- **Why:** people can pick a time without seeing what you do or with whom.
  It shows only merged busy intervals from your enabled calendars (Google,
  mailbox.org, feed links), or only the calendars you tick for that link.
- **Where:** open **Sharing**, name the link, then choose its lifetime.
  Choose specific calendar accounts and tick at least one, or explicitly
  include all enabled calendars, even ones added later. Choose **Create link**.
  Copy it now. It is shown once. Revoke it on the same page.
- Treat the URL as a secret. Anyone with the link can read the published times.

## 12. mailbox.org calendar (CalDAV)

- **What:** an app password allowed for CalDAV, entered on Sources → Add a
  source → mailbox.org calendar.
- **Why:** invites you have not answered, events starting within 10 minutes,
  and changes to today's events. attn only reads.
- **Where:** <https://login.mailbox.org> → Settings → Security → Application
  passwords → add "attn calendar" with CalDAV/CardDAV access only.
- **Draft** (`caldav:mailbox`):
  ```json
  { "username": "user@example.org", "password": "<app password>", "url": "https://dav.mailbox.org/caldav/" }
  ```

## 13. Any calendar by private feed link (Google without OAuth)

- **What:** the calendar's private iCal link, entered on Sources → Add a
  source → Calendar feed (ICS link).
- **Why:** no Google Cloud project or consent screen. It is polled every 5
  minutes instead of synced, and work accounts may have the link disabled.
- **Where:** Google Calendar → Settings → the calendar → Integrate calendar →
  Secret address in iCal format (<https://calendar.google.com/calendar/r/settings>).
  The link is a password; attn stores it encrypted.
- **Draft** (`ics:google`):
  ```json
  { "url": "https://calendar.example.org/private/feed.ics", "emails": ["user@example.org"] }
  ```

## 14. Block work time from personal events (Google mirror)

- **What:** an Apps Script in your work Google account that copies your
  personal busy times into its primary calendar as private "Busy" events.
- **Why:** colleagues' "Find a time" and availability checks read only your
  work primary calendar. A shared or subscribed calendar does not block time
  there. The copies carry times only, never titles, places or guests.
- **Where:**
  1. In attn, add and enable your personal calendar (§12 or §13).
  2. **Sharing** → name "Work mirror" → until
     revoked → choose specific accounts → tick only your personal calendars, never the Google calendar
     the script writes to → **Create link**. Copy the **Calendar feed** link.
  3. Signed in to the work account: <https://script.google.com> → **New
     project** → name it "attn busy mirror" → replace `Code.gs` with
     [`deploy/apps-script/busy-mirror.gs`](../deploy/apps-script/busy-mirror.gs).
  4. **Project settings** (gear) → **Script properties** → add
     `ATTN_FEED_URL` = the calendar feed link → **Save**.
  5. Editor → pick the function `install` → **Run** → allow the Calendar,
     external request and trigger permissions only after reviewing the script
     and confirming that your organization allows this integration.
  6. Check: the work calendar shows "Busy" blocks, and **Executions** lists
     a `sync` run every 15 minutes.
- **Timing:** a personal change reaches the work calendar within about 20
  minutes (attn caches 5 minutes, the trigger runs every 15).
- **Failures:** when attn is down or the link is revoked, the copies stay as
  they were and Apps Script emails you the failed run. Errors never contain
  the link.
- **Stop:** run `uninstall` in the editor (removes the trigger and every
  copy it made within a year of today), then revoke the link in attn.
- **Known:** if the work Google calendar is also an attn source, attn sees
  the "Busy" copies too, so a personal event can raise two "starting soon"
  items.

## 15. GitHub references (optional, disabled by default)

Create a fine-grained personal access token at
<https://github.com/settings/personal-access-tokens/new>.
Select only the repositories that references need. Grant Issues: Read-only,
Pull requests: Read-only, and Metadata: Read-only. Do not grant write access.
attn cannot reduce the permissions of an overprivileged token.

On Sources, choose GitHub references, name the account, and paste the token.
The form starts with syncing off. Save, then enable the account when ready.
The connection test reads `/user`; checks read issue state, which also covers
pull requests. attn makes no GitHub writes and stores no issue or PR content.

CLI format (`github:work`):

```json
{"token":"<fine-grained read-only token>"}
```

```sh
docker exec -i <c> /app/server creds set github:work < creds.json
docker exec <c> /app/server accounts enable github:work
```

Send `--ref github:owner/repo/123` on an alert, session or custom webhook.
Closed or merged means done, without requiring a prior open check.
No enabled account, denied access and GitHub
404s mean unknown, so the alert stays unchanged. Sources lists the reference
checker's last successful check and any content-free failure status.

package main

import (
	"strings"

	"github.com/lawzava/attn/internal/connector/caldav"
	"github.com/lawzava/attn/internal/connector/donetick"
	"github.com/lawzava/attn/internal/connector/gcal"
	"github.com/lawzava/attn/internal/connector/githubc"
	"github.com/lawzava/attn/internal/connector/icsfeed"
	"github.com/lawzava/attn/internal/connector/imapc"
	"github.com/lawzava/attn/internal/connector/slackc"
	"github.com/lawzava/attn/internal/connector/telegram"
	"github.com/lawzava/attn/internal/web"
)

const slackManifest = `display_information:
  name: attn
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
`

// sourceTypes is the copy and form for each "Add a source" page.
func sourceTypes(cfg *Config) []web.SourceType {
	origin := strings.TrimRight(cfg.Origin, "/")
	return []web.SourceType{
		{
			ID: "github", Name: "GitHub references", Summary: "Read-only issue and pull request state for source references. No repository content is stored.",
			LabelDefault: "work", StartDisabled: true,
			Steps: []web.Step{
				{Text: "Create a fine-grained personal access token. Select only the repositories you need. Grant Issues: Read-only and Pull requests: Read-only, with Metadata: Read-only.", LinkText: "GitHub token settings", Link: "https://github.com/settings/personal-access-tokens/new"},
				{Text: "Save the token here, then explicitly enable this account when ready. References use github:owner/repo/number for both issues and pull requests."},
			},
			Fields: []web.Field{{Key: "token", Label: "Read-only token", Kind: web.KindSecret, Required: true}},
			Check:  githubc.Check,
		},
		{
			ID: "imap", Name: "Email (mailbox.org)", Summary: "New mail in your inbox. Read-only: attn never marks anything read.",
			LabelDefault: "mailbox",
			Steps: []web.Step{
				{Text: "Sign in to mailbox.org, then Settings → Security → Application passwords.", LinkText: "mailbox.org", Link: "https://login.mailbox.org"},
				{Text: "Add a password named \"attn\" and allow IMAP only. Copy it into the form below."},
			},
			Fields: []web.Field{
				{Key: "username", Label: "Email address", Placeholder: "you@example.org", Required: true},
				{Key: "password", Label: "App password (IMAP only)", Kind: web.KindSecret, Required: true},
				{Key: "vip", Label: "VIP senders", Kind: web.KindList, Placeholder: "boss@example.com\n@family.example.org",
					Help: "One per line. Their mail is raised to Attention, even from mailing lists. @domain matches a whole domain."},
				{Key: "host", Label: "IMAP server", Default: "imap.mailbox.org:993", Required: true},
				{Key: "folder", Label: "Folder", Default: "INBOX", Required: true},
			},
			Check: imapc.Check,
		},
		{
			ID: "caldav", Name: "mailbox.org calendar", Summary: "Invites to answer, events starting soon, and changes to today, from your mailbox.org calendars. Read-only.",
			LabelDefault: "mailbox",
			Steps: []web.Step{
				{Text: "Sign in to mailbox.org, then Settings → Security → Application passwords.", LinkText: "mailbox.org", Link: "https://login.mailbox.org"},
				{Text: "Add a password named \"attn calendar\" and allow CalDAV/CardDAV (calendar and contacts) only. Copy it into the form below."},
			},
			Fields: []web.Field{
				{Key: "username", Label: "Email address", Placeholder: "you@example.org", Required: true},
				{Key: "password", Label: "App password (CalDAV)", Kind: web.KindSecret, Required: true},
				{Key: "calendars", Label: "Only these calendars", Kind: web.KindList, Help: "Calendar names, one per line. Empty reads every calendar."},
				{Key: "emails", Label: "Your other addresses", Kind: web.KindList, Help: "Aliases invites may be sent to, one per line. Your email address above is always included."},
				{Key: "url", Label: "CalDAV address", Default: caldav.DefaultURL, Required: true},
			},
			Check: caldav.Check,
		},
		{
			ID: "ics", Name: "Calendar feed (ICS link)", Summary: "Any calendar with a private feed link: Google without OAuth, iCloud, Outlook. Polled every 5 minutes, read-only.",
			LabelDefault: "google", LabelHelp: "Short name for this calendar, e.g. google, family or icloud.",
			Steps: []web.Step{
				{Text: "Google: open Calendar settings, pick the calendar on the left, then Integrate calendar → Secret address in iCal format → copy. Work accounts may hide it if the admin disabled it.", LinkText: "Google Calendar settings", Link: "https://calendar.google.com/calendar/r/settings"},
				{Text: "iCloud: Calendar → share the calendar → Public Calendar → copy the webcal link. Outlook: Settings → Calendar → Shared calendars → Publish → copy the ICS link."},
				{Text: "The link works like a password: anyone who has it can read the calendar. attn stores it encrypted and never shows it again."},
			},
			Fields: []web.Field{
				{Key: "url", Label: "Private feed link", Kind: web.KindSecret, Placeholder: "https://calendar.google.com/calendar/ical/…/private-…/basic.ics", Required: true},
				{Key: "emails", Label: "Your addresses in this calendar", Kind: web.KindList, Placeholder: "you@example.org",
					Help: "Used to find invites you have not answered. One per line."},
			},
			Check: icsfeed.Check,
		},
		{
			ID: "donetick", Name: "Donetick chores", Summary: "Your overdue chores. Read-only.",
			LabelDefault: "home",
			Steps: []web.Step{
				{Text: "In your Donetick settings, invite a new user \"attn\" to your circle as a Member (not an admin)."},
				{Text: "Sign in as attn → Settings → Access Token → Generate. Copy the token."},
				{Text: "Optional: find your own user id in your profile, so only your chores show."},
			},
			Fields: []web.Field{
				{Key: "token", Label: "Access token of the attn user", Kind: web.KindSecret, Required: true},
				{Key: "assignee_id", Label: "Your Donetick user id", Kind: web.KindNumber, Help: "Empty shows every overdue chore in the circle."},
				{Key: "url", Label: "Your Donetick address", Placeholder: "https://chores.example.org", Help: "Testing sends the token to this server. Check the address first.", Required: true},
				{Key: "web_url", Label: "Link items to", Placeholder: "https://chores.example.org"},
			},
			Check: donetick.Check,
		},
		{
			ID: "gcal", Name: "Google Calendar (OAuth)", Summary: "Events and invitations from selected calendars, read-only. Use a calendar feed instead to skip OAuth.",
			LabelDefault: "work", LabelHelp: "One per Google account or org, e.g. work or personal.",
			Steps: []web.Step{
				{Text: "Open Google Cloud in a project that belongs to this account or org.", LinkText: "Cloud console", Link: "https://console.cloud.google.com/apis/credentials"},
				{Text: "Enable the Google Calendar API.", LinkText: "Calendar API", Link: "https://console.cloud.google.com/apis/library/calendar-json.googleapis.com"},
				{Text: "OAuth consent screen: choose Internal for a Workspace org; for a personal account choose External and press Publish app (in Testing, access stops after 7 days).", LinkText: "Audience", Link: "https://console.cloud.google.com/auth/audience"},
				{Text: "Credentials → Create credentials → OAuth client ID → Web application. Add the redirect URI below, then copy the client ID and secret."},
				{Text: "After saving, Google asks you to approve read-only calendar access."},
			},
			SnippetLabel: "Authorized redirect URI:",
			Snippet:      origin + gcal.CallbackPath,
			Fields: []web.Field{
				{Key: "client_id", Label: "Client ID", Placeholder: "…apps.googleusercontent.com", Required: true},
				{Key: "client_secret", Label: "Client secret", Kind: web.KindSecret, Required: true},
				{Key: "calendars", Label: "Calendars", Kind: web.KindList, Default: "primary", Help: "Calendar ids, one per line. primary is your main calendar."},
			},
			Check:      gcal.Check,
			ConnectURL: "/oauth/google/start",
		},
		{
			ID: "slack", Name: "Slack workspace", Summary: "Your DMs and group DMs, and mentions anywhere. One app per workspace.",
			LabelDefault: "acme", LabelHelp: "The workspace's short name, e.g. acme for acme.slack.com.",
			Steps: []web.Step{
				{Text: "Create a new app in this workspace: From a manifest → pick the workspace → paste the manifest below → Create.", LinkText: "Slack apps", Link: "https://api.slack.com/apps?new_app=1"},
				{Text: "Basic Information → App-Level Tokens → Generate, with scope connections:write. Copy the xapp- token."},
				{Text: "Install App → Install to Workspace → Allow. Copy the User OAuth Token (xoxp-)."},
			},
			SnippetLabel: "App manifest (YAML):",
			Snippet:      slackManifest,
			Fields: []web.Field{
				{Key: "app_token", Label: "App-level token", Placeholder: "xapp-…", Kind: web.KindSecret, Required: true},
				{Key: "user_token", Label: "User OAuth token", Placeholder: "xoxp-…", Kind: web.KindSecret, Required: true},
				{Key: "team_url", Label: "Workspace address", Placeholder: "https://acme.slack.com", Help: "Used for links; found automatically when empty."},
			},
			Check: slackc.Check,
		},
		{
			ID: "telegram", Name: "Telegram (Business)", Summary: "Private chats through a Telegram Business chatbot. Needs Telegram Premium.",
			LabelDefault: "me",
			Steps: []web.Step{
				{Text: "Create a bot with BotFather (/newbot) and copy its token.", LinkText: "BotFather", Link: "https://t.me/BotFather"},
				{Text: "Telegram → Settings → Telegram Business → Chatbots → add the bot, with access to the chats you want."},
				{Text: "Get your numeric user id from userinfobot.", LinkText: "userinfobot", Link: "https://t.me/userinfobot"},
			},
			Fields: []web.Field{
				{Key: "bot_token", Label: "Bot token", Kind: web.KindSecret, Required: true},
				{Key: "owner_id", Label: "Your Telegram user id", Kind: web.KindNumber, Required: true},
			},
			Check: telegram.Check,
		},
	}
}

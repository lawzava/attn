# Self-host attn

Run one server per SQLite database. The commands below use Docker on a
single host. For a temporary inbox instead, [run the demo](../README.md#try-it-locally).
For an existing installation, [check the changed defaults first](#upgrade-and-rollback).

## Localhost

From the repository root, build an image and create a **new** private
environment file. Never regenerate the key for an existing database.

```sh
docker build -t attn:local .
umask 077
mkdir -p "$HOME/.config/attn"
envfile="$HOME/.config/attn/server.env"
(set -C; printf 'ATTN_MASTER_KEY=%s\nATTN_RP_ID=localhost\nATTN_ORIGIN=http://localhost:8081\n' \
  "$(openssl rand -base64 32)" > "$envfile")
```

Keep the master key separately in a password manager. Add optional
[configuration](../README.md#configuration) before creating the container.
Docker reads this file at creation, not on restart.

```sh
docker volume create attn-data
docker run -d --name attn --restart unless-stopped \
  --env-file "$envfile" -v attn-data:/data \
  -p 127.0.0.1:8081:8081 -p 127.0.0.1:8080:8080 attn:local
docker exec attn /app/server -health
docker exec attn /app/server enroll
```

Wait for the health probe to succeed before enrollment. Open
<http://localhost:8081/enroll> in a passkey-capable browser on this host.
Enter the one-time code and register a passkey. Keep codes out of logs
and issue reports. Run `enroll` again to register another device.

The image runs as UID:GID `65532:65532`. An empty named volume inherits
the image directory ownership. For a bind mount, create a private directory
writable by that identity, including permission to create SQLite sidecars
and the `backup` directory. Do not run as root to fix storage errors.

## HTTPS and private ingest

For remote access, choose the permanent hostname **before enrollment**.
Use a trusted TLS certificate and proxy the owner origin to
`http://127.0.0.1:8081`, preserving the Host header. For example:

```dotenv
ATTN_RP_ID=attn.example.org
ATTN_ORIGIN=https://attn.example.org
```

The relying party ID is a domain without scheme or port. The origin must
match the browser, including any nonstandard port, with no path. HTTP is
for `localhost` only. A passkey for localhost does not transfer to a new
domain. Register another passkey there. Leave `ATTN_TAILSCALE_LOGIN`
unset unless only a trusted identity proxy can reach the owner listener
and it strips client-supplied identity headers.

Keep port **8080** private. It serves `/in/*`, `/v1/household` and `/health`.
Use loopback, an isolated container network or a private tunnel for producers.
The native binary listens on all interfaces, so restrict both ports with
network rules if running outside Docker. Do not proxy the internal listener
to the internet. Leave `ATTN_PUBLIC_INGEST` empty unless an integration
needs a specific route on the owner listener. Protect proxy logs: sharing
and webhook URLs can carry bearer tokens.

## Host monitoring

Set `ATTN_VPS_SECRET` on the server to a fresh `openssl rand -hex 32`
value. For a daily backup job, add `ATTN_HEARTBEATS=vps-backup:26h`.
Recreate the container with the same volume and updated environment.

1. Copy the Linux sender with `docker cp attn:/app/attn-send ./attn-send`
   and install it at `/usr/local/bin/attn-send` on a matching architecture.
2. Create a non-login `attn-send` system user and group. Put just the
   VPS secret in `/etc/attn/send.secret` (`root:attn-send`, mode `0640`).
   Set `ATTN_URL=http://127.0.0.1:8080` in `/etc/attn/send.env` for this
   host. The CLI's fallback is `http://127.0.0.1:7800`, **not** the default
   server port. Environment variables override the files.
3. Check that the sender can raise and resolve one test alert. Use the same
   name both times. You should see it move from Inbox to Done.

```sh
sudo -u attn-send /usr/local/bin/attn-send alert --name check --summary "Sender check"
sudo -u attn-send /usr/local/bin/attn-send resolve --name check
```

For a scheduled job, run the sender as `attn-send` from a trusted wrapper.
On failure, send `alert` with a stable job name. On success, send `resolve`
with that name. If the job can stop running entirely, also send `heartbeat`
on success. Its name must match the entry in `ATTN_HEARTBEATS`. Preserve the
job's exit status and keep secrets and raw logs out of alert summaries.

On systemd hosts, use a separate oneshot unit running as `attn-send`.
For disk checks, set `StateDirectory=attn-send` and schedule the following
command with a timer. The state file must persist between runs.

```sh
/usr/local/bin/attn-send disk --path / --warn 85 --crit 95 --state-file /var/lib/attn-send/root.state
```

## Health and backups

`docker exec attn /app/server -health` probes the internal HTTP endpoint.
`curl -fsS http://127.0.0.1:8080/health` shows its response. Check source
freshness separately in the owner UI. A healthy process does not prove that
backups are restorable.

The server replaces `/data/backup/attn.db` daily at `ATTN_BACKUP_AT`
(default `03:00` in `ATTN_TIMEZONE`). Make and verify a separate snapshot
before an upgrade:

```sh
docker exec attn /app/server backup -to /data/pre-upgrade.db
docker exec attn /app/server verify-backup /data/pre-upgrade.db
docker cp attn:/data/pre-upgrade.db ./pre-upgrade.db
```

Run the copy step from a private backup directory, not the repository.
Verification opens a copy and checks sealed data with the configured key.
Keep versioned, encrypted copies off-host, with the key and configuration
stored separately. Never copy just the live SQLite file while it is open.

## Restore

Stop the server. Keep the original volume intact. Use a fresh, empty
directory, not one with old `-wal` or `-shm` files. For example, on a
Linux host with standard UID mapping:

```sh
docker stop attn
sudo install -d -o 65532 -g 65532 -m 0700 /srv/attn-restored
sudo install -o 65532 -g 65532 -m 0600 pre-upgrade.db /srv/attn-restored/attn.db
docker run --rm --env-file "$envfile" -v /srv/attn-restored:/data \
  attn:local /app/server verify-backup /data/attn.db
```

Use the image version that produced the backup and its original key.
Start the replacement using the localhost command with a different
container name and `-v /srv/attn-restored:/data` instead of the volume.
Check health, passkey login, sources and a sample item before resuming
senders. Review restored sessions and sharing links, which may predate
revocation.

## Upgrade and rollback

**Before upgrading an existing deployment**, check the effective values
from the old configuration or version. These defaults changed:

| Variable | New default | Preserve on upgrade |
|---|---|---|
| `ATTN_TIMEZONE` | `UTC` | Set the previous IANA zone explicitly to keep local scheduling. |
| `ATTN_VPS_NAME` | `default` | Set the old suffix of `vps:<suffix>`, without `vps:`. |
| `ATTN_COOLIFY_NAME` | `default` | Set the old suffix of `coolify:<suffix>`, without `coolify:`. |

Set the time zone and all applicable account suffixes **before the first
start** of the new image. The old version may have defined the Coolify
suffix in code rather than in the environment. A new account ID can leave
old items unresolved. Keep the same master key, origin, RP ID, volume and
signing secrets.

Pause senders, retain the previous image and configuration, and verify a
pre-upgrade snapshot. Stop the old container before running the new image.
Check health, login and delivery before resuming traffic. To roll back,
stop the new container and restore the pre-upgrade snapshot with the old
image and configuration. Do not assume an older binary can read a migrated
database. Changes since the snapshot will not be present.

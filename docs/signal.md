# Signal relay

The server does not connect to Signal directly. Run `signal-cli` separately
on a trusted machine with a linked account. Its receive notifications can
contain private message content. Do not log or persist the stream.

1. Generate a dedicated key with `openssl rand -hex 32`. Set
   `ATTN_SIGNAL_SECRET` on the server and recreate or restart it with the
   new configuration. Keep `/in/signal` private.
2. Save the same literal value in `/etc/attn/signal.secret`, readable only
   by the relay account. Unset `ATTN_SECRET` in the relay environment:
   it overrides `--secret-file`. Do not reuse the VPS key.
3. Pipe newline-delimited **JSON-RPC receive notifications**, not plain
   `signal-cli receive` output, into `attn-send`. For example, with an
   existing local JSON-RPC stream on standard input:

```sh
ATTN_URL=http://127.0.0.1:8080 attn-send relay-signal \
  --secret-file /etc/attn/signal.secret
```

Keep the upstream stream open. The relay reads `params.envelope.dataMessage`
and ignores unsupported records and empty text. It sends the first line
of trimmed text, limited to 200 characters, not attachments. Direct messages
use the sender as thread. **All** group messages with text become mentions,
grouped by group ID. There is no mention filter. Test with synthetic messages
and confirm the resulting items in the inbox.

## Alternative sidecar

`POST /in/signal` using the [same HMAC headers as apps](apps.md) with
the Signal key. The request body is one message, not a JSON-RPC envelope:

```json
{"id":"sender:123456789","from":"Example","thread":"sender","group":"","text":"Test message"}
```

Use a stable unique ID per message and reuse it on retries. For groups,
set `group` and `thread` to the group ID. A successful write returns 200;
409 means duplicate. Treat IDs and thread keys as sensitive metadata.

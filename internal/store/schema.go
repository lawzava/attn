package store

// schema is applied in order; schema_version records how far a database got.
// Add new steps at the end, never edit an applied one.
var schema = []string{`
CREATE TABLE observations (
	id               INTEGER PRIMARY KEY,
	source           TEXT    NOT NULL,
	account_id       TEXT    NOT NULL,
	delivery_id      TEXT    NOT NULL,
	object_id        TEXT    NOT NULL,
	revision         TEXT    NOT NULL DEFAULT '',
	occurrence_key   TEXT    NOT NULL DEFAULT '',
	occurred_at      INTEGER NOT NULL,
	received_at      INTEGER NOT NULL,
	source_state     TEXT    NOT NULL DEFAULT '',
	actor_enc        BLOB,
	summary_enc      BLOB,
	link_enc         BLOB,
	correlation_keys TEXT    NOT NULL DEFAULT '[]',
	UNIQUE (source, account_id, delivery_id)
);
CREATE INDEX observations_account ON observations (account_id);
CREATE INDEX observations_received ON observations (received_at);

CREATE TABLE items (
	id                  INTEGER PRIMARY KEY,
	observation_ids     TEXT    NOT NULL DEFAULT '[]',
	obs_count           INTEGER NOT NULL DEFAULT 0,
	last_observation_id INTEGER,
	source              TEXT    NOT NULL,
	account_id          TEXT    NOT NULL,
	kind                TEXT    NOT NULL CHECK (kind IN ('dm','mention','mail','invite','event_soon',
	                        'event_changed','task_due','vps_alert','heartbeat_missed','custom')),
	reason              TEXT    NOT NULL DEFAULT '',
	severity            TEXT    NOT NULL CHECK (severity IN ('urgent','attention','fyi')),
	score               REAL,
	score_reason        TEXT,
	due_at              INTEGER,
	expires_at          INTEGER,
	state               TEXT    NOT NULL DEFAULT 'open' CHECK (state IN ('open','acked','snoozed','resolved')),
	snoozed_until       INTEGER,
	visibility          TEXT    NOT NULL DEFAULT 'private' CHECK (visibility IN ('private','household')),
	household_text      TEXT,
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL,
	resolved_at         INTEGER,
	CHECK (visibility = 'private' OR (household_text IS NOT NULL AND household_text != ''))
);
CREATE INDEX items_state ON items (state);
CREATE INDEX items_account ON items (account_id);

-- Every key an item answers to: its own group key plus exact cross-source keys.
CREATE TABLE item_keys (
	key     TEXT    NOT NULL,
	item_id INTEGER NOT NULL REFERENCES items (id) ON DELETE CASCADE,
	PRIMARY KEY (key, item_id)
);
CREATE INDEX item_keys_item ON item_keys (item_id);

CREATE TABLE accounts (
	id         TEXT    PRIMARY KEY,
	source     TEXT    NOT NULL,
	label      TEXT    NOT NULL,
	creds_enc  BLOB,
	cursor     TEXT    NOT NULL DEFAULT '',
	last_ok    INTEGER,
	last_error TEXT    NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE tokens (
	id         INTEGER PRIMARY KEY,
	principal  TEXT    NOT NULL,
	scope      TEXT    NOT NULL,
	sha256     BLOB    NOT NULL UNIQUE,
	revoked    INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	expires_at INTEGER
);

-- Append-only audit log. Ids and verbs only, never content.
CREATE TABLE item_events (
	id      INTEGER PRIMARY KEY,
	item_id INTEGER NOT NULL,
	at      INTEGER NOT NULL,
	actor   TEXT    NOT NULL,
	event   TEXT    NOT NULL,
	detail  TEXT    NOT NULL DEFAULT ''
);
CREATE TRIGGER item_events_no_update BEFORE UPDATE ON item_events
BEGIN SELECT RAISE(ABORT, 'item_events is append-only'); END;
CREATE TRIGGER item_events_no_delete BEFORE DELETE ON item_events
BEGIN SELECT RAISE(ABORT, 'item_events is append-only'); END;

CREATE TABLE passkeys (
	id         BLOB    PRIMARY KEY,
	data_enc   BLOB    NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE heartbeats (
	name      TEXT    PRIMARY KEY,
	last_seen INTEGER NOT NULL
);
`, `
-- The calendars a free/busy link covers: comma-separated account ids, empty for all.
ALTER TABLE tokens ADD COLUMN accounts TEXT NOT NULL DEFAULT '';
`, `
CREATE TABLE item_refs (
    item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    scheme TEXT NOT NULL,
    locator_enc BLOB NOT NULL,
	-- Every explicit raise replaces the generation, even on an old merged item.
	generation TEXT NOT NULL,
	raised_at INTEGER NOT NULL,
    PRIMARY KEY (item_id, key)
);
CREATE INDEX item_refs_key ON item_refs(key);
CREATE TABLE ref_status (
    scheme TEXT PRIMARY KEY,
    last_ok INTEGER,
    last_error TEXT NOT NULL DEFAULT ''
);
`, `
-- No historical check proves presence for an existing attachment generation.
ALTER TABLE item_refs ADD COLUMN seen_open_at INTEGER;
`}

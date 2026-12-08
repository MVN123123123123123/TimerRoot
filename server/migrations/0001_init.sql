-- Deploy sequence (once, from the repo root):
--
--   cd server
--   npx wrangler d1 create attempt-logger         # prints the uuid
--   # paste that uuid into wrangler.toml's database_id
--   npx wrangler d1 migrations apply attempt-logger --remote
--   npx wrangler secret put ADMIN_TOKEN           # guards /v1/top, /v1/prune
--   npx wrangler deploy
--
-- Then point CI at the Worker: set the repository variable TELEMETRY_URL to its
-- origin (https, no trailing slash). Both workflows compile it into
-- FailureReporter.ENDPOINT. Without that variable the app still builds and
-- simply reports nothing, which is deliberate: a build with no deployed Worker
-- must not fail a run.
--
-- Reading and cleaning, without wrangler (reads CF_API_TOKEN + CF_ACCOUNT_ID
-- from the environment, and the database id from server/wrangler.toml):
--
--   python3 tools/telemetry/collect.py report --days 7
--   python3 tools/telemetry/collect.py report --days 30 --real
--   python3 tools/telemetry/collect.py prune --retention-days 14 --dry-run
--   python3 tools/telemetry/collect.py wipe --yes
--
-- Or over HTTP, with the Worker URL and ADMIN_TOKEN:
--
--   curl -H "authorization: Bearer $ADMIN_TOKEN" "$URL/v1/top?days=7&real=1"
--   curl -H "authorization: Bearer $ADMIN_TOKEN" "$URL/v1/sig?fp=<fingerprint>"
--
-- Migrations: wrangler tracks applied files by name, so never edit an applied
-- migration; add 0002_*.sql instead.

-- TimerRoot telemetry: one row per (signature, device), never per run.
--
-- The free D1 plan allows 100,000 rows written per day and 500 MB per
-- database. A "one row per failed run" schema dies the first day a bad
-- profile ships, because every affected device reports the same thing.
--
-- Two tables, with cardinality chosen so storage is a function of
-- (distinct signatures x distinct devices) rather than of traffic:
--
--   sig_stats  one row per signature. The permanent aggregate, and the only
--              table a query normally touches. Never grows with traffic.
--   seen       one row per (signature, device): the dedupe key, and the only
--              place a diagnostic sample is kept. Pruned by last_seen, and
--              its counts are already folded into sig_stats, so deleting it
--              loses no history.

CREATE TABLE IF NOT EXISTS sig_stats (
    fingerprint TEXT PRIMARY KEY,
    sig         TEXT    NOT NULL,
    sigs        TEXT    NOT NULL DEFAULT '',   -- every matched id, comma separated
    certainty   TEXT    NOT NULL,              -- structural | strong | racy
    real        INTEGER NOT NULL DEFAULT 0,    -- decided by the server, see worker
    reports     INTEGER NOT NULL DEFAULT 0,    -- reports accepted
    devices     INTEGER NOT NULL DEFAULT 1,    -- distinct devices that hit it
    mode        TEXT    NOT NULL DEFAULT '',   -- shell | fake | permissive
    release     TEXT    NOT NULL DEFAULT '',   -- uname -r of the first report
    profile     TEXT    NOT NULL DEFAULT '',
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    -- Up to three scrubbed diagnostic tails, so a signature carries evidence
    -- without keeping every report. Capped in the worker, not by the column.
    samples     TEXT    NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_stats_last   ON sig_stats(last_seen);
CREATE INDEX IF NOT EXISTS idx_stats_sig    ON sig_stats(sig);
CREATE INDEX IF NOT EXISTS idx_stats_real   ON sig_stats(real, last_seen);

CREATE TABLE IF NOT EXISTS seen (
    fingerprint TEXT    NOT NULL,
    device      TEXT    NOT NULL,              -- hash made on the phone, not a serial
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    hits        INTEGER NOT NULL DEFAULT 1,
    mode        TEXT    NOT NULL DEFAULT '',
    release     TEXT    NOT NULL DEFAULT '',
    page_size   INTEGER NOT NULL DEFAULT 0,
    profile     TEXT    NOT NULL DEFAULT '',
    app_version TEXT    NOT NULL DEFAULT '',
    binary_sha  TEXT    NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    detail      TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (fingerprint, device)
);

-- Per-device daily cap and "did this device already report this?" both read
-- this index; with it, neither costs a table scan (rows read are billed).
CREATE INDEX IF NOT EXISTS idx_seen_device ON seen(device, last_seen);
-- Global daily cap reads this one.
CREATE INDEX IF NOT EXISTS idx_seen_first  ON seen(first_seen);

-- Exact accounting of the free plan's 100,000 rows written per day.
--
-- A cap counted from seen.first_seen only counts NEW rows, but a repeated
-- report still writes (hits is bumped, sig_stats is bumped). A client stuck
-- in a retry loop would therefore pay nothing against the budget while
-- spending it. This table is one row per UTC day and is bumped by every
-- accepted ingest, so the cap counts every row the database actually writes.
CREATE TABLE IF NOT EXISTS budget (
    day     INTEGER PRIMARY KEY,               -- seconds since epoch, day-aligned
    writes  INTEGER NOT NULL DEFAULT 0
);

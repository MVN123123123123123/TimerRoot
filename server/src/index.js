/**
 * TimerRoot failure telemetry.
 *
 * The app classifies a failed run locally and only sends it when it is worth
 * sending (see FailureClassifier.java). This Worker is the second gate, and
 * the one that decides "real failure" across the whole population:
 *
 *  - One row per (signature, device). A second report of the same signature
 *    from the same phone is a counter bump, not a new row - and within
 *    MIN_REPEAT_SECONDS it is not even that, so a client stuck retrying
 *    cannot spend the daily write budget. Past RESEND_AFTER_DAYS it becomes a
 *    fresh observation.
 *  - A signature seen on one device only stays "suspected" until it either
 *    repeats or shows up somewhere else. That is what separates a real
 *    failure from an unlucky boot.
 *  - Everything is bounded: request size, detail size, daily accepts, delete
 *    batch size. The free plan is 100,000 rows written/day and 500 MB; a
 *    Worker that can be pushed past either by a retry loop is a broken
 *    Worker.
 *
 * Routes:
 *   GET  /health                  liveness, no auth, no D1 access
 *   POST /v1/report               one classified failure (or success)
 *   GET  /v1/top?days=7&real=1    aggregate view          (ADMIN_TOKEN)
 *   GET  /v1/sig?fp=<fp>&plain=1  one signature, with its kept runs (ADMIN_TOKEN)
 *   POST /v1/prune                drop stale detail       (ADMIN_TOKEN)
 */

const MAX_BODY_BYTES = 64 * 1024;
const MAX_DETAIL_CHARS = 1200;
/**
 * The full run text, matching FailureClassifier.MAX_FULL_CHARS in the app,
 * which is itself bounded by UserService.MAX_OUTPUT before it ever gets here.
 *
 * Stored uncompressed on purpose. D1's free plan bills rows written, not bytes,
 * and a sample rides in the sig_stats write that an accepted report makes
 * anyway - so a whole run costs exactly what a 1200-character digest costs.
 * Gzipping it would buy storage nobody is short of and hand whoever debugs a
 * failure one more thing to fail at.
 */
const MAX_FULL_CHARS = 20000;
const MAX_SIGS = 6;
const MAX_SAMPLES = 3;
/** Rows deleted per statement. One DELETE is one query against the request limit. */
const BATCH = 500;

/**
 * Ceiling on rows one prune run may delete, independent of what the budget
 * would allow. A cron gets a limited number of subrequests and a limited CPU
 * time; 20 batches of 500 is already at the edge of both. Anything beyond that
 * waits for tomorrow, which is fine - retention is measured in days.
 */
const MAX_PRUNE_ROWS = BATCH * 20;

/**
 * Rows reserved for prune's own bookkeeping: the budget bumps it writes and the
 * old budget rows it deletes. Small, but it is the difference between a cap
 * that holds and one that overshoots by a handful of rows.
 */
const ACCOUNTING_ROOM = 32;

/** A repeated (signature, device) is a new row only after this long. */
const RESEND_AFTER_DAYS = 7;

/**
 * Rows an accepted report writes: the seen upsert, the sig_stats upsert, and
 * the budget row that records them. The budget row is part of the cost, not
 * overhead - D1 bills it like any other write - so charging 2 here would let
 * the cap run a third past its own limit.
 */
const REPORT_WRITES = 3;

/**
 * Inside the resend window, a repeat still costs two writes (hits and the
 * aggregate). The device cap cannot bound that: deviceCountSince() counts rows
 * whose last_seen is today, and a repeat moves last_seen on the same row, so a
 * device with one row counts as one forever. This is the bound instead - a
 * within-window repeat is free and silent until this much time has passed.
 */
const MIN_REPEAT_SECONDS = 6 * 3600;

const CERTAINTY = new Set(["structural", "strong", "racy"]);
const MODES = new Set(["shell", "fake", "permissive", "target", "selfcheck", "probe", "unknown"]);

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      switch (url.pathname) {
        case "/health":
          return json({ ok: true, service: "timerroot-telemetry" }, 200);
        case "/v1/report":
          if (request.method !== "POST") return json({ error: "POST only" }, 405);
          return await ingest(request, env, ctx);
        case "/v1/top":
          if (!authorized(request, env)) return json({ error: "unauthorized" }, 401);
          return await top(env, url);
        case "/v1/sig":
          if (!authorized(request, env)) return json({ error: "unauthorized" }, 401);
          return await one(env, url);
        case "/v1/prune":
          if (request.method !== "POST") return json({ error: "POST only" }, 405);
          if (!authorized(request, env)) return json({ error: "unauthorized" }, 401);
          return await prune(env);
        default:
          return json({ error: "not found" }, 404);
      }
    } catch (err) {
      // Never echo a stack to a client; log it so `wrangler tail` shows it.
      console.error("unhandled", err && err.stack ? err.stack : err);
      return json({ error: "internal" }, 500);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(prune(env));
  },
};

// --------------------------------------------------------------- ingest

async function ingest(request, env, ctx) {
  if (!ingestAuthorized(request, env)) {
    return json({ error: "unauthorized" }, 401);
  }

  const raw = await readBounded(request, MAX_BODY_BYTES);
  if (raw === null) return json({ error: "body too large" }, 413);

  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return json({ error: "bad json" }, 400);
  }
  if (!body || typeof body !== "object") return json({ error: "bad json" }, 400);

  const report = normalise(body);
  if (report.error) return json({ error: report.error }, 400);
  // A successful run is not a failure signature and is not stored; the client
  // sends it only so the count of clean runs exists client-side.
  if (report.ok) return json({ ok: true, stored: false }, 200);

  const now = Math.floor(Date.now() / 1000);

  /*
   * The daily write budget comes first: it is the hard ceiling of the free
   * plan, and nothing below may write once it is reached. The budget row counts
   * rows the database actually writes, so the check reserves a whole report -
   * a cap that admitted one more would overshoot its own limit.
   */
  const dayLimit = int(env.MAX_WRITES_PER_DAY, 90000);
  const budget = await readBudget(env, now);
  if (budget + REPORT_WRITES > dayLimit) {
    return json({ ok: true, stored: false, reason: "daily cap" }, 429);
  }

  const row = await env.DB.prepare(
    `SELECT last_seen, hits FROM seen WHERE fingerprint = ?1 AND device = ?2`
  ).bind(report.fingerprint, report.device).first();

  /*
   * A repeat is settled before the per-device cap, on purpose. The cap counts
   * distinct signatures a device reported today, and answering a repeat with
   * "device cap" would make the client keep the payload queued and retry it
   * hourly forever, even though the server was never going to store it.
   */
  if (row) {
    const ageDays = (now - row.last_seen) / 86400;
    if (ageDays < RESEND_AFTER_DAYS) {
      /*
       * The same signature, from the same phone, again. This is what keeps a
       * retry loop and an impatient user from costing a row each.
       *
       * A repeat is a genuine write (hits and the aggregate both move), so it
       * is charged to the budget - but only once per MIN_REPEAT_SECONDS.
       * Bumping last_seen on every repeat would make the budget spendable
       * without limit by a client that simply keeps retrying, which is exactly
       * the client a failure reporter attracts.
       */
      if (now - row.last_seen < MIN_REPEAT_SECONDS) {
        return json({ ok: true, stored: false, reason: "repeat" }, 200);
      }
      await env.DB.batch([
        env.DB.prepare(
          `UPDATE seen SET last_seen = ?3, hits = hits + 1 WHERE fingerprint = ?1 AND device = ?2`
        ).bind(report.fingerprint, report.device, now),
        env.DB.prepare(
          `UPDATE sig_stats SET reports = reports + 1, last_seen = ?2 WHERE fingerprint = ?1`
        ).bind(report.fingerprint, now),
        bumpBudget(env, now, REPORT_WRITES),
      ]);
      return json({ ok: true, stored: false, reason: "repeat" }, 200);
    }
  }

  /*
   * The per-device cap applies only to reports that would be stored, which is
   * why it sits below the repeat branch. It counts distinct signatures this
   * device reported today, so it is a bound on how much of the signature list
   * one phone can walk in a day, not a throttle on a phone retrying one
   * failure it already got an answer for.
   */
  const deviceToday = await deviceCountSince(env, report.device, now);
  if (deviceToday >= int(env.MAX_PER_DEVICE_PER_DAY, 6)) {
    return json({ ok: true, stored: false, reason: "device cap" }, 429);
  }

  /*
   * A new observation: this device has not reported this signature within the
   * window, or never did. Three writes in one batch - the D1 free plan counts
   * a batch as a single query against the per-invocation limit, and each
   * statement's rows still count against the daily write budget, which is why
   * the budget check comes first.
   */
  const stats = await env.DB.prepare(
    `SELECT devices, samples, real FROM sig_stats WHERE fingerprint = ?1`
  ).bind(report.fingerprint).first();

  let samples = [];
  if (stats && stats.samples) {
    try {
      samples = JSON.parse(stats.samples);
      if (!Array.isArray(samples)) samples = [];
    } catch {
      samples = [];
    }
  }
  /*
   * One sample per fingerprint, up to MAX_SAMPLES, and each carries the run's
   * text plus the digest, so a signature holds a handful of complete runs
   * rather than one truncated tail per report. The bound is the number of
   * signatures, not the number of reports or devices: sig_stats never grows
   * with traffic, which is what keeps this inside the 500 MB free tier even
   * though one sample is now an order of magnitude larger.
   */
  if (samples.length < MAX_SAMPLES && (report.detail || report.full)) {
    // Both fields are already scrubbed client-side; this refuses anything a
    // modified client could send to make a sample useless or enormous.
    samples.push({
      t: now,
      d: report.detail.slice(0, MAX_DETAIL_CHARS),
      f: report.full.slice(0, MAX_FULL_CHARS),
      v: report.appVersion,
      b: report.binarySha,
    });
  }

  /*
   * Counted, not incremented: this device's seen row may already exist (a
   * resend past the window), and a blind +1 would inflate the device count
   * and promote a signature to "real" on repeat alone. deviceCountFor() reads
   * exactly the rows for this signature - the seen primary key is
   * (fingerprint, device) - so the new row is counted only when it is new.
   */
  const devices = await deviceCountFor(env, report.fingerprint) + (row ? 0 : 1);
  const real = decideReal(report, devices, stats ? stats.real : 0, samples.length);
  const sampleJson = JSON.stringify(samples);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO seen (fingerprint, device, first_seen, last_seen, hits, mode,
                         release, page_size, profile, app_version, binary_sha,
                         attempts, detail)
       VALUES (?1, ?2, ?3, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
       ON CONFLICT(fingerprint, device) DO UPDATE SET
         last_seen = excluded.last_seen,
         hits = hits + 1,
         attempts = MAX(attempts, excluded.attempts),
         /*
          * A resend past the window is a fresh observation of a still-broken
          * thing, so the descriptive columns are refreshed: after an app
          * update or a binary refresh, the old app_version and binary_sha
          * would otherwise claim the failure was last seen on a build that no
          * longer exists.
          */
         mode = excluded.mode,
         release = excluded.release,
         page_size = excluded.page_size,
         profile = excluded.profile,
         app_version = excluded.app_version,
         binary_sha = excluded.binary_sha,
         detail = excluded.detail`
    ).bind(report.fingerprint, report.device, now, report.mode, report.release,
      report.pageSize, report.profile, report.appVersion, report.binarySha,
      report.attempts, report.detail),
    env.DB.prepare(
      `INSERT INTO sig_stats (fingerprint, sig, sigs, certainty, real, reports,
                              devices, mode, release, profile, first_seen,
                              last_seen, samples)
       VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, ?10, ?11)
       ON CONFLICT(fingerprint) DO UPDATE SET
         reports = reports + 1,
         devices = ?6,
         real = ?5,
         last_seen = ?10,
         samples = ?11`
    ).bind(report.fingerprint, report.sig, report.sigs.join(","),
      report.certainty, real, devices, report.mode, report.release,
      report.profile, now, sampleJson),
    // seen + sig_stats, and the budget statement itself, all count as writes.
    bumpBudget(env, now, REPORT_WRITES),
  ]);

  return json({ ok: true, stored: true, real: real === 1, devices }, 200);
}

/**
 * Whether the population now considers this a real failure.
 *
 *  structural  one report is enough. The gate cannot pass by luck: the same
 *              kernel and profile fail identically next boot.
 *  strong      a failed write. Needs a second independent observation -
 *              either another device, or the same device on another boot
 *              after the resend window. One parked plant proves nothing.
 *  racy        never promoted from counting alone, but a racy signature that
 *              reaches three devices is not a race any more. Three devices
 *              sharing the same losing streak means the odds moved.
 */
function decideReal(report, devices, wasReal, sampleCount) {
  if (wasReal === 1) return 1;
  if (report.certainty === "structural") return 1;
  if (report.certainty === "strong") return devices >= 2 || sampleCount >= 2 ? 1 : 0;
  if (report.certainty === "racy") return devices >= 3 ? 1 : 0;
  return 0;
}

/** Distinct devices that have an existing row for this signature. */
async function deviceCountFor(env, fingerprint) {
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM seen WHERE fingerprint = ?1`
  ).bind(fingerprint).first();
  return row ? Number(row.n) : 0;
}

// ---------------------------------------------------------------- queries

/**
 * How many database rows have been written so far today, in the database's own
 * accounting. Read-only and single-row, so it is safe to call before deciding
 * whether a report may be stored.
 */
async function readBudget(env, now) {
  const row = await env.DB.prepare(
    `SELECT writes FROM budget WHERE day = ?1`
  ).bind(startOfUtcDay(now)).first();
  return row ? Number(row.writes) : 0;
}

/**
 * The statement that charges the daily budget. Returned rather than awaited so
 * it can ride in the same batch as the writes it is paying for: a separate
 * round trip would leave a window where the rows exist but are unbilled.
 */
function bumpBudget(env, now, rows) {
  return env.DB.prepare(
    `INSERT INTO budget (day, writes) VALUES (?1, ?2)
     ON CONFLICT(day) DO UPDATE SET writes = writes + ?2`
  ).bind(startOfUtcDay(now), rows);
}

async function deviceCountSince(env, device, now) {
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM seen
      WHERE device = ?1 AND last_seen >= ?2`
  ).bind(device, startOfUtcDay(now)).first();
  return row ? Number(row.n) : 0;
}

async function top(env, url) {
  const days = clamp(int(url.searchParams.get("days"), 7), 1, 365);
  const realOnly = url.searchParams.get("real") === "1";
  const limit = clamp(int(url.searchParams.get("limit"), 50), 1, 200);
  const since = Math.floor(Date.now() / 1000) - days * 86400;
  const sql = `SELECT fingerprint, sig, sigs, certainty, real, reports, devices,
                      mode, release, profile, first_seen, last_seen,
                      (samples <> '[]') AS has_sample
                 FROM sig_stats
                WHERE last_seen >= ?1 ${realOnly ? "AND real = 1" : ""}
                ORDER BY real DESC, devices DESC, reports DESC
                LIMIT ?2`;
  const { results } = await env.DB.prepare(sql).bind(since, limit).all();
  return json({ days, realOnly, count: results.length, signatures: results }, 200);
}

async function one(env, url) {
  const fp = (url.searchParams.get("fp") || "").slice(0, 64);
  if (!/^[0-9a-f]{8,64}$/.test(fp)) return json({ error: "bad fp" }, 400);
  const stats = await env.DB.prepare(
    `SELECT * FROM sig_stats WHERE fingerprint = ?1`
  ).bind(fp).first();
  if (!stats) return json({ error: "not found" }, 404);
  const { results } = await env.DB.prepare(
    `SELECT device, first_seen, last_seen, hits, mode, release, page_size,
            profile, app_version, binary_sha, attempts, detail
       FROM seen WHERE fingerprint = ?1 ORDER BY last_seen DESC LIMIT 50`
  ).bind(fp).all();

  /*
   * samples is a JSON string in the column, and the whole point of keeping it
   * is to read it. Handing back the escaped string would make every consumer
   * parse it before it could print a log, so it is parsed here; a row written
   * before samples carried `f` still works, it just has the digest only.
   */
  let samples = [];
  try {
    samples = JSON.parse(stats.samples || "[]");
    if (!Array.isArray(samples)) samples = [];
  } catch {
    samples = [];
  }
  /*
   * ?plain=1 renders each sample as the log a person actually wants to read,
   * with the digest and the run text separated by a ruler. The debug case is
   * "show me what happened", not "give me JSON to unmarshal", and curl is what
   * this route gets called with.
   */
  if (url.searchParams.get("plain") === "1") {
    const lines = [
      `${stats.sig}  ${stats.certainty}  real=${stats.real}`,
      `devices=${stats.devices} reports=${stats.reports}` +
        `  ${stats.release || ""} ${stats.profile || ""}`.trimEnd(),
      "",
    ];
    for (const s of samples) {
      const who = [new Date(s.t * 1000).toISOString(), s.v || "",
                   (s.b || "").slice(0, 12)].filter(Boolean).join(" ");
      lines.push(`--- sample ${who} ---`);
      lines.push("# digest");
      lines.push(s.d || "(none)");
      lines.push("# full run");
      lines.push(s.f || "(not captured - report sent before full runs were kept)");
      lines.push("");
    }
    if (!samples.length) lines.push("(no samples kept for this signature)");
    return new Response(lines.join("\n"), {
      status: 200,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
      },
    });
  }

  /*
   * Dropped from stats before it goes out: the same text is returned parsed
   * below, and leaving it in as an escaped string would put every kept run in
   * the body twice.
   */
  if (stats.samples !== undefined) delete stats.samples;
  return json({ stats, samples, seen: results }, 200);
}

/**
 * Deletes rows in bounded batches.
 *
 * Deletes are billed as rows written, exactly like inserts, so pruning spends
 * the same free-plan budget that ingest does. That is why it runs against
 * whatever is left of today's budget instead of a fixed batch count: a cron
 * deleting 10,000 stale rows on a busy day would otherwise push the database
 * past the daily write limit and start failing real ingests.
 */
async function prune(env) {
  const now = Math.floor(Date.now() / 1000);
  const retention = clamp(int(env.RETENTION_DAYS, 30), 1, 3650);
  const cutoff = now - retention * 86400;
  /*
   * Pruning is billed against the same daily write budget as ingest, measured
   * in rows written, not in reports. It cannot use a report-count constant:
   * those are expressed in reports (three writes each) and would cap deletion
   * at a third of its intended size.
   */
  const dayLimit = int(env.MAX_WRITES_PER_DAY, 90000);

  /*
   * Keep the last third of the day's budget for ingest. Cleanup is never the
   * reason a real report gets refused: a cron that emptied the budget at 3am
   * would drop every report for the remaining 21 hours.
   *
   * ACCOUNTING_ROOM is subtracted before the cap because this function writes
   * its own budget rows and deletes old ones; without it the last batch would
   * land the total a few rows past the limit it just enforced.
   */
  const spent = await readBudget(env, now);
  const reserve = Math.floor(dayLimit / 3);
  const allowance = Math.max(0, Math.min(
    dayLimit - spent - ACCOUNTING_ROOM,
    dayLimit - reserve,
    MAX_PRUNE_ROWS,
  ));
  if (allowance <= 0) {
    return json({ deleted: 0, statsDeleted: 0, skipped: "today's budget is spent" }, 200);
  }

  let deleted = 0;
  for (let i = 0; i < 20; i++) {
    const want = Math.min(BATCH, allowance - deleted);
    if (want <= 0) break;
    const res = await env.DB.prepare(
      `DELETE FROM seen WHERE rowid IN (
         SELECT rowid FROM seen WHERE last_seen < ?1 LIMIT ?2
       )`
    ).bind(cutoff, want).run();
    const n = res.meta && Number.isFinite(res.meta.changes) ? res.meta.changes : 0;
    deleted += n;
    if (n < want) break;
  }
  if (deleted > 0) {
    await bumpBudget(env, now, deleted).run();
  }

  /*
   * A signature whose detail rows are gone and which was never real is dead
   * weight. Keep it if it was real (it is the record of a fixed bug) or if it
   * was seen in the last 90 days. Bounded by the same remaining allowance.
   */
  const statsAllowance = allowance - deleted;
  let statsDeleted = 0;
  if (statsAllowance > 0) {
    const res = await env.DB.prepare(
      `DELETE FROM sig_stats WHERE rowid IN (
         SELECT rowid FROM sig_stats
          WHERE real = 0 AND last_seen < ?1
            AND NOT EXISTS (SELECT 1 FROM seen
                             WHERE seen.fingerprint = sig_stats.fingerprint)
          LIMIT ?2
       )`
    ).bind(now - 90 * 86400, Math.min(BATCH, statsAllowance)).run();
    statsDeleted = res.meta && Number.isFinite(res.meta.changes) ? res.meta.changes : 0;
    if (statsDeleted > 0) {
      await bumpBudget(env, now, statsDeleted).run();
    }
  }

  /*
   * The budget table is one row per day and is never queried for anything
   * older than today, so old rows are pure storage.
   */
  await env.DB.prepare(
    `DELETE FROM budget WHERE day < ?1`
  ).bind(now - 90 * 86400).run();

  return json({ deleted, statsDeleted, cutoff, retention, allowance }, 200);
}

// ------------------------------------------------------------- normalise

function normalise(b) {
  const sigs = Array.isArray(b.sigs)
    ? b.sigs.filter((s) => typeof s === "string" && /^[a-z0-9_]{1,40}$/.test(s)).slice(0, MAX_SIGS)
    : [];
  const sig = typeof b.sig === "string" && /^[a-z0-9_]{1,40}$/.test(b.sig) ? b.sig : sigs[0];
  if (!sig) return { error: "missing signature" };

  const certainty = CERTAINTY.has(b.certainty) ? b.certainty : "racy";
  const fingerprint = String(b.fingerprint || "").slice(0, 64);
  if (!/^[0-9a-f]{8,64}$/.test(fingerprint)) return { error: "bad fingerprint" };

  // A device id is a hash the app computes locally; it is not a serial and
  // must not be one. Anything that does not look like a 32-char hex digest is
  // replaced rather than trusted into storage.
  const device = /^[0-9a-f]{16,64}$/.test(String(b.device || ""))
    ? String(b.device) : "unidentified";

  return {
    ok: b.ok === true,
    fingerprint,
    sig,
    sigs: sigs.length ? sigs : [sig],
    certainty,
    mode: MODES.has(b.mode) ? b.mode : "unknown",
    device,
    release: str(b.release, 96),
    pageSize: int(b.pageSize, 0),
    profile: str(b.profile, 96),
    appVersion: str(b.appVersion, 24),
    binarySha: /^[0-9a-f]{8,64}$/.test(String(b.binarySha || "")) ? String(b.binarySha) : "",
    attempts: clamp(int(b.attempts, 0), 0, 99),
    detail: str(b.detail, MAX_DETAIL_CHARS),
    /*
     * Not stored in seen: a sample is kept once per signature, so writing it to
     * every device row would multiply the largest field by the device count for
     * no extra evidence. It only rides into sig_stats.samples.
     */
    full: tailStr(b.full, MAX_FULL_CHARS),
  };
}

// --------------------------------------------------------------- helpers

function authorized(request, env) {
  if (!env.ADMIN_TOKEN) return false;
  return bearerMatches(request, env.ADMIN_TOKEN);
}

/**
 * Ingest has its own check, so a deployment that gates report submission
 * cannot accidentally hand that token the admin routes. ADMIN_TOKEN is still
 * accepted there, because a single-token deployment is the normal case.
 */
function ingestAuthorized(request, env) {
  if (!env.INGEST_TOKEN) return true;
  return bearerMatches(request, env.ADMIN_TOKEN) || bearerMatches(request, env.INGEST_TOKEN);
}

function bearerMatches(request, token) {
  if (!token) return false;
  const header = request.headers.get("authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return m ? timingSafeEqual(m[1], token) : false;
}

/** Never compare secrets with ===, which returns on the first wrong byte. */
function timingSafeEqual(a, b) {
  const ae = new TextEncoder().encode(a);
  const be = new TextEncoder().encode(b);
  if (ae.length !== be.length) return false;
  let diff = 0;
  for (let i = 0; i < ae.length; i++) diff |= ae[i] ^ be[i];
  return diff === 0;
}

async function readBounded(request, limit) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > limit) return null;
  const reader = request.body ? request.body.getReader() : null;
  if (!reader) return "";
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      try { await reader.cancel(); } catch {}
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.length;
  }
  return new TextDecoder().decode(all);
}

function startOfUtcDay(sec) {
  return Math.floor(sec / 86400) * 86400;
}

function int(v, d) {
  /*
   * An absent query parameter arrives as null, and Number(null) is 0 - finite,
   * so a bare isFinite check would accept it and clamp every missing parameter
   * down to its minimum instead of falling back to the intended default.
   */
  if (v === null || v === undefined || v === "") return d;
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : d;
}

function clamp(n, lo, hi) {
  return n < lo ? lo : n > hi ? hi : n;
}

function str(v, max) {
  if (typeof v !== "string") return "";
  return v.length > max ? v.slice(0, max) : v;
}

/**
 * The same length guard as str(), but keeping the end.
 *
 * Only the full run uses this. The app already bounds it and keeps both ends
 * with an "omitted" marker, so this only ever fires for a client that is not
 * this app - in which case the banner it would keep is redundant with the
 * release and profile columns, while the failure at the bottom is the whole
 * reason a run is being read.
 */
function tailStr(v, max) {
  if (typeof v !== "string") return "";
  return v.length > max ? v.slice(v.length - max) : v;
}

function json(body, status) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

#!/usr/bin/env python3
"""
Read and clean the TimerRoot telemetry database.

Four jobs, all of them the operator's hands on the D1 database:

  report   what is failing, aggregated, worst first. Read-only.
  show     the full run text kept for one signature.
  prune    delete stale detail rows, keeping the permanent aggregate.
  wipe     delete EVERYTHING. This is the "I am done with this service" path.

D1 free gives 100,000 rows written/day and 500 MB. The Worker already caps
ingest and prunes on a cron; this script exists so the caps can be lowered,
the schedule ignored, or the whole database emptied on demand.

Authentication: a Cloudflare API token with D1:Edit, and the account id. Both
come from the environment, never from a file in the repo:

    export CF_API_TOKEN=...
    export CF_ACCOUNT_ID=...

The database id is read from server/wrangler.toml unless --database-id is
given.

Usage:
    python3 tools/telemetry/collect.py report
    python3 tools/telemetry/collect.py report --days 3 --real
    python3 tools/telemetry/collect.py show 1a2b3c4d...
    python3 tools/telemetry/collect.py prune --retention-days 14 --dry-run
    python3 tools/telemetry/collect.py wipe --yes

Exit codes: 0 ok, 1 usage/config error, 2 API error.
"""

import argparse
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"


def load_wrangler():
    """
    The database uuid and name from wrangler.toml, which is the one place they
    are defined. The uuid is None while the file still holds the FILL marker.

    Read rather than duplicated as a constant: a hardcoded name here drifts the
    moment the database is renamed, and every error message then tells the
    operator to create a database that is not the one the Worker uses.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    toml = os.path.join(here, "..", "..", "server", "wrangler.toml")
    uuid = None
    name = None
    try:
        with open(toml, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped.startswith("database_name"):
                    name = stripped.split("=", 1)[1].strip().strip('"')
                elif stripped.startswith("database_id"):
                    value = stripped.split("=", 1)[1].strip().strip('"')
                    if not value.lower().startswith("fill"):
                        uuid = value
    except OSError:
        return None, None
    return uuid, name


def request(method, path, token, payload=None):
    data = None
    headers = {"Authorization": f"Bearer {token}"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path, data=data, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", "replace")
        raise SystemExit(f"API error {err.code}: {body}")
    except urllib.error.URLError as err:
        raise SystemExit(f"network error: {err.reason}")


def execute(account, database_id, token, sql):
    """
    Runs one statement and returns (rows, changes).

    D1 reports an UPDATE/DELETE's effect in `meta.changes`, not in `results`,
    so both are returned: a caller that only reads rows would report every
    deletion as zero.
    """
    out = request(
        "POST",
        f"/accounts/{account}/d1/database/{database_id}/query",
        token,
        {"sql": sql},
    )
    if not out.get("success"):
        raise SystemExit(f"query failed: {json.dumps(out.get('errors'))}")
    result = out["result"]
    first = result[0] if isinstance(result, list) and result else {}
    rows = first.get("results") or []
    meta = first.get("meta") or {}
    changes = int(meta.get("changes") or 0)
    return rows, changes


def scalar(account, database_id, token, sql):
    """The first column of the first row, or 0. Used for COUNT(*)."""
    rows, _ = execute(account, database_id, token, sql)
    if not rows:
        return 0
    first = rows[0]
    if isinstance(first, dict) and first:
        return next(iter(first.values()))
    return 0


def cmd_report(args, account, database_id, token):
    where = f"last_seen >= strftime('%s','now') - {args.days * 86400}"
    if args.real:
        where += " AND real = 1"
    rows, _ = execute(
        account, database_id, token,
        "SELECT fingerprint, sig, certainty, real, reports, devices, mode,"
        " release, profile,"
        " (samples <> '[]') AS has_sample,"
        " datetime(first_seen,'unixepoch') AS first_seen,"
        " datetime(last_seen,'unixepoch') AS last_seen"
        f" FROM sig_stats WHERE {where}"
        " ORDER BY real DESC, devices DESC, reports DESC"
        f" LIMIT {args.limit}")
    if not rows:
        print(f"no signatures in the last {args.days} day(s)")
        return

    print(f"{len(rows)} signature(s), last {args.days} day(s)"
          + (", real only" if args.real else ""))
    print()
    width = max(len(str(r.get("sig", ""))) for r in rows)
    for r in rows:
        flag = "REAL" if r.get("real") else "    "
        # A log marker means a full run is stored and `show` will print it;
        # without one the signature has no evidence to read.
        log = "log " if r.get("has_sample") else "    "
        print(f"{flag}  {log} {str(r.get('sig', '')):<{width}}  "
              f"dev={r.get('devices', 0):<4} rep={r.get('reports', 0):<5} "
              f"{r.get('certainty', '')}  {r.get('mode', '')}")
        detail = " / ".join(str(r.get(k) or "") for k in ("release", "profile")
                            if r.get(k))
        if detail:
            print(f"             {detail}")
        print(f"             seen {r.get('first_seen', '?')} .. {r.get('last_seen', '?')}")
        if r.get("has_sample"):
            print(f"             full run: collect.py show {r.get('fingerprint')}")


def cmd_show(args, account, database_id, token):
    """
    Prints the kept runs for one signature.

    The routes already return this, but getting at it otherwise means knowing
    the fingerprint, the Worker origin and the admin token, and then unwrapping
    JSON to read a log. This is the command that gets run at 2am.
    """
    # The fingerprint is a hash the app made and the Worker only ever stored
    # after checking this same shape. Rechecking it here is what keeps a
    # mistyped argument from becoming something the database has to parse.
    fp = args.fingerprint.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", fp):
        raise SystemExit(f"not a fingerprint: {args.fingerprint!r}"
                         " (expected 8-64 lowercase hex characters)")
    rows, _ = execute(
        account, database_id, token,
        "SELECT sig, certainty, real, reports, devices, release, profile,"
        " samples FROM sig_stats"
        f" WHERE fingerprint = '{fp}'")
    if not rows:
        raise SystemExit(f"no signature with fingerprint {fp}")
    r = rows[0]
    print(f"{r['sig']}  {r['certainty']}  "
          f"{'REAL' if r['real'] else 'suspected'}")
    print(f"devices={r['devices']} reports={r['reports']}")
    if r.get("release") or r.get("profile"):
        print(f"{r.get('release') or ''}  {r.get('profile') or ''}".strip())
    try:
        samples = json.loads(r.get("samples") or "[]")
    except ValueError:
        samples = []
    if not samples:
        print("\nno samples kept for this signature")
        return
    for s in samples:
        when = datetime.datetime.fromtimestamp(
            int(s.get("t", 0)), datetime.timezone.utc).isoformat()
        print(f"\n--- sample {when} {s.get('v', '')} "
              f"{str(s.get('b', ''))[:12]} ---")
        print("# digest")
        print(s.get("d") or "(none)")
        print("# full run")
        if s.get("f"):
            print(s["f"])
        else:
            print("(not captured - this report was sent before full runs"
                  " were kept)")


def charge(account, database_id, token, rows):
    """
    Records rows this script deleted in the same budget table the Worker reads.

    Deletes are billed as rows written by D1, so a manual prune spends the same
    free-plan budget as ingest. Not charging it would leave the Worker believing
    the day is untouched while the account has already spent it, and the two
    together could cross 100,000 rows written without either noticing.
    """
    if rows <= 0:
        return
    execute(
        account, database_id, token,
        "INSERT INTO budget (day, writes)"
        f" VALUES (strftime('%s','now') / 86400 * 86400, {int(rows)})"
        " ON CONFLICT(day) DO UPDATE SET writes = writes + "
        f"{int(rows)}")


def cmd_prune(args, account, database_id, token):
    cutoff = f"strftime('%s','now') - {args.retention_days * 86400}"
    stale = scalar(account, database_id, token,
                   f"SELECT COUNT(*) AS n FROM seen WHERE last_seen < {cutoff}")

    if args.dry_run:
        orphans = scalar(
            account, database_id, token,
            "SELECT COUNT(*) AS n FROM sig_stats"
            f" WHERE real = 0 AND last_seen < {cutoff}"
            " AND NOT EXISTS (SELECT 1 FROM seen"
            " WHERE seen.fingerprint = sig_stats.fingerprint)")
        print(f"would delete {stale} detail row(s) older than"
              f" {args.retention_days} day(s)")
        print(f"would remove {orphans} orphaned non-real signature(s)")
        return

    # Bounded: the Worker's cron deletes in chunks so a big backlog cannot
    # exceed a single statement's time, and so does this.
    deleted = 0
    for _ in range(args.batches):
        _, n = execute(
            account, database_id, token,
            "DELETE FROM seen WHERE rowid IN ("
            f" SELECT rowid FROM seen WHERE last_seen < {cutoff}"
            f" LIMIT {args.batch})")
        deleted += n
        if n < args.batch:
            break

    # Bounded the same way: one unbounded DELETE over a large sig_stats would
    # run until D1 killed the query, and a killed statement still leaves the
    # rows it had already removed charged to the account.
    orphans = 0
    for _ in range(args.batches):
        _, n = execute(
            account, database_id, token,
            "DELETE FROM sig_stats WHERE rowid IN ("
            " SELECT rowid FROM sig_stats"
            f"  WHERE real = 0 AND last_seen < {cutoff}"
            "    AND NOT EXISTS (SELECT 1 FROM seen"
            "      WHERE seen.fingerprint = sig_stats.fingerprint)"
            f"  LIMIT {args.batch})")
        orphans += n
        if n < args.batch:
            break

    charge(account, database_id, token, deleted + orphans)

    print(f"deleted {deleted} detail row(s) older than"
          f" {args.retention_days} day(s)")
    print(f"removed {orphans} orphaned non-real signature(s)")
    print("sig_stats keeps every real signature regardless of age")


def cmd_wipe(args, account, database_id, token):
    if not args.yes:
        raise SystemExit("refusing to wipe without --yes")
    for table in ("seen", "sig_stats"):
        n = scalar(account, database_id, token,
                   f"SELECT COUNT(*) AS n FROM {table}")
        _, changes = execute(account, database_id, token,
                             f"DELETE FROM {table}")
        charge(account, database_id, token, changes)
        print(f"emptied {table} ({changes} of {n} row(s))")
    # budget goes too, or an emptied database keeps refusing reports until
    # midnight because the Worker still sees today's spend.
    n = scalar(account, database_id, token, "SELECT COUNT(*) AS n FROM budget")
    _, changes = execute(account, database_id, token, "DELETE FROM budget")
    print(f"emptied budget ({changes} of {n} row(s))")
    print("database is empty; the Worker's cron recreates nothing until the"
          " next report")


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--account", default=os.environ.get("CF_ACCOUNT_ID"))
    parser.add_argument("--token", default=os.environ.get("CF_API_TOKEN"))
    parser.add_argument("--database-id")
    sub = parser.add_subparsers(dest="command", required=True)

    rep = sub.add_parser("report", help="show failing signatures")
    rep.add_argument("--days", type=int, default=7)
    rep.add_argument("--real", action="store_true",
                     help="only signatures promoted to real")
    rep.add_argument("--limit", type=int, default=50)

    shw = sub.add_parser("show", help="print the runs kept for one signature")
    shw.add_argument("fingerprint", help="from the report output")

    prn = sub.add_parser("prune", help="delete stale detail rows")
    prn.add_argument("--retention-days", type=int, default=30)
    prn.add_argument("--batch", type=int, default=1000)
    prn.add_argument("--batches", type=int, default=50,
                     help="most batches to run; each is one statement")
    prn.add_argument("--dry-run", action="store_true")

    wipe = sub.add_parser("wipe", help="delete everything")
    wipe.add_argument("--yes", action="store_true")

    args = parser.parse_args(argv)
    if not args.token or not args.account:
        raise SystemExit("set CF_API_TOKEN and CF_ACCOUNT_ID, or pass"
                         " --token/--account")
    database_id = args.database_id
    if not database_id:
        database_id, db_name = load_wrangler()
        if not database_id:
            raise SystemExit("no database id: run `wrangler d1 create"
                             f" {db_name or '<name>'}` and put its uuid in"
                             " server/wrangler.toml, or pass --database-id")

    if args.command == "report":
        cmd_report(args, args.account, database_id, args.token)
    elif args.command == "show":
        cmd_show(args, args.account, database_id, args.token)
    elif args.command == "prune":
        cmd_prune(args, args.account, database_id, args.token)
    elif args.command == "wipe":
        cmd_wipe(args, args.account, database_id, args.token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

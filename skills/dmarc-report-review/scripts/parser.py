#!/usr/bin/env python3
"""Review local DMARC aggregates. Errors invalidate the entire batch."""
import argparse
import gzip
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
import zipfile
import zlib
from contextlib import closing
from datetime import datetime, timezone

from report_xml import normalize_domain, parse_xml

LIMIT = 2 * 1024 * 1024
FIELDS = ("total", "passed", "failed", "spf_pass", "dkim_pass", "both_pass")
ACTIONS = ("none", "pass", "quarantine", "reject")


def bounded(stream):
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("size_limit")
    return data


def documents(path):
    if not path.is_file():
        raise ValueError("not_a_file")
    with path.open("rb") as stream:
        data = bounded(stream)
    suffix = path.suffix.lower()
    if data.startswith(b"PK") or suffix == ".zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if not 1 <= len(members) <= 16 or sum(m.file_size for m in members) > LIMIT:
                raise ValueError("zip_limit")
            for m in members:
                if m.is_dir():
                    continue
                if m.flag_bits & 1 or m.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ValueError("unsupported_zip_method")
                if not m.filename.lower().endswith(".xml"):
                    raise ValueError("non_xml_zip_member")
                with archive.open(m) as stream:
                    yield bounded(stream)
    elif data.startswith(b"\x1f\x8b") or suffix in (".gz", ".gzip"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            yield bounded(stream)
    else:
        yield data


def collect(paths, expected):
    pending, errors = {}, []
    duplicates = 0
    for number, path in enumerate(paths, 1):
        try:
            reports = [parse_xml(doc, expected) for doc in documents(path)]
            if not reports:
                raise ValueError("empty_archive")
            for report in reports:
                key = report.pop("key")
                if key in pending:
                    if report["digest"] != pending[key][1]["digest"]:
                        raise ValueError("conflicting_report_id")
                    duplicates += 1
                else:
                    pending[key] = (number, report)
        except ValueError as err:
            code = str(err)
            if not re.fullmatch("[a-z_]{1,60}", code):
                code = "invalid_input"
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, EOFError,
                gzip.BadGzipFile, zlib.error, struct.error):
            code = "corrupt_or_unsupported_archive"
        except OSError:
            code = "unreadable_file"
        else:
            continue
        errors.append({"input": number, "error": code})
    return pending, duplicates, errors


def database(directory):
    if directory is None:
        return sqlite3.connect(":memory:")
    root = directory.resolve()
    skill = Path(__file__).resolve().parents[1]
    if root == skill or skill in root.parents or directory.is_symlink():
        raise ValueError("use_external_private_state")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = root / "aggregates-v1.sqlite3"
    if file.is_symlink() or (file.exists() and not file.is_file()):
        raise ValueError("unsafe_state_file")
    if os.name == "posix":
        for path in (root, file):
            if path.exists():
                info = path.stat()
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError("state_not_private")
    if not file.exists():
        fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    return sqlite3.connect(file)


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def summarize(rows, expected):
    domains = {}
    for (payload,) in rows:
        report = json.loads(payload)
        domain = report["domain"]
        if expected and domain != expected:
            continue
        if domain not in domains:
            domains[domain] = dict.fromkeys(FIELDS, 0)
            domains[domain].update(reports=0, policies=set(), intervals=set(),
                                   disposition=dict.fromkeys(ACTIONS, 0),
                                   failed_disposition=dict.fromkeys(ACTIONS, 0))
        out = domains[domain]
        out["reports"] += 1
        out["policies"].add(report["policy"])
        out["intervals"].add((utc(report["begin"]), utc(report["end"])))
        for field in FIELDS:
            out[field] += report[field]
        for field in ("disposition", "failed_disposition"):
            for action in ACTIONS:
                out[field][action] += report[field][action]
    for out in domains.values():
        out["pass_percent"] = round(100 * out["passed"] / out["total"], 2)
        out["policies"] = sorted(out["policies"])
        out["intervals"] = sorted(out["intervals"])
    return domains


def review(paths, expected=None, state=None):
    if expected is not None:
        expected = normalize_domain(expected)
    pending, duplicates, errors = collect(paths, expected)
    if errors:
        return {"ok": False, "errors": errors}
    with closing(database(state)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        added = 0
        for key, (number, report) in pending.items():
            previous = db.execute("SELECT payload FROM reports WHERE id=?", (key,)).fetchone()
            if previous:
                if json.loads(previous[0])["digest"] != report["digest"]:
                    db.rollback()
                    return {"ok": False, "errors": [{"input": number, "error": "conflicting_report_id"}]}
                duplicates += 1
            else:
                db.execute("INSERT INTO reports VALUES (?, ?)", (key, json.dumps(report, sort_keys=True)))
                added += 1
        domains = summarize(db.execute("SELECT payload FROM reports"), expected)
        return {"ok": True, "scope": "cumulative" if state else "batch",
                "added": added, "duplicates": duplicates, "domains": domains}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--domain", help="Require this policy domain in each input")
    parser.add_argument("--state-dir", help="Dedicated private directory for cumulative counts")
    parser.add_argument("files", nargs="+", type=Path, help="Local XML, GZIP or ZIP files")
    args = parser.parse_args()
    try:
        if args.state_dir is not None and not args.state_dir.strip():
            raise ValueError("empty_state_path")
        state = Path(args.state_dir).expanduser() if args.state_dir else None
        result = review(args.files, args.domain, state)
    except ValueError as err:
        code = str(err)
        result = {"ok": False, "error": code if re.fullmatch("[a-z_]{1,60}", code) else "invalid_state"}
    except (OSError, sqlite3.Error, RuntimeError, KeyError, TypeError, OverflowError):
        result = {"ok": False, "error": "check_state_path_permissions_or_database"}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

"""Archive locators: the digest marker pins a byte RANGE, not a file.

SPEC WO-20261210-2. ``archive_batch()`` returns a locator record —
``{path, offset, length, sha, rows}`` — so the digest marker can publish
``full_text=<path> offset=<n> length=<n> sha=<hex>`` for every truncated item.
``resolve_archive_locator()`` maps a locator to one of ``resolved`` /
``expired`` / ``unpinned`` / ``broken`` — never raising, never returning a
partial batch. The archive still rotates under the locator; the sha is what
distinguishes "your rows are here" from "this file still exists".

The resolver is reached through the module object (``coalesce.``) so these
tests collect at the base commit — where the symbol does not yet exist — and
fail red inside the test body, never at import.
"""
import hashlib
import json
import os
import re
import sys

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import hermes_mesh.coalesce as coalesce  # noqa: E402  (import must follow the sys.path insert)
from hermes_mesh.coalesce import Coalescer  # noqa: E402


def _coalescer(tmp_path, **kw):
    kw.setdefault("window_seconds", 600)
    kw.setdefault("max_items", 25)
    kw.setdefault("preview_chars", 50)
    return Coalescer(str(tmp_path / "pending"), **kw)


def _sized_item(mid, line_bytes):
    """An item whose JSONL line — pending and archived alike — is exactly
    ``line_bytes`` including the newline. Deterministic (received_at pinned)
    so byte ranges can be composed to land on line boundaries."""
    base = {"id": mid, "received_at": 0, "body": ""}
    pad = line_bytes - 1 - len(json.dumps(base, ensure_ascii=False))
    assert pad > 0
    base["body"] = "x" * pad
    return base


def _marker_fields(header):
    """The k=v fields of one digest item header, parsed the way a reader would."""
    return dict(kv.split("=", 1) for kv in header.split() if "=" in kv)


# — AC1 ---------------------------------------------------------------------


def test_marker_carries_range(tmp_path):
    """A truncated item's marker carries offset/length/sha alongside
    full_text=<path> — and the record it was rendered from pins real bytes."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 90})
    locator = c.archive_batch("kore")

    assert isinstance(locator, dict)          # §3a: a locator record, not a bare path
    for field in ("path", "offset", "length", "sha", "rows"):
        assert field in locator
    assert isinstance(locator["offset"], int)
    assert isinstance(locator["length"], int) and locator["length"] > 0
    assert re.fullmatch(r"[0-9a-f]{64}", locator["sha"])

    body, _ = c.build_digest("kore", locator=locator)
    header = next(ln for ln in body.splitlines() if "id=k1" in ln)
    assert f"full_text={locator['path']}" in header
    assert f"offset={locator['offset']}" in header
    assert f"length={locator['length']}" in header
    assert f"sha={locator['sha']}" in header

    # The rendered range really pins the bytes: hashing [offset, offset+length)
    # of the live archive reproduces the published sha.
    with open(locator["path"], "rb") as fh:
        fh.seek(locator["offset"])
        data = fh.read(locator["length"])
    assert len(data) == locator["length"]
    assert hashlib.sha256(data).hexdigest() == locator["sha"]


# — AC2 ---------------------------------------------------------------------


def test_resolves_live_marker(tmp_path):
    """A live locator resolves to the complete archived batch — parsed, and
    exactly the rows the copy wrote, no more."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "received_at": 1, "body": "a" * 90})
    c.add("kore", {"id": "k2", "received_at": 2, "body": "b" * 90})
    c.add("kore", {"id": "k3", "received_at": 3, "body": "short"})   # never archived
    locator = c.archive_batch("kore")

    outcome, rows = coalesce.resolve_archive_locator(locator)
    assert outcome == "resolved"
    assert rows == locator["rows"]                  # the complete batch, parsed
    assert [r["id"] for r in rows] == ["k1", "k2"]  # and only the archived rows
    assert rows[0]["body"] == "a" * 90


# — AC3: the four outcomes, one test each ------------------------------------


def test_outcomes_resolved(tmp_path):
    """resolved: the marker round-trips — digest text -> parsed locator ->
    the batch — with offset/length arriving as STRINGS, as a marker reader
    would build them."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "received_at": 1, "body": "z" * 90})
    locator = c.archive_batch("kore")
    body, _ = c.build_digest("kore", locator=locator)
    header = next(ln for ln in body.splitlines() if "id=k1" in ln)
    fields = _marker_fields(header)

    parsed = {
        "path": fields["full_text"],
        "offset": fields["offset"],
        "length": fields["length"],
        "sha": fields["sha"],
    }
    outcome, rows = coalesce.resolve_archive_locator(parsed)
    assert outcome == "resolved"
    assert [r["id"] for r in rows] == ["k1"]


def test_outcomes_expired(tmp_path):
    """expired: the live file is absent — rotation's ordinary aftermath — and,
    separately, the file exists but the pinned range no longer hashes."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "body": "x" * 90})
    locator = c.archive_batch("kore")

    os.unlink(locator["path"])                       # live file gone entirely
    assert coalesce.resolve_archive_locator(locator) == ("expired", None)

    locator = c.archive_batch("kore")                # re-created live file…
    with open(locator["path"], "r+b") as fh:         # …whose range now lies
        fh.seek(locator["offset"])
        fh.write(b"?" * locator["length"])
    assert coalesce.resolve_archive_locator(locator) == ("expired", None)


def test_outcomes_unpinned(tmp_path):
    """unpinned: a well-formed marker carrying no range fields — the shape
    every pre-change digest wrote. Not expired (nothing rotated), not broken
    (it was valid when written): a third thing, named."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "body": "x" * 90})
    c.archive_batch("kore")
    body, _ = c.build_digest("kore")                  # old-style: path only
    header = next(ln for ln in body.splitlines() if "id=k1" in ln)
    fields = _marker_fields(header)
    assert "offset" not in fields and "sha" not in fields

    outcome, rows = coalesce.resolve_archive_locator({"path": fields["full_text"]})
    assert (outcome, rows) == ("unpinned", None)


def test_outcomes_broken(tmp_path):
    """broken: the marker is malformed, or the store is unreadable — a defect,
    not the passage of time. And never a traceback."""
    c = _coalescer(tmp_path)
    c.add("kore", {"id": "k1", "body": "x" * 90})
    locator = c.archive_batch("kore")
    sha = locator["sha"]
    path = locator["path"]
    cases = [
        "not-a-mapping",
        None,
        {"offset": 0, "length": 4, "sha": sha},                            # missing path
        {"path": path, "offset": "soon", "length": 4, "sha": sha},         # non-numeric
        {"path": path, "offset": 0, "length": 4, "sha": "zz" * 4},         # bad hex
        {"path": path, "offset": 0, "length": 4, "sha": "ab" * 16},        # not a sha256
        {"path": path, "offset": 0, "sha": sha},                           # partial pin
        {"path": path, "offset": -1, "length": 4, "sha": sha},             # negative range
        {"path": path, "offset": True, "length": 4, "sha": sha},           # bool, not int
        {"path": os.path.dirname(path), "offset": 0, "length": 4, "sha": sha},
    ]
    for bad in cases:
        assert coalesce.resolve_archive_locator(bad) == ("broken", None), bad


# — AC4: the rotation guarantee (SPEC §6) --------------------------------------


def test_locator_expires_after_rotation(tmp_path):
    """After rotation, A's range on the re-created live file holds B's rows.
    A sha-checking resolver refuses (expired); a sha-less one reads B's bytes
    as A's and returns WRONG rows — so the assertion lands on the rows, not
    merely on the outcome string. The post-rotation live file is therefore
    made LONGER than offset+length, in lines sized to parse cleanly."""
    c = _coalescer(tmp_path)
    line = 120                                       # > preview_chars + overhead
    c.add("p", _sized_item("a1", 4 * line))          # batch A: one 480-byte row
    loc_a = c.archive_batch("p")
    c.take("p", 1)                                   # a real flush archives then takes
    assert loc_a["offset"] == 0 and loc_a["length"] == 4 * line

    # Rotate for real: push the live archive past ARCHIVE_MAX_BYTES, then let
    # batch B's append trigger the rename.
    with open(loc_a["path"], "ab") as fh:
        fh.write(b"y" * (coalesce.ARCHIVE_MAX_BYTES + 1))
    for i in range(5):
        c.add("p", _sized_item(f"b{i}", line))
    c.archive_batch("p")

    archive = loc_a["path"]
    assert os.path.getsize(archive) > loc_a["offset"] + loc_a["length"]

    # The fixture's premise, on the byte surface: the range A pinned now holds
    # four of B's rows — parseable, and DIFFERENT from A's. This is what makes
    # the mutant return wrong rows instead of refusing at EOF.
    with open(archive, "rb") as fh:
        fh.seek(loc_a["offset"])
        replayed = [
            json.loads(ln)
            for ln in fh.read(loc_a["length"]).decode("utf-8").splitlines()
            if ln.strip()
        ]
    assert [r["id"] for r in replayed] == ["b0", "b1", "b2", "b3"]
    assert [r["id"] for r in replayed] != [r["id"] for r in loc_a["rows"]]

    outcome, rows = coalesce.resolve_archive_locator(loc_a)
    assert outcome == "expired"
    assert rows is None

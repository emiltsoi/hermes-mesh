"""Digest durability: the archive is an append-only copy of what the digest could
not show, rotated inside .delivered/, and every truncated item carries a marker
that tells the truth about whether its full text is reachable.

Adapter-level tests build the real MeshAdapter on the gateway stubs: the defect
lives in shipped ordering (the archive was written four steps after the marker
was composed, and it was overwritten per batch), so the tests exercise shipped
code paths.
"""
import asyncio
import json
import os
import sys
import time

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh.coalesce import Coalescer  # noqa: E402  (import must follow the sys.path insert)


def _coalescer(tmp_path, **kw):
    kw.setdefault("window_seconds", 600)
    kw.setdefault("max_items", 25)
    kw.setdefault("preview_chars", 700)
    return Coalescer(str(tmp_path / "pending"), **kw)


def _make_adapter(tmp_path, preview_chars=700, max_items=None):
    """The real adapter, on the stub gateway, with coalescing enabled into a temp root."""
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    coalesce_cfg = {
        "enabled": True,
        "dir": str(tmp_path / "pending"),
        "window_seconds": 600,
        "preview_chars": preview_chars,
    }
    if max_items is not None:
        coalesce_cfg["max_items"] = max_items
    return MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "testagent",
                "coalesce": coalesce_cfg,
            }
        )
    )


class _FakeRequest:
    """Just enough of aiohttp's Request for _handle_mesh."""

    def __init__(self, body: bytes):
        self._body = body
        self.headers = {"X-Mesh-Timestamp": str(time.time())}

    async def read(self) -> bytes:
        return self._body


def _lines(path):
    with open(path, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip()]


def _generation_names(coal, peer):
    """Rotated archive generations for a peer's stem (live file excluded)."""
    arch_dir = os.path.join(coal.root, ".delivered")
    stem = coal._stem(peer)
    if not os.path.isdir(arch_dir):
        return []
    return sorted(
        n
        for n in os.listdir(arch_dir)
        if n.startswith(stem + ".")
        and n.endswith(".jsonl")
        and n != f"{stem}.jsonl"
    )


def _archive_rows(coal, peer):
    """Every parseable archive row for a peer, live file and rotated generations."""
    arch_dir = os.path.join(coal.root, ".delivered")
    stem = coal._stem(peer)
    rows = {}
    if not os.path.isdir(arch_dir):
        return rows
    for name in sorted(os.listdir(arch_dir)):
        if not (name.startswith(stem + ".") and name.endswith(".jsonl")):
            continue
        for line in _lines(os.path.join(arch_dir, name)):
            row = json.loads(line)
            rows[row["id"]] = row
    return rows


def _drain_inbox(adapter):
    events = []
    while adapter._mesh_inbox.qsize():
        events.append(adapter._mesh_inbox.get_nowait())
    return events


def test_t1_two_consecutive_batches_are_both_recoverable(tmp_path):
    """Two batches from one peer flush back to back; every row of BOTH batches must
    still be recoverable — complete — from the archive afterwards."""
    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    batch_a = {"a1": "alpha " * 30, "a2": "beta " * 30}
    for mid, b in batch_a.items():
        c.add("kore", {"id": mid, "action": "info", "reply": "no", "body": b})
    adapter._flush_coalesced("kore")
    batch_b = {"b1": "gamma " * 30, "b2": "delta " * 30}
    for mid, b in batch_b.items():
        c.add("kore", {"id": mid, "action": "info", "reply": "no", "body": b})
    adapter._flush_coalesced("kore")

    assert adapter._mesh_inbox.qsize() == 2
    rows = _archive_rows(c, "kore")
    for mid, b in {**batch_a, **batch_b}.items():
        assert rows[mid]["body"] == b          # both batches, complete, recoverable


def test_t2_archived_row_holds_the_full_body_after_the_next_flush(tmp_path):
    """A >700 B body is archived whole — and stays whole after the NEXT flush, which
    used to overwrite the archive and destroy it."""
    adapter = _make_adapter(tmp_path)          # preview_chars=700
    c = adapter._coalesce
    big = "0123456789" * 80                    # 800 chars
    c.add("kore", {"id": "big1", "action": "info", "reply": "no", "body": big})
    adapter._flush_coalesced("kore")
    assert _archive_rows(c, "kore")["big1"]["body"] == big

    c.add("kore", {"id": "big2", "action": "info", "reply": "no", "body": "y" * 750})
    adapter._flush_coalesced("kore")
    rows = _archive_rows(c, "kore")
    assert rows["big1"]["body"] == big         # appended, not overwritten
    assert rows["big2"]["body"] == "y" * 750


def test_t3_crash_mid_append_leaves_no_readable_partial_row(tmp_path):
    """A crash that dies mid-append leaves a torn tail; the next archive append must
    mend it rather than concatenate onto it, so no partial line is readable as a row."""
    c = _coalescer(tmp_path, preview_chars=50)
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 80})
    c.archive_batch("kore")
    c.take("kore", 1)                          # first flush completes; k1 leaves pending
    archive = c._archive_path("kore")
    with open(archive, "a", encoding="utf-8") as fh:
        fh.write('{"id": "torn", "body": "')   # crash mid-append: fragment, no newline

    c.add("kore", {"id": "k2", "action": "info", "reply": "no", "body": "y" * 80})
    c.archive_batch("kore")

    rows = [json.loads(line) for line in _lines(archive)]   # every readable line parses whole
    assert [r["id"] for r in rows] == ["k1", "k2"]
    assert "torn" not in open(archive, encoding="utf-8").read()


def test_t4_rotation_honours_its_bounds_and_never_splits_a_row(tmp_path, monkeypatch):
    """Rotation renames a >16MB or >30d live archive whole (never mid-row), keeps at
    most 3 generations, never deletes one younger than 30 days, and records
    cap-exceeded rather than enforce the cap into a loss."""
    c = _coalescer(tmp_path, preview_chars=50)
    archive = c._archive_path("kore")
    arch_dir = os.path.dirname(archive)
    stem = os.path.basename(archive)[: -len(".jsonl")]
    aged = time.time() - (31 * 86400)

    # — age bound: a 31-day-old live archive rotates on the next append.
    with open(archive, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": "old1", "body": "o" * 60}) + "\n")
    os.utime(archive, (aged, aged))
    c.add("kore", {"id": "new1", "action": "info", "reply": "no", "body": "n" * 60})
    c.archive_batch("kore")
    assert [json.loads(ln)["id"] for ln in _lines(archive)] == ["new1"]
    gens = _generation_names(c, "kore")
    assert len(gens) == 1
    gen_rows = [json.loads(ln) for ln in _lines(os.path.join(arch_dir, gens[0]))]
    assert gen_rows == [{"id": "old1", "body": "o" * 60}]     # whole row, never split

    # — size bound: a live archive over the byte cap rotates the same way.
    monkeypatch.setattr("hermes_mesh.coalesce.ARCHIVE_MAX_BYTES", 100)
    assert os.path.getsize(archive) > 100
    c.add("kore", {"id": "new2", "action": "info", "reply": "no", "body": "m" * 60})
    c.archive_batch("kore")
    assert len(_generation_names(c, "kore")) == 2

    # — generation cap: seed three more >30d generations; rotation prunes oldest-first
    #   down to three, and every deleted generation is recorded.
    from hermes_mesh.common import get_metrics

    before = get_metrics().get("archive", {}).get("pruned", 0)
    for i in range(3):
        g = os.path.join(arch_dir, f"{stem}.2020010{i}T000000.jsonl")
        with open(g, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"id": f"seed{i}", "body": "s" * 60}) + "\n")
        os.utime(g, (aged, aged))
    os.utime(archive, (aged, aged))
    c.add("kore", {"id": "new3", "action": "info", "reply": "no", "body": "p" * 60})
    c.archive_batch("kore")
    gens = _generation_names(c, "kore")
    assert len(gens) == 3                                     # cap of 3 honoured
    assert get_metrics()["archive"]["pruned"] - before == 3   # each deletion recorded
    for name in gens:                                         # and still whole rows
        for line in _lines(os.path.join(arch_dir, name)):
            assert isinstance(json.loads(line), dict)

    # — age floor outranks the cap: seed four YOUNG generations; rotation may still
    #   prune the over-floor ones but must keep everything inside it and record
    #   cap-exceeded rather than delete to make room.
    young_names = [f"{stem}.2099010{i}T000000.jsonl" for i in range(4)]
    for name in young_names:
        g = os.path.join(arch_dir, name)
        with open(g, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"id": f"young{name[-7]}", "body": "t" * 60}) + "\n")
    os.utime(archive, (aged, aged))
    c.add("kore", {"id": "new4", "action": "info", "reply": "no", "body": "q" * 60})
    c.archive_batch("kore")
    gens = _generation_names(c, "kore")
    assert len(gens) == 5                                     # over the cap of 3, deliberately
    for name in young_names:
        assert name in gens                                   # every in-floor generation kept
        for line in _lines(os.path.join(arch_dir, name)):
            assert isinstance(json.loads(line), dict)         # nothing pruned, nothing torn
    assert get_metrics().get("archive", {}).get("cap-exceeded", 0) >= 1


def test_t5_ellipsis_marker_still_renders_for_truncated_bodies(tmp_path):
    """The visible ' […]' decoration stays on the truncated preview — and the header
    now also says how much it hid."""
    c = _coalescer(tmp_path, preview_chars=50)
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "z" * 120})
    c.archive_batch("kore")
    body, _ = c.build_digest("kore")
    assert " […]" in body
    assert "truncated=yes remaining_chars=70" in body


def test_t6_a_batch_with_exactly_one_item_over_700b_is_marked(tmp_path):
    """One item over the preview budget carries truncated=yes with the hidden count;
    its short sibling in the same digest says truncated=no."""
    c = _coalescer(tmp_path, preview_chars=700)
    c.add("kore", {"id": "only1", "action": "info", "reply": "no", "body": "q" * 701})
    c.add("kore", {"id": "small", "action": "info", "reply": "no", "body": "short"})
    c.archive_batch("kore")
    body, _ = c.build_digest("kore")
    header1 = next(ln for ln in body.splitlines() if "id=only1" in ln)
    header2 = next(ln for ln in body.splitlines() if "id=small" in ln)
    assert "truncated=yes" in header1
    assert "remaining_chars=1" in header1                     # characters, not bytes
    assert "truncated=no" in header2
    assert "remaining_chars" not in header2


def test_t7_an_urgent_body_over_700b_arrives_whole_and_unmarked(tmp_path):
    """An urgent envelope flushes its peer's pending digest first, then arrives itself —
    whole body, no preview, no truncation marker. Truncation is a digest-only device."""
    adapter = _make_adapter(tmp_path)
    c = adapter._coalesce
    c.add("kore", {"id": "held1", "action": "info", "reply": "no", "body": "h" * 900})
    urgent_body = "U" * 900
    text = f"[mesh][from:kore][to:testagent][id:urg-9][action:do][reply:yes] {urgent_body}"
    req = _FakeRequest(json.dumps({"from": "kore", "text": text}).encode())
    resp = asyncio.run(adapter._handle_mesh(req))
    assert resp.status == 202

    digest, urgent = _drain_inbox(adapter)                    # digest lands first
    assert "truncated=yes remaining_chars=200" in digest.text
    assert urgent_body in urgent.text                         # whole, not a preview
    assert " […]" not in urgent.text
    assert "truncated=yes" not in urgent.text                 # unmarked


def test_t8_a_rotated_archive_is_still_findable_by_msg_id(tmp_path):
    """After rotation the row lives in a timestamped generation — a reader searching
    by msg_id across .delivered/ still resolves it, complete."""
    c = _coalescer(tmp_path, preview_chars=50)
    c.add("kore", {"id": "rot-target", "action": "info", "reply": "no", "body": "r" * 90})
    c.archive_batch("kore")
    c.take("kore", 1)                                         # full flush, batch gone

    aged = time.time() - (31 * 86400)
    os.utime(c._archive_path("kore"), (aged, aged))           # force rotation next append
    c.add("kore", {"id": "later", "action": "info", "reply": "no", "body": "s" * 90})
    c.archive_batch("kore")

    assert _generation_names(c, "kore")                       # the rotation happened
    rows = _archive_rows(c, "kore")                           # scans live + generations
    assert rows["rot-target"]["body"] == "r" * 90             # still resolvable by msg_id
    assert rows["later"]["body"] == "s" * 90


def test_t9_first_batch_full_text_survives_the_second_flush(tmp_path):
    """After a peer's SECOND flush the FIRST batch's truncated full text is still
    retrievable by id — the overwrite used to destroy it on batch two."""
    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    first = "F" * 200
    c.add("kore", {"id": "first", "action": "info", "reply": "no", "body": first})
    adapter._flush_coalesced("kore")
    c.add("kore", {"id": "second", "action": "info", "reply": "no", "body": "S" * 200})
    adapter._flush_coalesced("kore")

    rows = _archive_rows(c, "kore")
    assert rows["first"]["body"] == first                     # still retrievable by id
    assert rows["second"]["body"] == "S" * 200


def test_t10_a_body_containing_a_literal_ellipsis_is_not_marked(tmp_path):
    """A short body that legitimately contains ' […]' is NOT reported truncated — the
    marker keys on the length comparison, never on the decoration."""
    c = _coalescer(tmp_path, preview_chars=700)
    literal = "note: already saw this […] earlier"
    c.add("kore", {"id": "lit1", "action": "info", "reply": "no", "body": literal})
    c.archive_batch("kore")
    body, _ = c.build_digest("kore")

    header = next(ln for ln in body.splitlines() if "id=lit1" in ln)
    assert "truncated=no" in header
    assert "remaining_chars" not in header
    assert "full_text" not in header                          # no locator needed
    assert literal in body                                    # its […] is the body's own
    assert not os.path.exists(c._archive_path("kore"))        # nothing truncated -> nothing archived


def test_t11_archive_jsonl_inside_delivered_never_becomes_a_peer(tmp_path):
    """A *.jsonl under .delivered/ is an archive, never a queue: peers() must not
    surface it as a sender — while a real queue file in the pending root still is."""
    c = _coalescer(tmp_path)
    arch = c._archive_path("ghost")
    with open(arch, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": "g1", "body": "archived"}) + "\n")
    assert "ghost" not in c.peers()                           # archive != sender
    c.add("real", {"id": "r1", "action": "info", "reply": "no", "body": "y"})
    assert "real" in c.peers()                                # the root queue still scans


def test_t12_archive_failure_degrades_the_marker_not_the_delivery(tmp_path, monkeypatch):
    """If the archive copy raises: the digest is still delivered, its truncated items
    say full_text=unavailable with no path, archive/write-failed is recorded, and the
    pending rows stay on disk — deleting them would lose the only complete copy."""
    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 90})

    def boom(peer):
        raise OSError("disk full")

    monkeypatch.setattr(c, "archive_batch", boom)
    adapter._flush_coalesced("kore")

    events = _drain_inbox(adapter)
    assert len(events) == 1                                   # (a) still delivered
    header = next(ln for ln in events[0].text.splitlines() if "id=k1" in ln)
    assert "truncated=yes" in header                          # (b) truthful marker…
    assert "remaining_chars=40" in header
    assert "full_text=unavailable" in header
    assert c._archive_path("kore") not in events[0].text      # …with no dead locator
    from hermes_mesh.common import get_metrics

    assert get_metrics()["archive"]["write-failed"] >= 1      # (c) recorded
    assert [i["id"] for i in c.pending("kore")] == ["k1"]     # (d) still on disk


def test_t12b_a_failed_archive_retries_then_abandons_at_the_bound(tmp_path, monkeypatch):
    """Deliver once; retry the COPY, never the MAIL — but only up to
    ARCHIVE_RETRY_MAX times. With the copy failing permanently, every flush while
    attempts <= ARCHIVE_RETRY_MAX enqueues NOTHING (the mail was delivered on the
    first flush; only the copy is owed), and the flush where attempts exceeds the
    bound enqueues exactly ONE digest — the abandonment notice. A peer whose disk
    recovers inside the bound still owes only the copy: it lands and the rows are
    taken, still with no new digest."""
    import hermes_mesh.coalesce as _coalesce_mod

    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 90})

    def boom(peer, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(c, "archive_batch", boom)
    adapter._flush_coalesced("kore")
    assert len(_drain_inbox(adapter)) == 1                    # the one honest digest

    for _ in range(_coalesce_mod.ARCHIVE_RETRY_MAX):
        adapter._flush_coalesced("kore")                      # fault persists…
        assert _drain_inbox(adapter) == []                    # …copy retried, no mail

    adapter._flush_coalesced("kore")                          # attempts > MAX: abandon
    assert len(_drain_inbox(adapter)) == 1                    # exactly ONE lost digest

    c.add("daji", {"id": "d1", "action": "info", "reply": "no", "body": "y" * 90})
    adapter._flush_coalesced("daji")                          # digest + degraded marker
    assert len(_drain_inbox(adapter)) == 1
    adapter._flush_coalesced("daji")                          # attempts=1: retry fails
    assert _drain_inbox(adapter) == []
    monkeypatch.delattr(c, "archive_batch")                   # the disk recovers in time
    adapter._flush_coalesced("daji")                          # attempts=2, still inside
    assert _drain_inbox(adapter) == []                        # still no new digest…
    assert c.pending("daji") == []                            # …but the rows were taken
    assert _archive_rows(c, "daji")["d1"]["body"] == "y" * 90  # and the copy landed


def test_t13_the_retry_copies_exactly_the_delivered_slice(tmp_path, monkeypatch):
    """The recovery copy is pinned to the rows the delivered digest covered (limit),
    not the first max_items of a queue that grew meanwhile: held rows beyond that
    slice — longer than preview_chars — stay out of the archive until the flush
    where they themselves enter taken. Archiving them early would attach full text
    to a locator no digest ever published."""
    adapter = _make_adapter(tmp_path, preview_chars=50, max_items=3)
    c = adapter._coalesce
    for mid in ("d1", "d2"):
        c.add("kore", {"id": mid, "action": "info", "reply": "no", "body": mid * 60})

    def boom(peer, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(c, "archive_batch", boom)
    adapter._flush_coalesced("kore")          # digest of d1,d2 delivered; copy degraded
    assert len(_drain_inbox(adapter)) == 1

    for mid in ("h1", "h2"):                  # the queue grows past max_items…
        c.add("kore", {"id": mid, "action": "info", "reply": "no", "body": mid * 60})

    monkeypatch.delattr(c, "archive_batch")   # …before the disk recovers
    adapter._flush_coalesced("kore")          # recovery: copy the delivered slice, take it

    rows = _archive_rows(c, "kore")
    assert rows["d1"]["body"] == "d1" * 60    # the published locator resolves
    assert rows["d2"]["body"] == "d2" * 60
    assert "h1" not in rows                   # h1 is inside the first max_items yet must
    assert "h2" not in rows                   # NOT be copied — it was never in a digest
    assert [i["id"] for i in c.pending("kore")] == ["h1", "h2"]

    adapter._flush_coalesced("kore")          # h1,h2 enter taken on their own flush
    rows = _archive_rows(c, "kore")
    assert rows["h1"]["body"] == "h1" * 60    # archived whole — on THEIR delivery
    assert rows["h2"]["body"] == "h2" * 60


def test_t14_incremented_archive_counters_are_visible_in_the_health_payload():
    """The regression guard for the finding: archive/cap-exceeded and
    archive/pruned land in _METRICS["archive"], which the fixed six-key summary
    used to drop entirely — a counter that is incremented and read by nothing is
    indistinguishable from a healthy system, and must fail a test, not just a
    review."""
    from hermes_mesh.common import get_metrics, record_metric
    from hermes_mesh.session_relay import handle_mesh_health

    # The accumulator is a module global with no reset, so only a delta is
    # stable under collection order.
    before_exceeded = get_metrics().get("archive", {}).get("cap-exceeded", 0)
    before_pruned = get_metrics().get("archive", {}).get("pruned", 0)
    record_metric("archive", "cap-exceeded", 1)
    record_metric("archive", "pruned", 1)

    payload = handle_mesh_health({})
    categories = payload["metrics"]["metrics_by_category"]
    assert categories["archive"]["cap-exceeded"] - before_exceeded == 1
    assert categories["archive"]["pruned"] - before_pruned == 1


def test_t15_metrics_by_category_is_additive_and_the_six_keys_survive(tmp_path, monkeypatch):
    """metrics_by_category exposes every recorded category — archive included —
    after an archive operation, while the six original summary keys (plus
    last_event_time) keep their names and shapes for existing readers."""
    from hermes_mesh.common import get_metrics, get_metrics_summary

    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 90})

    def boom(peer, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(c, "archive_batch", boom)
    # The accumulator is a module global with no reset, so only a delta is
    # stable under collection order.
    before_failed = get_metrics().get("archive", {}).get("write-failed", 0)
    adapter._flush_coalesced("kore")          # an archive operation: write-failed

    summary = get_metrics_summary()
    for key in (
        "mesh_send_total",
        "mesh_send_failed",
        "mesh_receive_total",
        "mesh_receive_unauthorized",
        "mesh_receive_rate_limited",
        "mesh_receive_duplicate",
    ):
        assert isinstance(summary[key], int)                  # six counters, unchanged
    assert isinstance(summary["last_event_time"], dict)       # unchanged shape
    assert "archive" in summary["metrics_by_category"]
    assert summary["metrics_by_category"]["archive"]["write-failed"] - before_failed == 1


def test_t16_the_abandoned_digest_says_lost_and_the_rows_are_taken(tmp_path, monkeypatch):
    """The abandonment digest is the loud end of a bounded retry: its truncated
    items say full_text=lost — no path anywhere, because the copy never landed and
    the pending rows are taken with the digest — archive/abandoned is recorded,
    and no later flush owes that peer anything."""
    import hermes_mesh.coalesce as _coalesce_mod
    from hermes_mesh.common import get_metrics

    adapter = _make_adapter(tmp_path, preview_chars=50)
    c = adapter._coalesce
    c.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "x" * 90})

    def boom(peer, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(c, "archive_batch", boom)
    adapter._flush_coalesced("kore")
    _drain_inbox(adapter)                                     # the unavailable digest

    before = get_metrics().get("archive", {}).get("abandoned", 0)
    for _ in range(_coalesce_mod.ARCHIVE_RETRY_MAX + 1):
        adapter._flush_coalesced("kore")
    events = _drain_inbox(adapter)
    assert len(events) == 1                                   # exactly one lost digest
    header = next(ln for ln in events[0].text.splitlines() if "id=k1" in ln)
    assert "full_text=lost" in header                         # stop looking…
    assert c._archive_path("kore") not in events[0].text      # …and no dead locator
    assert get_metrics()["archive"]["abandoned"] - before == 1
    assert c.pending("kore") == []                            # the rows were taken
    adapter._flush_coalesced("kore")
    assert _drain_inbox(adapter) == []                        # nothing more is owed


def test_t17_reading_the_health_surface_creates_no_categories():
    """The direct regression guard for the subscript defect: in a FRESH
    interpreter, get_metrics_summary() must leave get_metrics() EMPTY — one
    _METRICS["send"] read was enough to mint an empty "send" category, so the
    health payload's content used to depend on whether health had ever been
    read. Reading must not write. It runs in a subprocess because in THIS
    process the module-global accumulator is already populated legitimately —
    only a fresh interpreter can see the empty start."""
    import subprocess
    import textwrap

    script = textwrap.dedent(
        f"""
        import sys
        sys.path.insert(0, {_HERE!r})
        from hermes_mesh.common import get_metrics, get_metrics_summary
        get_metrics_summary()
        assert get_metrics() == {{}}, get_metrics()
        """
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def _seed_generation(arch_dir, stem, stamp, age_days):
    """Write one rotated-generation file for `stem` and set its mtime `age_days` back."""
    name = f"{stem}.{stamp}.jsonl"
    path = os.path.join(arch_dir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": stamp, "body": "s" * 60}) + "\n")
    t = time.time() - age_days * 86400
    os.utime(path, (t, t))
    return name


def test_t18a_pruner_records_cap_exceeded_once_when_every_excess_is_young(tmp_path):
    """T18 arm A — the pruner's WRITER, exercised directly (T14 only proved the
    counter's plumbing reaches the health payload): with
    ARCHIVE_MAX_GENERATIONS + 2 rotated generations ALL inside the 30-day floor,
    _prune_generations must record archive/cap-exceeded exactly once and delete
    nothing — the floor outranks the cap, so the cap is exceeded on purpose."""
    import hermes_mesh.coalesce as _coalesce_mod
    from hermes_mesh.common import get_metrics

    c = _coalescer(tmp_path)
    archive = c._archive_path("kore")
    arch_dir = os.path.dirname(archive)
    stem = os.path.basename(archive)[: -len(".jsonl")]

    seeded = [
        _seed_generation(arch_dir, stem, f"202611{i}T000000", age)
        for i, age in enumerate((0.5, 1, 2, 3, 4))
    ]
    assert len(seeded) == _coalesce_mod.ARCHIVE_MAX_GENERATIONS + 2

    # The accumulator is a module global with no reset, so only a delta is
    # stable under collection order.
    before = get_metrics().get("archive", {}).get("cap-exceeded", 0)
    c._prune_generations(arch_dir, stem)

    assert get_metrics()["archive"]["cap-exceeded"] - before == 1
    assert sorted(os.listdir(arch_dir)) == sorted(seeded)     # nothing was deleted


def test_t18b_pruner_records_pruned_not_cap_exceeded_when_the_excess_is_old(tmp_path):
    """T18 arm B — same over-cap pressure, but the excess generations are past
    the floor: _prune_generations deletes exactly the oldest excess, records
    each deletion as archive/pruned, and never touches cap-exceeded."""
    import hermes_mesh.coalesce as _coalesce_mod
    from hermes_mesh.common import get_metrics

    c = _coalescer(tmp_path)
    archive = c._archive_path("kore")
    arch_dir = os.path.dirname(archive)
    stem = os.path.basename(archive)[: -len(".jsonl")]

    excess = 2
    old_names = [
        _seed_generation(arch_dir, stem, f"202001{i}T000000", 31 + i)
        for i in range(excess)
    ]
    young_names = [
        _seed_generation(arch_dir, stem, f"202611{i}T000000", 1 + i)
        for i in range(_coalesce_mod.ARCHIVE_MAX_GENERATIONS)
    ]

    # The accumulator is a module global with no reset, so only a delta is
    # stable under collection order.
    metrics = get_metrics().get("archive", {})
    before_pruned = metrics.get("pruned", 0)
    before_cap = metrics.get("cap-exceeded", 0)
    c._prune_generations(arch_dir, stem)

    after = get_metrics()["archive"]
    assert after["pruned"] - before_pruned == excess          # each deletion recorded
    assert after.get("cap-exceeded", 0) - before_cap == 0     # the floor was never hit
    assert set(os.listdir(arch_dir)) == set(young_names)      # exactly the old excess is gone
    for name in old_names:
        assert name not in os.listdir(arch_dir)

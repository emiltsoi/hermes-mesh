"""Inbound mesh coalescing — the backpressure the transport never had.

Why this exists (2026-10-24): every mesh message spawned a turn, whether or not the envelope asked
for a reply. `action: info, reply: no` was read as "no cost", and it never was: arrival is the cost.
One seat measured 167 inbound messages in a day — 167 turns that were not work, on a day when the
fleet was trying to do something else. The loop then fed itself: each long reply earned a long reply.

Two rules, both applied at the receiver, because the receiver is the only party that can say what a
turn is worth:

  1. COALESCE — non-urgent traffic from one peer waits on disk and arrives as ONE turn carrying all
     of it, once the oldest pending item is older than the window (checked every 30 s). Ten
     informational messages cost one turn, not ten — and because the trigger is the OLDEST item's
     age rather than a stretch of quiet, a steadily-talking peer is still flushed roughly every
     tick. That is what prevents starvation: the window bounds the wait, it does not require silence.
  2. NEVER DELAY URGENT — an envelope that asks for action (`action: do`, or any `reply:` other than
     "no") flushes that peer's pending digest first, then arrives immediately. Order is preserved:
     the digest is always older than the urgent message that triggered it.

Nothing is dropped. Pending items live in a per-peer JSONL file under the seat's mesh state dir, so a
restart loses nothing, and every digest carries the path to the full text so a truncated item can be
read in full.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from collections.abc import Mapping
from typing import Any, Iterable, Optional
from urllib.parse import quote, unquote

logger = logging.getLogger(__name__)

DEFAULT_WINDOW_SECONDS = 600      # how long informational traffic waits for company
DEFAULT_MAX_ITEMS = 25            # a digest never grows past this; the rest stays on disk
DEFAULT_PREVIEW_CHARS = 700       # per item in the digest body

ARCHIVE_MAX_BYTES = 16 * 1024 * 1024    # rotate the live archive once it passes this size
# ARCHIVE_MAX_AGE_SECONDS is deliberately BOTH the rotation trigger below and the
# prune floor in _prune_generations — do not "simplify" the two uses apart. A file's
# mtime is its last append, so a rotated generation's mtime is the write time of its
# NEWEST row. A file rotated for age therefore has an mtime 30 days old, meaning
# every row in it is at least 30 days old and deleting it destroys nothing inside
# the promise. A file rotated for SIZE has mtime = now and can hold rows minutes
# old — the floor protects exactly that file for its full 30 days, which is the case
# the floor exists for. And because mtime is the last append, age-rotation only
# fires after 30 days with no appends at all: it is idle collection, not retention
# control — nothing should expect it to bound the archive's growth.
ARCHIVE_MAX_AGE_SECONDS = 30 * 86400    # and once its mtime is this old
ARCHIVE_MAX_GENERATIONS = 3             # rotated generations kept per stem, age floor permitting
# A flush-side bound on the copy retry, not a storage bound: a digest delivered
# with full_text=unavailable is owed only its archive copy, and the flush retries
# it once per tick — at most this many times (8 ≈ 4 minutes at the 30 s tick).
# Past the bound the flush delivers ONE final digest marked full_text=lost and
# takes the rows: an unbounded retry is silent starvation — the peer never
# receives another digest while its pending file grows on the failing disk.
ARCHIVE_RETRY_MAX = 8


def _metric(name: str, value: int = 1) -> None:
    """Best-effort archive counter under the ``archive`` category.

    ``hermes_mesh.common`` is only reachable when this module is imported as part of the
    package; the coalesce unit tests also load it standalone by file path, where there is
    no package context and no metrics sink — the counter is then simply dropped rather
    than making a bookkeeping call able to break storage.
    """
    try:
        from .common import record_metric
    except Exception:
        return
    try:
        record_metric("archive", name, value)
    except Exception:
        pass


def peer_stem(peer: str) -> str:
    """Filesystem-safe, collision-free stem for a peer name.

    Sanitizing alone maps ``a b`` and ``a_b`` to the same file, merging two peers' mail under
    one attribution, and hashing only the names it mangled still lets a legal name land on a
    mangled one (``a b`` and ``a_b.<that-hash>`` shared a queue). Percent-encoding the RAW
    name is injective instead: every name maps to exactly one stem and unquote() recovers it,
    so no two senders can ever share a pending file.

    Injective per BYTE, that is — filesystems fold case, and on a case-insensitive host
    ``kore`` and ``Kore`` quote differently yet still land on one file. A short sha1 of the
    RAW name is appended unconditionally, so stems that fold together still differ in their
    suffix. Unreserved characters stay readable — ``kore`` stays ``kore.<hash>.jsonl`` — and
    ``peers()`` strips the suffix and unquotes back to the true name.

    Shared with the receipt store (receipts.py), which names its per-agent files
    with the identical encoding.
    """
    digest = hashlib.sha1(peer.encode("utf-8")).hexdigest()[:8]
    return f"{quote(peer, safe='')}.{digest}"


def _urgent(action: str, reply: str) -> bool:
    """An envelope that asks for something is never coalesced."""
    if (reply or "").strip().lower() not in {"", "no"}:
        return True
    return (action or "").strip().lower() == "do"


def resolve_archive_locator(locator: Mapping[str, object]) -> tuple[str, list[dict] | None]:
    """Return (outcome, rows).

    outcome in {"resolved", "expired", "unpinned", "broken"}.
    rows is the parsed batch when outcome == "resolved", else None.

    A pinned locator names a byte RANGE, not a file: ``path`` plus the
    ``offset``/``length``/``sha`` of ``[offset, offset+length)`` in the live
    archive. The file keeps growing and still rotates away; the range does not.
    ``expired`` — the live file is absent, or the range no longer hashes — is
    the ordinary aftermath of rotation, produced by the mechanism itself, so it
    is never an alarm. ``broken`` — a malformed marker, or a store that cannot
    be read — is a defect. ``unpinned`` is the third thing: a well-formed
    pre-change marker carrying no range fields, which neither verifies like
    ``resolved`` nor lies about its age like ``broken`` would.

    It never raises for a bad locator: anything that cannot be read as one of
    those four is ``broken``, not a traceback. And ``resolved`` returns the
    complete batch or nothing — never a partial list.
    """
    if not isinstance(locator, Mapping):
        return "broken", None
    path = locator.get("path")
    if not isinstance(path, str) or not path:
        return "broken", None
    pinned = [k for k in ("offset", "length", "sha") if k in locator]
    if not pinned:
        return "unpinned", None
    if len(pinned) != 3:
        return "broken", None          # a partial pin is malformed, not historical
    try:
        offset = int(locator["offset"])
        length = int(locator["length"])
    except (TypeError, ValueError):
        return "broken", None
    if offset < 0 or length < 0:
        return "broken", None
    for raw in (locator["offset"], locator["length"]):
        # int() silently coerces bools and truncates floats — neither is a range.
        if isinstance(raw, bool) or (isinstance(raw, float) and not raw.is_integer()):
            return "broken", None
    sha = locator["sha"]
    if not (
        isinstance(sha, str)
        and len(sha) == 64
        and all(c in "0123456789abcdefABCDEF" for c in sha)
    ):
        return "broken", None
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(length)
    except FileNotFoundError:
        return "expired", None         # the ordinary post-rotation state
    except (OSError, ValueError, OverflowError):
        return "broken", None          # unreadable store: permission, a directory
    if len(data) != length or hashlib.sha256(data).hexdigest() != sha:
        return "expired", None         # the range moved on — nothing to alarm on
    try:
        rows = []
        for line in data.decode("utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("archived row is not an object")
            rows.append(row)
    except (UnicodeDecodeError, ValueError):
        # The hash matched, so the corruption is inside the batch itself.
        return "broken", None
    return "resolved", rows


class Coalescer:
    """Per-peer pending queue with a time-based flush."""

    def __init__(
        self,
        root: str,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_items: int = DEFAULT_MAX_ITEMS,
        preview_chars: int = DEFAULT_PREVIEW_CHARS,
    ) -> None:
        self.root = root
        self.window_seconds = float(window_seconds)
        self.max_items = int(max_items)
        self.preview_chars = int(preview_chars)
        os.makedirs(self.root, exist_ok=True)

    # -- storage ---------------------------------------------------------
    def _stem(self, peer: str) -> str:
        """Filesystem-safe stem for a peer name — delegates to ``peer_stem``."""
        return peer_stem(peer)

    def _path(self, peer: str) -> str:
        return os.path.join(self.root, f"{self._stem(peer)}.jsonl")

    def _archive_path(self, peer: str) -> str:
        """Where the most recently delivered batch is kept, readable by the digest's reader.

        Archives live in their own subdirectory, never beside the pending queues. A sibling name is
        not safe: ``foo.delivered`` is a valid sender, and its pending queue would then land on
        exactly the file that is ``foo``'s archive — ``foo``'s flush would destroy ``foo.delivered``'s
        mail, and ``peers()`` would hide it so it never flushed. A directory cannot be reached by any
        peer name, because no name may contain a path separator.
        """
        safe = self._stem(peer)
        arch_dir = os.path.join(self.root, ".delivered")
        os.makedirs(arch_dir, exist_ok=True)
        return os.path.join(arch_dir, f"{safe}.jsonl")

    def _pending_lines(self, peer: str) -> list[str]:
        """Raw non-blank lines of the peer's pending file, malformed rows included."""
        path = self._path(peer)
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as fh:
            return [line.strip() for line in fh if line.strip()]

    def _mend_tail(self, path: str) -> None:
        """Repair a crash-torn final line so the next append does not corrupt a row.

        A crash mid-append leaves a final line without its newline, and concatenating the
        next append onto it corrupts BOTH lines — pending() then skips them forever. But
        truncation is only right for a genuinely torn write: a write can flush the whole row
        and die before the newline, and that fragment is good mail. Parse the tail after the
        last newline — if it is complete JSON keep it and just mend the line end; only an
        unparseable fragment is truncated away. Best-effort: a fault here must never refuse
        the append itself. Shared by the pending queue and the archive, which are both
        append-only JSONL files with the same crash window.
        """
        try:
            if os.path.getsize(path):
                with open(path, "rb+") as fh:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.seek(0)
                        data = fh.read()
                        cut = data.rfind(b"\n") + 1
                        try:
                            json.loads(data[cut:].decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            fh.truncate(cut)
                            logger.warning(
                                "[mesh] coalesce: dropped torn final line in %s", path
                            )
                        else:
                            fh.seek(0, os.SEEK_END)
                            fh.write(b"\n")
                            logger.warning(
                                "[mesh] coalesce: kept intact final row missing its newline in %s",
                                path,
                            )
        except OSError:
            pass

    def pending(self, peer: str) -> list[dict]:
        items: list[dict] = []
        for line in self._pending_lines(peer):
            try:
                row = json.loads(line)
            except ValueError:
                # Not just JSONDecodeError: on Python >= 3.11 an integer literal longer than the
                # interpreter's int/str digit limit (4300 by default) makes json.loads raise a plain
                # ValueError from int(), which JSONDecodeError does not cover. Catching the narrower
                # class let ONE such row abort the whole scan for that peer, so its queue neither
                # flushed nor drained. JSONDecodeError is a ValueError subclass, so this covers both.
                logger.warning("[mesh] coalesce: skipping unparsable pending line for %s", peer)
                continue
            # Valid JSON is not necessarily a row: "123" and "[1]" parse fine and then explode on
            # item.get() inside build_digest, which would abort the whole flush scan.
            if not isinstance(row, dict):
                logger.warning("[mesh] coalesce: skipping non-object pending row for %s", peer)
                continue
            items.append(row)
        return items

    def peers(self) -> list[str]:
        out = []
        for name in sorted(os.listdir(self.root)):
            # Archives live in the `.delivered/` subdirectory, so every `*.jsonl` beside the queues is
            # a pending queue. There must be NO name-based exclusion here: `foo.delivered` is a valid
            # sender, and filtering its suffix would hide its pending mail from every flush forever.
            # Stems are percent-encoded and carry a trailing `.<8 hex of sha1(raw name)>` —
            # strip the suffix, then unquote hands the caller back the true peer name so the
            # flush loop resolves the same file again. A stem whose tail is not a hash suffix
            # (a queue written by an older layout) keeps it — the decode stays lossless.
            if name.endswith(".jsonl") and os.path.isfile(os.path.join(self.root, name)):
                stem = name[: -len(".jsonl")]
                base, dot, suffix = stem.rpartition(".")
                if dot and len(suffix) == 8 and all(c in "0123456789abcdef" for c in suffix):
                    stem = base
                out.append(unquote(stem))
        return out

    def add(self, peer: str, item: dict) -> int:
        """Append one informational message. Returns the pending count for that peer."""
        item = dict(item)
        item.setdefault("received_at", time.time())
        path = self._path(peer)
        # Mend a crash-torn final line first or this append concatenates onto the
        # fragment and corrupts a good row.
        self._mend_tail(path)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(item, ensure_ascii=False) + "\n")
        # The append already succeeded, so the recount is informational only: if it fails the
        # caller must still treat the message as coalesced, or it is delivered now AND in a digest.
        try:
            return len(self.pending(peer))
        except Exception:
            logger.warning("[mesh] coalesce: stored but could not recount pending for %s", peer)
            return -1

    def clear(self, peer: str) -> None:
        try:
            os.unlink(self._path(peer))
        except FileNotFoundError:
            pass

    # -- flush -----------------------------------------------------------
    def due(self, now: Optional[float] = None) -> list[str]:
        """Peers whose oldest pending item has waited past the window.

        Never raises: a file that cannot be read, or an oldest row whose ``received_at`` is not a
        number, skips that one peer with a warning. Letting it raise would abort the scan for every
        peer after it in listdir order, every flush cycle, forever. A stamp that is a number too
        big for float is not corrupt mail though — it degrades to 0, instantly due, rather than
        starving the peer forever.
        """
        now = time.time() if now is None else now
        out = []
        for peer in self.peers():
            try:
                items = self.pending(peer)
                if items:
                    try:
                        oldest = float(items[0].get("received_at", now))
                    except OverflowError:
                        oldest = 0.0
                    if (now - oldest) >= self.window_seconds:
                        out.append(peer)
            except Exception as exc:
                logger.warning("[mesh] coalesce: skipping peer %s during due() scan (%s)", peer, exc)
        return out

    def build_digest(
        self,
        peer: str,
        archived: bool = True,
        limit: Optional[int] = None,
        abandoned: bool = False,
        locator: Optional[Mapping[str, object]] = None,
    ) -> tuple[Optional[str], list[dict]]:
        """Return (body_text, items_taken). Items beyond the cap stay on disk.

        ``archived`` is whether this batch's truncated rows were actually copied into
        ``.delivered/`` — the flush archives BEFORE composing, so the marker each
        truncated item carries can tell the truth: ``full_text=<path>`` only when a copy
        exists, ``full_text=unavailable`` (and no path anywhere) when it does not. A
        reader must never be handed a locator that does not resolve.

        ``abandoned`` overrides ``archived`` and composes the loss notice instead:
        ``full_text=lost`` — again no path — for a batch whose archive copy was
        abandoned after ARCHIVE_RETRY_MAX failed retries. The three marker values
        are a vocabulary, not a flag: ``<path>`` says a copy exists,
        ``unavailable`` says none was written but a retry may yet land, ``lost``
        says stop looking.

        ``locator`` is archive_batch()'s record for this batch's copy: when it
        carries ``path``/``offset``/``length``/``sha`` the marker pins the byte
        range it refers to — ``full_text=<path> offset=<n> length=<n> sha=<hex>``
        — so a reader can tell "your rows are here" from "this file still
        exists". Without it the marker keeps the old path-only shape, which
        resolve_archive_locator reports as ``unpinned``: a copy exists, but it
        cannot be verified to belong to this batch.

        ``limit`` pins the digest to exactly the first ``limit`` rows — the slice a
        degraded flush owes its abandonment notice for — instead of the first
        ``max_items``.
        """
        items = self.pending(peer)
        if not items:
            return None, []
        cap = self.max_items if limit is None else int(limit)
        taken = items[:cap]
        held = len(items) - len(taken)
        hours = ""
        try:
            span = float(taken[-1].get("received_at")) - float(taken[0].get("received_at"))
        except (TypeError, ValueError, OverflowError):
            span = 0.0
        if span >= 3600:
            hours = f" over {span / 3600:.1f}h"
        elif span >= 60:
            hours = f" over {span / 60:.0f}m"

        lines = [
            f"{len(taken)} message{'s' if len(taken) != 1 else ''} from {peer}{hours}, "
            f"not asking for a reply. Read them; nothing here needs an answer.",
            "",
        ]
        any_truncated = False
        for i, item in enumerate(taken, 1):
            body = str(item.get("body", ""))
            if len(body) > self.preview_chars:
                any_truncated = True
                marker = f"truncated=yes remaining_chars={len(body) - self.preview_chars}"
                if abandoned:
                    marker += " full_text=lost"
                elif archived:
                    if locator is not None and all(
                        k in locator for k in ("path", "offset", "length", "sha")
                    ):
                        marker += (
                            f" full_text={locator['path']} offset={locator['offset']}"
                            f" length={locator['length']} sha={locator['sha']}"
                        )
                    else:
                        marker += f" full_text={self._archive_path(peer)}"
                else:
                    marker += " full_text=unavailable"
                body = body[: self.preview_chars].rstrip() + " […]"
            else:
                marker = "truncated=no"
            try:
                when = time.strftime("%H:%M:%S", time.localtime(float(item.get("received_at", 0))))
            except (TypeError, ValueError, OverflowError, OSError):
                when = "??:??:??"
            lines.append(
                f"--- [{i}] {when}  id={item.get('id', '?')}  "
                f"action={item.get('action', 'info')}  {marker}"
            )
            lines.append(body)
            lines.append("")
        if held:
            lines.append(f"({held} more held on disk — {self._path(peer)})")
        # The footer names the archive only when this batch actually put truncated rows in
        # it — never a locator that does not resolve, and never a promise of full text the
        # archive does not hold (untruncated rows are not archived).
        if any_truncated:
            if abandoned:
                lines.append(
                    f"(full text of truncated items lost — the archive copy failed "
                    f"{ARCHIVE_RETRY_MAX} retries and is abandoned; the pending rows "
                    f"are taken with this digest. Stop looking.)"
                )
            elif archived:
                lines.append(
                    f"(full text of truncated items kept at {self._archive_path(peer)})"
                )
            else:
                lines.append(
                    "(full text of truncated items unavailable — the archive copy failed; "
                    "the pending rows stay on disk for the retry that can archive them)"
                )
        return "\n".join(lines), taken

    def archive_batch(self, peer: str, limit: Optional[int] = None) -> Optional[dict]:
        """Copy the rows the next digest will truncate into ``.delivered/<stem>.jsonl``.

        A COPY, never a move — the pending rows stay put, so a failed write here loses
        nothing and the flush can still deliver the digest with an honest
        ``full_text=unavailable`` marker. Only bodies the digest cannot show
        (``len(body) > preview_chars``) are copied, and only the first ``max_items``
        rows — the set build_digest() will take — so the archive holds exactly what the
        digest could not render. Rows are appended raw: a rotation renames whole files
        and an append writes whole lines, so a JSONL row is never split.

        ``limit`` pins the copy to exactly the first ``limit`` rows instead — the set
        a digest already delivered and published a locator for. The retry must not
        widen to the first ``max_items`` of a queue that may have grown since that
        delivery: rows beyond the slice were never in a digest, and archiving them
        early would attach full text to a locator no digest ever published. The cap
        counts the same parsed-dict rows take() counts, through the same
        ``_pending_lines`` walk and the same ``preview_chars`` filter.

        Returns a locator record — ``{path, offset, length, sha, rows}`` pinning the
        byte range this copy occupies — or ``None`` when nothing was copied. The
        offset is read from the file handle AFTER rotation and tail-mend (both move
        the file; a rename taken after the offset is issued shifts every locator
        already published), and ``length`` is ``fh.tell() - start``: bytes, measured —
        never a character count over str, which is wrong for every non-ASCII row.

        The file is created only when there is something to put in it. Raises on write
        failure; the caller degrades the digest, never refuses it. NOT idempotent:
        a partial write leaves full lines plus a torn tail — ``_mend_tail()``
        repairs the tear and the retry then appends the same rows again, which is
        acceptable because the archive is append-only and dedupe is by id at read
        time, never by count.
        """
        kept: list[str] = []
        kept_rows: list[dict] = []
        seen = 0
        cap = self.max_items if limit is None else int(limit)
        for line in self._pending_lines(peer):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            if seen >= cap:
                break
            seen += 1
            if len(str(row.get("body", ""))) > self.preview_chars:
                kept.append(line)
                kept_rows.append(row)
        archive = self._archive_path(peer)
        if not kept:
            return None
        self._rotate_archive(archive)
        self._mend_tail(archive)
        with open(archive, "a", encoding="utf-8") as fh:
            start = fh.tell()                 # post-rotation, post-mend byte offset
            h = hashlib.sha256()
            for line in kept:
                chunk = (line + "\n").encode("utf-8")
                h.update(chunk)
                fh.write(line + "\n")
            fh.flush()
            length = fh.tell() - start        # bytes, measured — never len() over str
        return {
            "path": archive,
            "offset": start,
            "length": length,
            "sha": h.hexdigest(),
            "rows": kept_rows,
        }

    def _rotate_archive(self, archive: str) -> None:
        """Move a too-large or too-old live archive aside as a timestamped generation.

        Rotation is a rename: the file moves whole, so a JSONL row is never split across
        generations, and the next append re-creates the live archive fresh.
        """
        try:
            st = os.stat(archive)
        except OSError:
            return
        if st.st_size <= ARCHIVE_MAX_BYTES and (
            time.time() - st.st_mtime <= ARCHIVE_MAX_AGE_SECONDS
        ):
            return
        arch_dir = os.path.dirname(archive)
        stem = os.path.basename(archive)[: -len(".jsonl")]
        stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime())
        rotated = os.path.join(arch_dir, f"{stem}.{stamp}.jsonl")
        n = 0
        while os.path.exists(rotated):
            n += 1
            rotated = os.path.join(arch_dir, f"{stem}.{stamp}.{n}.jsonl")
        os.rename(archive, rotated)
        self._prune_generations(arch_dir, stem)

    def _prune_generations(self, arch_dir: str, stem: str) -> None:
        """Keep at most ARCHIVE_MAX_GENERATIONS rotated files per stem.

        The 30-day floor is the durability promise and outranks the cap: a generation
        younger than the floor is never deleted, so when every excess generation is still
        young the cap is exceeded on purpose — recorded as ``archive/cap-exceeded`` —
        rather than enforced into a loss.
        """
        prefix = f"{stem}."
        try:
            gens = [
                name
                for name in os.listdir(arch_dir)
                if name.startswith(prefix)
                and name.endswith(".jsonl")
                and name != f"{stem}.jsonl"
            ]
        except OSError:
            return
        if len(gens) <= ARCHIVE_MAX_GENERATIONS:
            return
        try:
            gens.sort(key=lambda n: os.path.getmtime(os.path.join(arch_dir, n)))
        except OSError:
            gens.sort()
        now = time.time()
        excess = len(gens) - ARCHIVE_MAX_GENERATIONS
        # The floor is safe because the young-check precedes the unlink on EVERY
        # iteration — not because the list is sorted. Any ordering can only
        # under-prune. Hoisting this check out of the loop, or moving the unlink
        # above it, removes the floor entirely regardless of sort order.
        for name in gens:
            if excess <= 0:
                break
            path = os.path.join(arch_dir, name)
            try:
                young = (now - os.path.getmtime(path)) < ARCHIVE_MAX_AGE_SECONDS
            except OSError:
                continue
            if young:
                _metric("cap-exceeded")
                logger.warning(
                    "[mesh] coalesce: %d rotated archives for %s over the cap of %d; "
                    "the excess is inside the 30-day floor — keeping them anyway",
                    len(gens), stem, ARCHIVE_MAX_GENERATIONS,
                )
                break
            try:
                os.unlink(path)
            except OSError:
                continue
            _metric("pruned")
            excess -= 1

    def take(self, peer: str, count: int) -> None:
        """Remove the first `count` items, rewriting what remains.

        The archive is not written here: ``archive_batch()`` copies the truncated rows
        into ``.delivered/`` BEFORE the digest is composed, so the digest's marker can
        report whether the copy exists. take() only deletes what the enqueue already
        secured — still the last step of a flush, deleting nothing it did not deliver.

        The rewrite carries raw lines, not re-parsed rows: `count` indexes parsed items, and a
        line that does not parse is neither taken nor counted — it is written back verbatim so a
        corrupt row is not destroyed by an unrelated flush.
        """
        rest: list[str] = []
        seen = 0
        for line in self._pending_lines(peer):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                rest.append(line)
                continue
            # Only objects are rows. A line that parses as valid JSON but not an object is not an
            # item, is not counted toward `count`, and is written back verbatim like any other line
            # this method cannot interpret.
            if not isinstance(row, dict):
                rest.append(line)
                continue
            if seen < count:
                seen += 1
            else:
                rest.append(line)
        if not rest:
            self.clear(peer)
            return
        tmp = self._path(peer) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for line in rest:
                fh.write(line + "\n")
        os.replace(tmp, self._path(peer))

    def restore(self, peer: str, items: Iterable[dict]) -> None:
        """Put a taken-but-undelivered batch back at the FRONT of the pending queue.

        A digest stranded in the inbox at shutdown is the one loss this feature must never
        have: take() already deleted its pending rows, so the batch is written back to disk
        where the next boot's flush finds it. Restored items lead the file — they are older
        than anything still pending — and the rewrite is atomic like take()'s.
        """
        lines = [json.dumps(item, ensure_ascii=False) for item in items]
        lines += self._pending_lines(peer)
        tmp = self._path(peer) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
        os.replace(tmp, self._path(peer))

"""ONTAP audit-log reading: XML records, byte-count check, and the management-audit and EMS differences.

Everything here reads. The text of an audit log is chosen in part by whoever touches the audited volume
(``ObjectName``), so the XML is parsed as hostile input (Requirement 13.11 (d)): a DOCTYPE or an entity
declaration is refused (a stdlib ``expat`` handler, so it holds for every XML encoding), and the input and
the number of events have an upper bound.

The record shape follows what the Hub and Observability notes print (``System`` with ``EventID``, ``EventName``,
``Source``, ``Result``, ``TimeCreated``; ``EventData`` with named ``Data`` elements). The wrapper around the
events and the exact attribute spelling of every field are **not** confirmed on this file system's 9.18.1P6
(``hypothesis``); the first real log read in FM1 confirms or corrects them.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - only used as a tree container; the parse is ``expat`` below
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from xml.parsers import expat  # noqa: S408

MAX_XML_BYTES = 256 * 1024 * 1024  # a rotated audit file is 100 MB by default (vserver audit create -rotate-size)
MAX_EVENTS = 2_000_000


class AuditReadError(ValueError):
    """Audit data that cannot be read as it is (hostile XML, a size above the bound, a bad time)."""


class FetchMismatch(AuditReadError):
    """The bytes received differ in number from the file's size on ONTAP: the read is an ``error``, not a count of zero (X16)."""


# ---------------------------------------------------------------------------
# XML
# ---------------------------------------------------------------------------


def _build_tree(data: bytes) -> ET.Element:
    """Parse with ``expat`` directly (the C ElementTree parser exposes no handlers) into an ``Element`` tree.

    A DOCTYPE, an entity declaration and an external entity reference stop the parse. Names are kept as written
    (a namespace prefix stays in the tag; :func:`_local` removes it when comparing).
    """
    stack: list[ET.Element] = []
    roots: list[ET.Element] = []

    def refuse(*_: Any) -> None:
        raise AuditReadError("a DOCTYPE or an entity declaration in an audit log is refused")

    def start(tag: str, attrs: dict[str, str]) -> None:
        element = ET.Element(tag, attrs)
        if stack:
            stack[-1].append(element)
        else:
            roots.append(element)
        stack.append(element)

    def end(_: str) -> None:
        stack.pop()

    def text(chunk: str) -> None:
        if stack:
            last = stack[-1]
            if len(last):
                last[-1].tail = (last[-1].tail or "") + chunk
            else:
                last.text = (last.text or "") + chunk

    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise AuditReadError(f"the audit log is not well-formed XML ({expat.errors.messages[exc.code] if exc.code in expat.errors.messages else 'parse error'})") from exc
    if len(roots) != 1:
        raise AuditReadError("the audit log has no single root element")
    return roots[0]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


_FRACTION = re.compile(r"^(?P<head>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})?$")


def parse_ontap_time(text: str) -> tuple[datetime, int]:
    """Parse the two notations seen in ONTAP audit logs and return ``(UTC datetime, digits written after the second)``.

    ``2026-08-26T09:12:02.123456789Z`` (XML, nine digits) and ``2026-09-01 05:57:51.494787+00:00`` (six digits).
    The datetime keeps microseconds; the second value is how many fractional digits the text carried. The digits
    are the notation, not the accuracy of the clock (the accuracy is measured in FM4).

    Raises:
        AuditReadError: On any other form.
    """
    m = _FRACTION.match(text.strip())
    if not m:
        raise AuditReadError(f"unrecognised time notation: {text[:40]!r}")
    frac = m.group("frac") or ""
    tz = m.group("tz")
    base = datetime.strptime(m.group("head").replace("T", " "), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        base -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    micro = int((frac + "000000")[:6]) if frac else 0
    return base.replace(microsecond=micro), len(frac)


def parse_audit_xml(data: bytes, *, max_bytes: int = MAX_XML_BYTES, max_events: int = MAX_EVENTS) -> list[dict[str, Any]]:
    """Parse an ONTAP XML audit log into one dict per ``Event``.

    Each dict has the keys of ``System`` children that carry text (``EventID``, ``EventName``, ``Source``,
    ``Result``, ``Computer``), ``time`` (the ``TimeCreated`` ``SystemTime`` text), ``time_utc`` (parsed),
    ``time_digits`` (fraction digits written), and ``data`` (``EventData`` ``Data`` elements by ``Name``).

    Raises:
        AuditReadError: On a DOCTYPE or entity, an input above ``max_bytes``, more than ``max_events`` events,
            or XML that is not well formed. A malformed log is never read as empty.
    """
    if len(data) > max_bytes:
        raise AuditReadError(f"the audit log is {len(data)} bytes, above the {max_bytes}-byte bound")
    root = _build_tree(data)
    events: list[dict[str, Any]] = []
    for element in root.iter():
        if _local(element.tag) != "Event":
            continue
        if len(events) >= max_events:
            raise AuditReadError(f"more than {max_events} events; stopped")
        record: dict[str, Any] = {"data": {}}
        for child in element:
            name = _local(child.tag)
            if name == "System":
                for item in child:
                    key = _local(item.tag)
                    if key == "TimeCreated":
                        stamp = item.attrib.get("SystemTime", "")
                        record["time"] = stamp
                        if stamp:
                            record["time_utc"], record["time_digits"] = parse_ontap_time(stamp)
                    elif item.text and item.text.strip():
                        record[key] = item.text.strip()
                    elif item.attrib and key not in ("Provider",):
                        record.setdefault("system_attributes", {})[key] = dict(item.attrib)
            elif name == "EventData":
                for datum in child:
                    if _local(datum.tag) == "Data":
                        key = datum.attrib.get("Name", "")
                        record["data"][key] = (datum.text or "").strip()
                        extra = {k: v for k, v in datum.attrib.items() if k != "Name"}
                        if extra:  # e.g. <Data Name="SubjectUnix" Uid="0" Gid="0" Local="false"/>: the UID is an attribute, the text is empty
                            record.setdefault("data_attributes", {})[key] = extra
        events.append(record)
    return events


#: The data names that carry a path. A rename names the file in ``OldPath`` and ``NewPath`` and an unlink in ``FileName``, not in
#: ``ObjectName`` (FM2's saved logs, ONTAP 9.19.1P4): a match on ``ObjectName`` alone missed every rename and delete.
PATH_FIELDS = ("ObjectName", "OldPath", "NewPath", "FileName")


def select_by_path(events: Iterable[Mapping[str, Any]], marker: str) -> list[Mapping[str, Any]]:
    """Events whose path fields (:data:`PATH_FIELDS`) contain ``marker`` (the Probe_Action's unique key such as ``p6f_k0007``)."""
    return [e for e in events if any(marker in (e.get("data", {}).get(f) or "") for f in PATH_FIELDS)]


def observed_fields(events: Iterable[Mapping[str, Any]]) -> list[str]:
    """The data names of the events, with attribute-carried values as ``Name.Attribute`` (``SubjectUnix.Uid``)."""
    names: set[str] = set()
    for e in events:
        names.update(k for k in e.get("data", {}))
        for k, attrs in (e.get("data_attributes") or {}).items():
            names.update(f"{k}.{a}" for a in attrs)
    return sorted(names)


def unix_uid(event: Mapping[str, Any]) -> str | None:
    """The UNIX UID of the subject (``SubjectUnix`` ``Uid`` attribute), or None when the event carries none."""
    uid = ((event.get("data_attributes") or {}).get("SubjectUnix") or {}).get("Uid")
    return str(uid) if uid not in (None, "") else None


# ---------------------------------------------------------------------------
# Fetch check (Requirement 11.8)
# ---------------------------------------------------------------------------


def checked_fetch(read_bytes: Callable[[], bytes], file_size: Callable[[], int]) -> bytes:
    """Read an audit file and require that the byte count equals the size ONTAP reports.

    Both callables are the caller's (REST file API, or an NFS read after a remount). A short read through a
    cache or a page limit makes an audit log look emptier than it is, and "not recorded" must not rest on it.

    Raises:
        FetchMismatch: If the counts differ.
    """
    data = read_bytes()
    expected = file_size()
    if len(data) != expected:
        raise FetchMismatch(f"received {len(data)} bytes, ONTAP reports {expected}")
    return data


# ---------------------------------------------------------------------------
# Differences of the management audit and EMS (FM3)
# ---------------------------------------------------------------------------


def _identity(record: Mapping[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def new_since(before: Sequence[Mapping[str, Any]], after: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Records in ``after`` that were not in ``before`` (multiset difference, order of ``after`` kept).

    ``/api/security/audit/messages`` and ``/api/support/ems/events`` return lists; the new records of one test
    operation are what appeared between two reads. Identical records are counted, so two equal new records
    both show.
    """
    remaining: dict[str, int] = {}
    for record in before:
        remaining[_identity(record)] = remaining.get(_identity(record), 0) + 1
    out: list[Mapping[str, Any]] = []
    for record in after:
        key = _identity(record)
        if remaining.get(key, 0) > 0:
            remaining[key] -= 1
        else:
            out.append(record)
    return out

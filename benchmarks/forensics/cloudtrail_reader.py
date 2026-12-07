"""Existing-trail log reading (FM1, FM4): list, fetch, decompress with a bound, select by probe key, delay.

Read-only by construction: the module only calls ``list_objects_v2``, ``get_object`` and ``head_object`` on the
client it is given (a test asserts that a recording client saw nothing else, and that the source text names no
write call). It never creates, changes or deletes an object of the account's log bucket (Requirement 7.6).

CloudTrail log file names carry the delivery minute (``..._20261117T0305Z_<unique>.json.gz``); the time is the
minute the file was delivered, truncated to a minute, and a file can hold events from before that minute.
So the delay computed here is "file time minus ``eventTime``" and is up to about 60 s smaller than the real
delay (AWS "CloudTrail log file examples", read 2026-11-19; design 2026-11-18 table).
"""

from __future__ import annotations

import gzip
import io
import json
import re
import zlib
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_RECORDS_PER_FILE = 200_000
READ_METHODS = frozenset({"list_objects_v2", "get_object", "head_object"})

_NAME = re.compile(r"_CloudTrail_(?P<region>[a-z0-9-]+)_(?P<stamp>\d{8}T\d{4})Z_[A-Za-z0-9]+\.json\.gz$")
DATA_EVENT_RESOURCES = ("AWS::FSx::Volume", "AWS::S3::AccessPoint", "AWS::S3::Object")
# Fields whose presence FM1 records (a dotted path into the event).
OBSERVED_FIELDS = (
    "eventName", "eventTime", "eventSource", "errorCode", "errorMessage", "userIdentity.type", "userIdentity.arn",
    "userIdentity.sessionContext", "requestParameters.key", "requestParameters.bucketName", "resources",
    "additionalEventData.startTime", "additionalEventData.endTime", "sourceIPAddress", "readOnly", "eventCategory",
)  # fmt: skip


class CloudTrailReadError(ValueError):
    """A log file that cannot be read as it is (not gzip, not JSON, above the bound)."""


def parse_log_key(key: str) -> tuple[str, datetime]:
    """``(region, delivery minute in UTC)`` from a log file key.

    Raises:
        CloudTrailReadError: If the key is not a CloudTrail log file name.
    """
    m = _NAME.search(key)
    if not m:
        raise CloudTrailReadError("not a CloudTrail log file key")
    return m.group("region"), datetime.strptime(m.group("stamp"), "%Y%m%dT%H%M").replace(tzinfo=UTC)


def day_prefix(base_prefix: str, account_id: str, region: str, day: datetime) -> str:
    """The key prefix of one day's files: ``<base>/AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/``."""
    return f"{base_prefix.rstrip('/')}/AWSLogs/{account_id}/CloudTrail/{region}/{day:%Y/%m/%d}/".lstrip("/")


def list_log_keys(s3: Any, bucket: str, prefix: str) -> Iterator[dict[str, Any]]:
    """Yield ``{"key", "last_modified", "size"}`` for every object under ``prefix`` (read-only list)."""
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        page = s3.list_objects_v2(**kwargs)
        for item in page.get("Contents", []):
            yield {"key": item["Key"], "last_modified": item["LastModified"], "size": item["Size"]}
        if not page.get("IsTruncated"):
            return
        token = page["NextContinuationToken"]


def gunzip_limited(data: bytes, limit: int = MAX_UNCOMPRESSED_BYTES) -> bytes:
    """Decompress gzip, stopping at ``limit`` bytes of output (a decompression bomb is an error, not a crash).

    Raises:
        CloudTrailReadError: On data that is not gzip, a truncated stream, or output above ``limit``.
    """
    decompressor = zlib.decompressobj(wbits=31)  # gzip wrapper
    try:
        out = decompressor.decompress(data, limit + 1)
        if len(out) > limit or decompressor.unconsumed_tail:
            raise CloudTrailReadError(f"the log file expands past {limit} bytes")
        out += decompressor.flush()
    except zlib.error as exc:
        raise CloudTrailReadError(f"the log file is not valid gzip ({exc})") from exc
    if not decompressor.eof:
        raise CloudTrailReadError("the log file is a truncated gzip stream")
    if len(out) > limit:
        raise CloudTrailReadError(f"the log file expands past {limit} bytes")
    return out


def read_records(data: bytes, *, limit: int = MAX_UNCOMPRESSED_BYTES) -> list[dict[str, Any]]:
    """Records of one gzipped log file.

    Raises:
        CloudTrailReadError: If the file is not gzip or JSON, has no ``Records`` list, or holds too many records.
            An empty ``Records`` list is a valid, empty file.
    """
    try:
        document = json.loads(gunzip_limited(data, limit))
    except ValueError as exc:
        if isinstance(exc, CloudTrailReadError):
            raise
        raise CloudTrailReadError("the log file is not JSON") from exc
    records = document.get("Records") if isinstance(document, dict) else None
    if not isinstance(records, list):
        raise CloudTrailReadError("the log file has no Records list")
    if len(records) > MAX_RECORDS_PER_FILE:
        raise CloudTrailReadError("the log file holds too many records")
    return records


def fetch_records(s3: Any, bucket: str, key: str) -> list[dict[str, Any]]:
    """Fetch one log file (``get_object``) and return its records."""
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    return read_records(body)


def _dig(event: Mapping[str, Any], dotted: str) -> Any:
    node: Any = event
    for part in dotted.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return None
        node = node[part]
    return node


def resource_types(event: Mapping[str, Any]) -> set[str]:
    """The ``resources[].type`` values of an event."""
    return {r.get("type", "") for r in (event.get("resources") or []) if isinstance(r, Mapping)}


def select_probe_events(records: Iterable[Mapping[str, Any]], key_prefix: str, *, resource_type: str | None = None) -> list[Mapping[str, Any]]:
    """Events whose ``requestParameters.key`` starts with the probe prefix (``p6f_k``), optionally of one resource type.

    A request without a key (``ListObjectsV2`` carries a ``prefix``) is selected on ``requestParameters.prefix``.
    """
    out = []
    for event in records:
        params = event.get("requestParameters") or {}
        key = params.get("key") if isinstance(params, Mapping) else None
        prefix = params.get("prefix") if isinstance(params, Mapping) else None
        if not any(isinstance(v, str) and v.startswith(key_prefix) for v in (key, prefix)):
            continue
        if resource_type and resource_type not in resource_types(event):
            continue
        out.append(event)
    return out


def fields_observed(event: Mapping[str, Any]) -> list[str]:
    """Which of :data:`OBSERVED_FIELDS` this event carries (a value of ``None`` counts as absent)."""
    return [name for name in OBSERVED_FIELDS if _dig(event, name) is not None]


def event_time(event: Mapping[str, Any]) -> datetime:
    """``eventTime`` as an aware UTC datetime."""
    return datetime.fromisoformat(str(event["eventTime"]).replace("Z", "+00:00")).astimezone(UTC)


def delivery_delay_seconds(file_time: datetime, event: Mapping[str, Any]) -> float:
    """Delivery time of the log file (its minute, or ``LastModified``) minus the event's ``eventTime``, in seconds.

    With the minute from the file name the value is up to about 60 s below the true delay; with ``LastModified``
    it is the time S3 stored the object. Both are recorded in FM1 (``cloudtrail_logfile_available_at``).
    """
    return (file_time.astimezone(UTC) - event_time(event)).total_seconds()


def validate_logs_argv(trail_arn: str, start: datetime, end: datetime, region: str) -> list[str]:
    """The argument vector of ``aws cloudtrail validate-logs`` (a read) for the Ops list; the caller runs it.

    The digest files of the end of the window arrive up to about an hour later; a result taken earlier is "could not
    be validated", not "no sign of tampering" (Requirement 10.7).
    """
    return [
        "aws", "cloudtrail", "validate-logs", "--trail-arn", trail_arn,
        "--start-time", start.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "--end-time", end.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "--region", region,
    ]  # fmt: skip


def gzip_bytes(payload: bytes) -> bytes:
    """Gzip helper for tests and fixtures."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb") as fh:
        fh.write(payload)
    return buffer.getvalue()

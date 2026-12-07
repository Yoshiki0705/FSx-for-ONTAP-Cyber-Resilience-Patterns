"""Public aggregates: an allow-list projection plus a scan that refuses identifiers (Requirement 6.4, 6.5, P4).

A raw Run_Record carries file system, volume and instance identifiers, UUIDs, addresses and
free-text error bodies. The public form is built by *listing what may pass*, not by removing what
must not: a field this module does not know is dropped, a free-text field becomes a code, and a
string in an allowed field must match the shape of its value or it is dropped.

``sanitize_record`` accepts a raw record or an already public one and returns the same public form
for both (idempotent). ``scan_public`` is a second, independent check on the result; it never
echoes a matched value.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

SENSITIVE_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_sensitive_patterns.py"

CAVEAT_CODES = {
    "sample-result": r"sample (result|run)",
    "maintenance-window-overlap": r"maintenance",
    "daily-backup-window-overlap": r"daily backup|backup window",
    "snapmirror-background-transfer": r"snapmirror.*(background|overlap)|背景転送",
    "clock-error-above-5pct": r"clock error|時計",
    "below-clock-resolution": r"resolution|分解能",
    "not-alternated": r"not alternat|交互に測っていない",
    "cold-run": r"\bcold\b",
    "control-missing": r"no control|control (missing|failed)|対照",
    "uncontrolled-configuration": r"not controlled|uncontrolled|構成を制御していない",
    "client-cache-remount": r"remount|再マウント",
}
_ENUM_CAVEAT = re.compile(r"^[a-z][a-z0-9-]{1,48}$")
_SYMBOL = re.compile(r"^<[a-z0-9-]{1,32}>$")
_ERROR_CODE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")

_STRING_SHAPES: dict[str, re.Pattern[str]] = {
    "ontap_version": re.compile(r"^9\.\d{1,2}(\.\d{1,2})?[A-Z0-9]{0,8}$"),
    "region": re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$"),
    "fs_deployment": re.compile(r"^[A-Z0-9_]{3,24}$"),
    "client_instance_type": re.compile(r"^[a-z][a-z0-9]*\d[a-z0-9]*\.(nano|micro|small|medium|large|\d*xlarge|metal(-\d+xl)?)$"),
    "profile": re.compile(r"^(large-file|small-file|none)$"),
    "snapshot_policy": re.compile(r"^[a-z_]{2,20}$"),
    "tiering_policy": re.compile(r"^[a-z_]{2,20}$"),
    "route": re.compile(r"^(rest-patch|cli-passthrough|ssh-cli|fsx-api|aws-backup|cloudformation|s3-access-point|nfs|cloudtrail-read|ontap-audit-file)$"),
    "measurement": re.compile(r"^F?M[1-6]$"),
    "variant": re.compile(r"^[a-z][a-z0-9-]{2,40}$"),
    "purpose": re.compile(r"^(new-condition|baseline-variance|capability-probe)$"),
    "result": re.compile(r"^(ok|error|timeout)$"),
    "group": re.compile(r"^f?m[1-6]-[a-z0-9-]{3,100}$"),
    "check_name": re.compile(r"^[a-z][a-z0-9_]{2,40}$"),
    "kind": re.compile(r"^[a-z][a-z0-9-]{2,30}$"),
    "source": re.compile(r"^(ontap|aws|script)$"),
}

_ENV_NUMERIC = (
    "fs_generation", "throughput_capacity_mbps", "ssd_capacity_gib", "ssd_used_gib_before",
    "recovery_queue_used_gib_before", "client_baseline_gbps", "client_io_mbps_15min",
)  # fmt: skip
_TIMING_KEY = re.compile(r"^[a-z0-9_]+_(seconds|at|clock_pair)$|^timings_error_ms$")
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


class SanitizeError(ValueError):
    """The public output would carry something that must not be published."""


def _num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _shape(name: str, value: Any) -> bool:
    return isinstance(value, str) and bool(_STRING_SHAPES[name].match(value))


def caveat_code(text: str) -> str:
    if _ENUM_CAVEAT.match(text) and text in CAVEAT_CODES:
        return text
    for code, pattern in CAVEAT_CODES.items():
        if re.search(pattern, text, re.IGNORECASE):
            return code
    return "other"


def _public_environment(env: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in _ENV_NUMERIC:
        if _num(env.get(key)):
            out[key] = env[key]
    for key in ("ontap_version", "region", "fs_deployment", "client_instance_type"):
        if _shape(key, env.get(key)):
            out[key] = env[key]
    shape = env.get("data_shape") or {}
    ds: dict[str, Any] = {}
    if _shape("profile", shape.get("profile")):
        ds["profile"] = shape["profile"]
    for key in ("file_size_mib", "file_count"):
        if _num(shape.get(key)):
            ds[key] = shape[key]
    if isinstance(shape.get("incompressible"), bool):
        ds["incompressible"] = shape["incompressible"]
    if ds:
        out["data_shape"] = ds
    eff = env.get("storage_efficiency") or {}
    ef = {k: eff[k] for k in ("compression", "dedupe") if isinstance(eff.get(k), bool)}
    if ef:
        out["storage_efficiency"] = ef
    vol = env.get("test_volume") or {}
    tv: dict[str, Any] = {}
    for key in ("snapshot_policy", "tiering_policy"):
        if _shape(key, vol.get(key)):
            tv[key] = vol[key]
    if isinstance(vol.get("autosize"), bool):
        tv["autosize"] = vol["autosize"]
    if tv:
        out["test_volume"] = tv
    load = env.get("background_load") or {}
    bl = {k: load[k] for k in ("file_server_disk_throughput_utilization_max_pct", "network_throughput_utilization_max_pct") if _num(load.get(k))}
    if bl:
        out["background_load"] = bl
    return out


def _public_config(cfg: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if _num(cfg.get("size_gib")):
        out["size_gib"] = cfg["size_gib"]
    if _shape("route", cfg.get("route")):
        out["route"] = cfg["route"]
    for key in ("order", "repetition", "of"):
        if isinstance(cfg.get(key), int) and not isinstance(cfg[key], bool):
            out[key] = cfg[key]
    if isinstance(cfg.get("cold"), bool):
        out["cold"] = cfg["cold"]
    return out


def _public_timings(timings: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in timings.items():
        if not _TIMING_KEY.match(key):
            continue
        if key.endswith("_seconds") or key == "timings_error_ms":
            if _num(value):
                out[key] = value
        elif key.endswith("_at"):
            if isinstance(value, str) and _UTC.match(value):
                out[key] = value
        elif key.endswith("_clock_pair") and isinstance(value, list) and all(v in ("operator", "client", "ontap") for v in value):
            out[key] = value
    return out


def _public_resources(resources: list[Any]) -> list[dict[str, str]]:
    out = []
    for res in resources:
        if isinstance(res, Mapping) and _shape("kind", res.get("kind")):
            out.append({"kind": res["kind"], "ref": f"<{res['kind']}>"})
    return out


def sanitize_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Project a raw or public record onto the public allow-list (idempotent)."""
    out: dict[str, Any] = {}
    for key in ("measurement", "variant", "purpose", "result"):
        if _shape(key, record.get(key)):
            out[key] = record[key]
    if _num(record.get("estimated_cost_usd")):
        out["estimated_cost_usd"] = record["estimated_cost_usd"]
    out["config"] = _public_config(record.get("config") or {})
    out["environment"] = _public_environment(record.get("environment") or {})
    out["timings"] = _public_timings(record.get("timings") or {})
    out["checks"] = [
        {"name": c["name"], "ok": c["ok"]}
        for c in record.get("checks") or []
        if isinstance(c, Mapping) and _shape("check_name", c.get("name")) and isinstance(c.get("ok"), bool)
    ]
    error = record.get("error")
    if isinstance(error, Mapping) and error.get("code") is not None:
        code = str(error["code"])
        out["error_code"] = code if _ERROR_CODE.match(code) else "other"
        if _shape("source", error.get("source")):
            out["error_source"] = error["source"]
    elif isinstance(record.get("error_code"), str):
        code = record["error_code"]
        out["error_code"] = code if _ERROR_CODE.match(code) else "other"
        if _shape("source", record.get("error_source")):
            out["error_source"] = record["error_source"]
    raw_caveats = record.get("caveats") if "caveats" in record else record.get("caveat_codes")
    out["caveat_codes"] = sorted({caveat_code(c) for c in raw_caveats or [] if isinstance(c, str)})
    out["resources"] = _public_resources(record.get("resources") or [])
    variance = record.get("variance") or {}
    if _shape("group", variance.get("group")):
        out["group"] = variance["group"]
    elif _shape("group", record.get("group")):
        out["group"] = record["group"]
    if isinstance(record.get("excluded_reason"), str) or record.get("excluded") is True:
        out["excluded"] = True
    return out


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------

_ID_PREFIXES = r"(?:fs|fsvol|svm|vol|i|sg|vpc|subnet|backup|rtb|eni|ami|snap|vpce|rp)"
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-resource-id", re.compile(rf"(?<![A-Za-z0-9]){_ID_PREFIXES}-[0-9a-f]{{8,17}}(?![A-Za-z0-9])")),
    ("uuid", re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")),
    ("ip-address", re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")),
    ("secret-or-arn", re.compile(r"arn:aws[a-z-]*:|secretsmanager|fsxadmin|[A-Za-z0-9/_+=.@-]*credentials", re.IGNORECASE)),
    ("home-path", re.compile(r"/Users/|/home/[a-z]|[A-Za-z]:\\Users")),
]
_DNS_CANDIDATE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_INSTANCE_TYPE = _STRING_SHAPES["client_instance_type"]
_ACCOUNT = re.compile(r"(?<![0-9A-Za-z_])\d{12}(?![0-9A-Za-z_])")


def _sensitive_module() -> Any:
    spec = importlib.util.spec_from_file_location("p5_check_sensitive_patterns", SENSITIVE_SCRIPT)
    assert spec and spec.loader  # noqa: S101
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _strings(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((path, obj))
    elif isinstance(obj, Mapping):
        for key, value in obj.items():
            found += _strings(str(key), f"{path}.<key>")
            found += _strings(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            found += _strings(value, f"{path}[{i}]")
    return found


def scan_public(obj: Any) -> list[tuple[str, str]]:
    """Return ``(json path, category)`` for every identifier-shaped string. Values are never echoed."""
    findings: list[tuple[str, str]] = []
    for path, text in _strings(obj):
        for category, pattern in _PATTERNS:
            if pattern.search(text):
                findings.append((path, category))
        if _ACCOUNT.search(text):
            findings.append((path, "twelve-digit-number"))
        if "http://" in text or "https://" in text:
            findings.append((path, "url"))
        for token in _DNS_CANDIDATE.findall(text):
            last = token.rsplit(".", 1)[1]
            if last.isalpha() and len(last) >= 2 and not _INSTANCE_TYPE.match(token):
                findings.append((path, "dns-name"))
                break
    blob = json.dumps(obj, ensure_ascii=False)
    for _line, category in _sensitive_module().scan_text(blob, []):
        findings.append(("$", category))
    return findings


def assert_public(obj: Any) -> None:
    """Raise :class:`SanitizeError` naming the paths and categories of any finding."""
    findings = scan_public(obj)
    if findings:
        detail = "; ".join(f"{path}: {category}" for path, category in findings[:8])
        raise SanitizeError(f"the public output would carry identifiers ({detail})")


def write_public(path: Path, obj: Any, *, sanitizer: Callable[[Any], Any] | None = None) -> None:
    """Write JSON only if the scan finds nothing; otherwise raise and write nothing."""
    data = sanitizer(obj) if sanitizer else obj
    assert_public(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

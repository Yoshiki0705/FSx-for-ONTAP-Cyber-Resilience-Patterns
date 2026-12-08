"""Test doubles and a small Step Functions interpreter for the quarantine workflow tests.

The quarantine Lambda talks to three services: the FSx API (to turn FSx IDs into ONTAP UUIDs and to
find the management endpoint), Secrets Manager (the ``fsxadmin`` credentials) and the ONTAP REST API.
``QuarantineEnv`` replaces all three with in-memory fakes that enforce the rules the real services
enforce and that the original code broke: ONTAP paths take UUIDs (never FSx IDs), the management
endpoint must be the file system's, and a secret is addressed by a concrete ARN.

``run_workflow`` walks the state machine that ``templates/event-driven.yaml`` defines, calls the real
Lambda handler for every Lambda task, and records what the notification states would publish.

Nothing here calls AWS or a file system.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "templates" / "event-driven.yaml"
MAIN_TEMPLATE = ROOT / "templates" / "main.yaml"
LAMBDA_SOURCE = ROOT / "solutions" / "event-driven-response" / "lambda" / "quarantine_action.py"

ACCOUNT = "123456789012"
REGION = "ap-northeast-1"
FS_ID = "fs-0123456789abcdef0"
MGMT = f"management.{FS_ID}.fsx.{REGION}.amazonaws.com"
SVM_ENDPOINT = f"svm-0123456789abcdef0.{FS_ID}.fsx.{REGION}.amazonaws.com"
SVM_FSX = "svm-0123456789abcdef0"
VOL_FSX = "fsvol-0123456789abcdef0"
SVM_UUID = "3f2b9a10-5c3e-4d7a-8f10-0a1b2c3d4e5f"
VOL_UUID = "a2564f80-25fb-41e8-9b49-44de2600991f"
SNAPSHOT_UUID = "9d0c7a1e-0b6f-4f0e-8a55-2f3a4b5c6d7e"
OTHER_VOL_FSX = "fsvol-0fedcba9876543210"
OTHER_VOL_UUID = "5b1d6c2e-9f0a-4b7c-a3d8-1e2f3a4b5c6d"
SECRET_ARN = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:fsxn-cyber-resilience-fsxadmin-AbCdEf"
ORIGINAL_POLICY = "app-data-policy"
QUARANTINE_POLICY = "fsxn-quarantine-deny-all"
CLIENT_NET = "192.0.2.0/24"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


# ---------------------------------------------------------------------------------------------
# Template loading
# ---------------------------------------------------------------------------------------------
class CfnLoader(yaml.SafeLoader):
    """Keeps each short-form CloudFormation tag as a one-key dict (``!Ref X`` -> ``{"Ref": "X"}``)."""


def _tag(loader: yaml.Loader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node)}
    return {suffix: loader.construct_mapping(node)}


CfnLoader.add_multi_constructor("!", _tag)


def load_template(path: Path = TEMPLATE) -> dict[str, Any]:
    """Load a CloudFormation template with intrinsic functions kept as dicts."""
    return yaml.load(path.read_text(), Loader=CfnLoader)  # noqa: S506 - SafeLoader subclass


def load_asl(lock_hours: str | None = None) -> dict[str, Any]:
    """Return the quarantine state machine definition as a dict.

    Args:
        lock_hours: Value substituted for ``${ForensicSnapshotLockHours}``; defaults to the
            template default of that parameter, the way CloudFormation would substitute it.
    """
    template = load_template()
    if lock_hours is None:
        lock_hours = str(template["Parameters"]["ForensicSnapshotLockHours"]["Default"])
    text = template["Resources"]["QuarantineStateMachine"]["Properties"]["DefinitionString"]["Sub"]
    return json.loads(text.replace("${ForensicSnapshotLockHours}", lock_hours))


def lambda_tasks(asl: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return every Task state that invokes the quarantine Lambda, by state name."""
    return {
        name: state
        for name, state in asl["States"].items()
        if state.get("Type") == "Task" and "${QuarantineLambda.Arn}" in state.get("Resource", "")
    }


# ---------------------------------------------------------------------------------------------
# FSx API
# ---------------------------------------------------------------------------------------------
def _client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class FakeFsx:
    """The three FSx describe calls, answering in the shape the API reference documents."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.volumes = {
            VOL_FSX: {
                "VolumeId": VOL_FSX,
                "FileSystemId": FS_ID,
                "Name": "projects",
                "VolumeType": "ONTAP",
                "OntapConfiguration": {"UUID": VOL_UUID, "StorageVirtualMachineId": SVM_FSX},
            },
            OTHER_VOL_FSX: {
                "VolumeId": OTHER_VOL_FSX,
                "FileSystemId": FS_ID,
                "Name": "scratch",
                "VolumeType": "ONTAP",
                "OntapConfiguration": {"UUID": OTHER_VOL_UUID, "StorageVirtualMachineId": SVM_FSX},
            },
        }
        self.svms = {
            SVM_FSX: {
                "StorageVirtualMachineId": SVM_FSX,
                "FileSystemId": FS_ID,
                "Name": "svm1",
                "UUID": SVM_UUID,
                # The SVM's own management endpoint. The REST API of the file system is not served here.
                "Endpoints": {"Management": {"DNSName": SVM_ENDPOINT}},
            }
        }
        self.file_systems = {
            FS_ID: {
                "FileSystemId": FS_ID,
                "FileSystemType": "ONTAP",
                "OntapConfiguration": {
                    "Endpoints": {
                        "Management": {"DNSName": MGMT, "IpAddresses": ["192.0.2.10"]},
                        "Intercluster": {"DNSName": f"intercluster.{FS_ID}.fsx.{REGION}.amazonaws.com"},
                    }
                },
            }
        }

    def describe_volumes(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("DescribeVolumes")
        return {
            "Volumes": [self._get(self.volumes, i, "VolumeNotFound", "DescribeVolumes") for i in kwargs["VolumeIds"]]
        }

    def describe_storage_virtual_machines(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("DescribeStorageVirtualMachines")
        ids = kwargs["StorageVirtualMachineIds"]
        return {
            "StorageVirtualMachines": [
                self._get(self.svms, i, "StorageVirtualMachineNotFound", "DescribeStorageVirtualMachines") for i in ids
            ]
        }

    def describe_file_systems(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("DescribeFileSystems")
        ids = kwargs["FileSystemIds"]
        return {
            "FileSystems": [self._get(self.file_systems, i, "FileSystemNotFound", "DescribeFileSystems") for i in ids]
        }

    @staticmethod
    def _get(table: dict[str, Any], key: str, code: str, operation: str) -> Any:
        if key not in table:
            raise _client_error(code, operation)
        return table[key]


# ---------------------------------------------------------------------------------------------
# Secrets Manager
# ---------------------------------------------------------------------------------------------
class FakeSecrets:
    """Secrets Manager: ``SecretId`` is a name or a concrete ARN. An IAM wildcard is not an ARN."""

    def __init__(self, arn: str = SECRET_ARN) -> None:
        self.arn = arn
        self.requested: list[str] = []

    def get_secret_value(self, SecretId: str) -> dict[str, Any]:  # noqa: N803 - boto3 argument name
        self.requested.append(SecretId)
        if SecretId != self.arn:
            raise _client_error("ResourceNotFoundException", "GetSecretValue")
        return {"SecretString": json.dumps({"username": "fsxadmin", "password": "fake-password-for-tests"})}


# ---------------------------------------------------------------------------------------------
# ONTAP REST API
# ---------------------------------------------------------------------------------------------
@dataclass
class Request:
    """One request that reached the fake management endpoint."""

    method: str
    path: str
    query: dict[str, str]
    body: dict[str, Any] | None
    host: str


@dataclass
class _Response:
    status: int
    data: bytes


def _json(status: int, payload: dict[str, Any]) -> _Response:
    return _Response(status, json.dumps(payload).encode())


def _error(status: int, message: str, code: str = "1") -> _Response:
    return _json(status, {"error": {"message": message, "code": code}})


def deny_rule() -> dict[str, Any]:
    """Return a deny-all export rule as ONTAP reports it."""
    return {
        "clients": [{"match": "0.0.0.0/0"}],
        "ro_rule": ["never"],
        "rw_rule": ["never"],
        "superuser": ["none"],
        "protocols": ["any"],
    }


def allow_rule(match: str = CLIENT_NET) -> dict[str, Any]:
    """Return an export rule that lets ``match`` read and write."""
    return {
        "clients": [{"match": match}],
        "ro_rule": ["sys"],
        "rw_rule": ["sys"],
        "superuser": ["none"],
        "protocols": ["nfs"],
    }


class FakeOntap:
    """The slice of the ONTAP REST API the quarantine Lambda uses.

    Path parameters must be ONTAP UUIDs: an FSx ID in their place answers 404, as the real API does.
    The fake refuses requests to any host but the file system's management endpoint and any request
    that does not carry the ``fsxadmin`` Basic credentials.
    """

    def __init__(self, host: str = MGMT) -> None:
        self.host = host
        self.requests: list[Request] = []
        self.svms = {SVM_UUID: "svm1"}
        # volume uuid -> {"name", "svm", "policy", "snapshots"}
        self.volumes: dict[str, dict[str, Any]] = {
            VOL_UUID: {"name": "projects", "svm": SVM_UUID, "policy": ORIGINAL_POLICY, "snapshots": []},
            OTHER_VOL_UUID: {"name": "scratch", "svm": SVM_UUID, "policy": "default", "snapshots": []},
        }
        # id -> {"name", "svm", "rules"}
        self.policies: dict[int, dict[str, Any]] = {
            8589934593: {"name": "default", "svm": SVM_UUID, "rules": [allow_rule("198.51.100.0/24")]},
            8589934600: {"name": ORIGINAL_POLICY, "svm": SVM_UUID, "rules": [allow_rule(CLIENT_NET)]},
        }
        self._next_policy_id = 8589934700

    # -- urllib3.PoolManager interface ----------------------------------------------------
    def request(
        self, method: str, url: str, headers: dict[str, str] | None = None, body: bytes | None = None, **_: Any
    ) -> _Response:
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname != self.host:
            raise ConnectionError(f"cannot connect to {parsed.hostname}")
        auth = (headers or {}).get("Authorization", "")
        if not auth.startswith("Basic "):
            return _error(401, "not authorized")
        payload = json.loads(body.decode()) if body else None
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        assert parsed.path.startswith("/api/"), parsed.path
        path = parsed.path[len("/api") :]
        self.requests.append(Request(method, path, query, payload, parsed.hostname or ""))
        return self._route(method, path, query, payload)

    # -- helpers for the tests ------------------------------------------------------------
    def policy_by_name(self, name: str, svm: str = SVM_UUID) -> dict[str, Any] | None:
        return next((p for p in self.policies.values() if p["name"] == name and p["svm"] == svm), None)

    def add_snapshot(self, volume_uuid: str, name: str) -> None:
        self.volumes[volume_uuid]["snapshots"].append(name)

    def requests_by(self, method: str) -> list[Request]:
        return [r for r in self.requests if r.method == method]

    # -- routing --------------------------------------------------------------------------
    def _route(self, method: str, path: str, query: dict[str, str], body: dict[str, Any] | None) -> _Response:
        parts = path.strip("/").split("/")
        if parts[:2] == ["storage", "volumes"]:
            return self._volumes(method, parts[2:], body, query)
        if parts[:3] == ["protocols", "nfs", "export-policies"]:
            return self._policies(method, parts[3:], query, body)
        return _error(404, f"unsupported path {path}")

    def _volumes(
        self, method: str, rest: list[str], body: dict[str, Any] | None, query: dict[str, str] | None = None
    ) -> _Response:
        query = query or {}
        if not rest and method == "GET":
            # Lookup by name, which create_clone uses to read the new volume's own UUID.
            records = [
                {"uuid": u, "name": v["name"]}
                for u, v in self.volumes.items()
                if v["name"] == query.get("name") and v["svm"] == query.get("svm.uuid")
            ]
            return _json(200, {"num_records": len(records), "records": records})
        if not rest:
            return self._clone(method, body)
        uuid = rest[0]
        volume = self.volumes.get(uuid) if UUID_RE.match(uuid) else None
        if volume is None:
            return _error(404, "entry doesn't exist", "4")
        if len(rest) == 1 and method == "GET":
            return _json(
                200,
                {
                    "uuid": uuid,
                    "name": volume["name"],
                    "svm": {"uuid": volume["svm"], "name": self.svms[volume["svm"]]},
                    "nas": {
                        "export_policy": {
                            "name": volume["policy"],
                            "id": self._policy_id(volume["svm"], volume["policy"]),
                        }
                    },
                },
            )
        if len(rest) == 1 and method == "PATCH":
            name = (((body or {}).get("nas") or {}).get("export_policy") or {}).get("name")
            if not name or self.policy_by_name(name, volume["svm"]) is None:
                return _error(400, f"Export policy {name!r} does not exist", "1703954")
            volume["policy"] = name
            return _json(200, {})
        if rest[1:] == ["snapshots"] and method == "GET":
            records = [
                {"uuid": SNAPSHOT_UUID, "name": n} for n in volume["snapshots"] if n == query.get("name")
            ]
            return _json(200, {"num_records": len(records), "records": records})
        if rest[1:] == ["snapshots"] and method == "POST":
            name = (body or {}).get("name", "")
            if not name or name in volume["snapshots"]:
                return _error(400, "snapshot name missing or already exists", "460770")
            volume["snapshots"].append(name)
            return _json(201, {"uuid": SNAPSHOT_UUID, "name": name})
        return _error(404, "unsupported volume request")

    def _clone(self, method: str, body: dict[str, Any] | None) -> _Response:
        if method != "POST":
            return _error(405, "unsupported")
        body = body or {}
        svm = (body.get("svm") or {}).get("uuid", "")
        clone = body.get("clone") or {}
        parent = (clone.get("parent_volume") or {}).get("uuid", "")
        if svm not in self.svms:
            return _error(400, f"svm.uuid {svm!r} is not an SVM", "2")
        if parent not in self.volumes:
            return _error(400, f"parent volume {parent!r} does not exist", "2")
        snapshot = (clone.get("parent_snapshot") or {}).get("name")
        if snapshot and snapshot not in self.volumes[parent]["snapshots"]:
            return _error(400, f"snapshot {snapshot!r} does not exist", "2")
        new_uuid = "c1a2b3d4-0000-4000-8000-00000000000a"
        self.volumes[new_uuid] = {"name": body["name"], "svm": svm, "policy": "default", "snapshots": []}
        return _json(201, {"uuid": new_uuid})

    def _policy_id(self, svm: str, name: str) -> int | None:
        policy = next((i for i, p in self.policies.items() if p["name"] == name and p["svm"] == svm), None)
        return policy

    def _policies(self, method: str, rest: list[str], query: dict[str, str], body: dict[str, Any] | None) -> _Response:
        if not rest and method == "GET":
            svm, name = query.get("svm.uuid", ""), query.get("name")
            if not UUID_RE.match(svm):
                return _json(200, {"num_records": 0, "records": []})
            records = [
                {"id": i, "name": p["name"], "svm": {"uuid": p["svm"]}}
                for i, p in self.policies.items()
                if p["svm"] == svm and (name is None or p["name"] == name)
            ]
            return _json(200, {"num_records": len(records), "records": records})
        if not rest and method == "POST":
            body = body or {}
            svm = (body.get("svm") or {}).get("uuid", "")
            if svm not in self.svms or not body.get("name"):
                return _error(400, "svm.uuid and name are required", "2")
            if self.policy_by_name(body["name"], svm):
                return _error(409, "duplicate entry", "1703953")
            self.policies[self._next_policy_id] = {
                "name": body["name"],
                "svm": svm,
                "rules": list(body.get("rules", [])),
            }
            self._next_policy_id += 1
            return _json(201, {"num_records": 1})
        policy_id = int(rest[0]) if rest and rest[0].isdigit() else -1
        policy = self.policies.get(policy_id)
        if policy is None:
            return _error(404, "export policy does not exist", "1703954")
        if rest[1:] == ["rules"] and method == "GET":
            records = [{"index": n + 1, **rule} for n, rule in enumerate(policy["rules"])]
            return _json(200, {"num_records": len(records), "records": records})
        if rest[1:] == ["rules"] and method == "POST":
            policy["rules"].append(body or {})
            return _json(201, {})
        if method == "DELETE" or rest[1:2] == ["rules"]:
            return _error(405, "the quarantine workflow must never delete or edit export policy rules")
        return _error(404, "unsupported export policy request")


# ---------------------------------------------------------------------------------------------
# One object that stands for the three services
# ---------------------------------------------------------------------------------------------
@dataclass
class QuarantineEnv:
    """The fakes behind one test."""

    fsx: FakeFsx = field(default_factory=FakeFsx)
    secrets: FakeSecrets = field(default_factory=FakeSecrets)
    ontap: FakeOntap = field(default_factory=FakeOntap)

    def boto3_client(self, service: str, *_: Any, **__: Any) -> Any:
        """Stand-in for ``boto3.client`` that serves the two services the Lambda uses."""
        if service == "fsx":
            return self.fsx
        if service == "secretsmanager":
            return self.secrets
        raise AssertionError(f"the quarantine Lambda must not call {service}")

    def pool_manager(self, *_: Any, **__: Any) -> FakeOntap:
        """Stand-in for ``urllib3.PoolManager``."""
        return self.ontap

    def invoke(self, event: dict[str, Any]) -> dict[str, Any]:
        """Call the real handler."""
        import quarantine_action

        return quarantine_action.handler(event, None)


# ---------------------------------------------------------------------------------------------
# A small Step Functions interpreter
# ---------------------------------------------------------------------------------------------
class SpyEvent(dict):
    """A dict that remembers which keys the handler looked at."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.reads: set[str] = set()

    def get(self, key: str, default: Any = None) -> Any:
        self.reads.add(key)
        return super().get(key, default)

    def __getitem__(self, key: str) -> Any:
        self.reads.add(key)
        return super().__getitem__(key)

    def __contains__(self, key: object) -> bool:
        self.reads.add(str(key))
        return super().__contains__(key)


_MISSING = object()


def resolve_path(data: dict[str, Any], context: dict[str, Any], path: str) -> Any:
    """Resolve ``$.a.b`` against ``data`` and ``$$.a.b`` against ``context``; ``_MISSING`` when absent."""
    if not path.startswith("$"):
        raise AssertionError(f"not a path: {path}")
    if path in ("$", "$$"):
        return data if path == "$" else context
    root, rest = (context, path[3:]) if path.startswith("$$.") else (data, path[2:])
    node: Any = root
    for key in rest.split("."):
        if not isinstance(node, dict) or key not in node:
            return _MISSING
        node = node[key]
    return node


def _split_args(text: str) -> list[str]:
    args, current, quote = [], "", False
    for ch in text:
        if ch == "'":
            quote = not quote
        if ch == "," and not quote:
            args.append(current.strip())
            current = ""
        else:
            current += ch
    args.append(current.strip())
    return args


def evaluate(expr: str, data: dict[str, Any], context: dict[str, Any]) -> Any:
    """Evaluate the value of a ``Key.$`` parameter: a path or ``States.Format``."""
    if expr.startswith("States.Format("):
        args = _split_args(expr[len("States.Format(") : -1])
        template = args[0].strip("'")
        values = [evaluate(a, data, context) if a.startswith("$") else a.strip("'") for a in args[1:]]
        assert _MISSING not in values, f"unresolved path in {expr}"
        assert template.count("{}") == len(values), f"{expr}: placeholder count differs from argument count"
        for value in values:
            template = template.replace("{}", str(value), 1)
        return template
    value = resolve_path(data, context, expr)
    assert value is not _MISSING, f"path {expr} is not in {sorted(data)}"
    return value


def resolve_parameters(params: dict[str, Any], data: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """Resolve a state's ``Parameters`` object."""
    out: dict[str, Any] = {}
    for key, value in params.items():
        if key.endswith(".$"):
            out[key[:-2]] = evaluate(value, data, context)
        elif isinstance(value, dict):
            out[key] = resolve_parameters(value, data, context)
        else:
            out[key] = value
    return out


def condition_holds(rule: dict[str, Any], data: dict[str, Any]) -> bool:
    """Evaluate one Choice rule, short-circuiting ``And`` the way Step Functions does."""
    if "And" in rule:
        return all(condition_holds(r, data) for r in rule["And"])
    if "Or" in rule:
        return any(condition_holds(r, data) for r in rule["Or"])
    if "Not" in rule:
        return not condition_holds(rule["Not"], data)
    value = resolve_path(data, {}, rule["Variable"])
    if "IsPresent" in rule:
        return (value is not _MISSING) == rule["IsPresent"]
    if value is _MISSING:
        raise AssertionError(f"Choice reads {rule['Variable']} without an IsPresent guard")
    if "IsString" in rule:
        return isinstance(value, str) == rule["IsString"]
    if "StringEquals" in rule:
        return isinstance(value, str) and value == rule["StringEquals"]
    if "BooleanEquals" in rule:
        return value is rule["BooleanEquals"]
    raise AssertionError(f"unsupported Choice operator in {rule}")


@dataclass
class Published:
    """One SNS publish the workflow made."""

    state: str
    topic: str
    subject: str
    message: str


@dataclass
class RunResult:
    """What a workflow run did."""

    visited: list[str]
    published: list[Published]
    data: dict[str, Any]
    outcome: str
    lambda_events: dict[str, SpyEvent]
    fsx_snapshot_names: list[str]
    #: Output of each task, by state name. ``data`` is replaced by the output of a state with no ResultPath.
    results: dict[str, Any] = field(default_factory=dict)
    #: ``{"Error", "Cause"}`` of each task that failed, by state name.
    errors: dict[str, dict[str, str]] = field(default_factory=dict)


class _Lambda:
    """Raised by the interpreter when a task fails the way a Lambda function error does."""

    def __init__(self, exc: BaseException) -> None:
        self.error = type(exc).__name__
        self.cause = str(exc)


def run_workflow(
    env: QuarantineEnv,
    detail: dict[str, Any] | None = None,
    approval: dict[str, Any] | Callable[[], dict[str, Any]] | None = None,
    execution_name: str = "5e2c1f7a-4d3b-4c86-9a10-0b1c2d3e4f50",
    asl: dict[str, Any] | None = None,
) -> RunResult:
    """Run the quarantine state machine against ``env``.

    Args:
        env: Fakes behind the Lambda.
        detail: The ``detail`` of the EventBridge event. Defaults to a ransomware event on ``VOL_FSX``.
        approval: What the approver sends with ``SendTaskSuccess``, or a function that returns it when the
            wait begins (so a test can change the world first). ``None`` lets the wait time out.
        execution_name: The Step Functions execution name (EventBridge uses the event ID).
        asl: The definition to run; defaults to the one in the template.
    """
    import quarantine_action

    asl = asl or load_asl()
    states = asl["States"]
    detail = detail or {
        "fileSystemId": FS_ID,
        "svmId": SVM_FSX,
        "volumeId": VOL_FSX,
        "timestamp": "2026-06-25T10:30:00Z",
        "severity": "CRITICAL",
    }
    data: dict[str, Any] = {"detail": detail}
    context = {"Execution": {"Name": execution_name}, "Task": {"Token": "token-for-tests"}}
    result = RunResult([], [], data, "", {}, [])
    name = asl["StartAt"]
    for _ in range(40):
        state = states[name]
        result.visited.append(name)
        kind = state["Type"]
        if kind == "Fail":
            result.outcome, result.data = "fail", data
            return result
        if kind == "Succeed":
            result.outcome, result.data = "end", data
            return result
        if kind == "Choice":
            name = next((r["Next"] for r in state["Choices"] if condition_holds(r, data)), state["Default"])
            continue
        if kind == "Pass":
            result_path = state.get("ResultPath", "$")
            value = state.get("Result", data)
            if result_path == "$":
                data = value
            else:
                data[result_path[2:]] = value
            name = state["Next"]
            continue
        params = resolve_parameters(state.get("Parameters", {}), data, context)
        resource = state["Resource"]
        output: Any
        failure: _Lambda | None = None
        if "${QuarantineLambda.Arn}" in resource:
            spy = SpyEvent(params)
            result.lambda_events[name] = spy
            try:
                output = quarantine_action.handler(spy, None)
            except Exception as exc:  # noqa: BLE001 - a Lambda function error, caught by the state's Catch
                failure, output = _Lambda(exc), None
        elif resource.endswith("aws-sdk:fsx:createSnapshot"):
            names = env.ontap.volumes[env.fsx.volumes[params["VolumeId"]]["OntapConfiguration"]["UUID"]]["snapshots"]
            if params["Name"] in names:
                failure, output = _Lambda(RuntimeError("snapshot name already exists")), None
            else:
                names.append(params["Name"])
                result.fsx_snapshot_names.append(params["Name"])
                output = {"Snapshot": {"Name": params["Name"], "SnapshotId": "fsvolsnap-0123456789abcdef0"}}
        elif resource.endswith("sns:publish"):
            result.published.append(Published(name, params["TopicArn"], params.get("Subject", ""), params["Message"]))
            output = {"MessageId": "m-1"}
        elif resource.endswith("sqs:sendMessage.waitForTaskToken"):
            if approval is None:
                failure, output = _Lambda(TimeoutError("States.Timeout")), None
                failure.error = "States.Timeout"
            else:
                output = approval() if callable(approval) else approval
        else:
            raise AssertionError(f"{name}: unsupported resource {resource}")
        if failure is not None:
            catcher = next(
                (
                    c
                    for c in state.get("Catch", [])
                    if failure.error in c["ErrorEquals"] or "States.ALL" in c["ErrorEquals"]
                ),
                None,
            )
            assert catcher is not None, f"{name} failed with {failure.error}: {failure.cause}, and nothing catches it"
            data[catcher["ResultPath"][2:]] = {"Error": failure.error, "Cause": failure.cause}
            result.errors[name] = {"Error": failure.error, "Cause": failure.cause}
            name = catcher["Next"]
            continue
        result.results[name] = output
        result_path = state.get("ResultPath", "$")
        if result_path == "$":
            data = output if isinstance(output, dict) else {"result": output}
        else:
            data[result_path[2:]] = output
        if state.get("End"):
            result.outcome, result.data = "end", data
            return result
        name = state["Next"]
    raise AssertionError(f"workflow did not finish: {result.visited}")

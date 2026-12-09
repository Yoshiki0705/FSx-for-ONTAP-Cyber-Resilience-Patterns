"""ONTAP REST API client for FSx for ONTAP management operations.

Provides a reusable client for interacting with the ONTAP REST API
through the FSx for ONTAP management endpoint. Handles authentication
via AWS Secrets Manager and TLS certificate verification.

TLS: the server certificate is verified by default. The FSx for ONTAP management endpoint
presents a certificate issued by an Amazon FSx root CA for the Region, which is not in the default
trust stores. Set ``ONTAP_CA_BUNDLE`` to the bundle for the Region (see
``docs/deployment-guide-existing-fsxn.md``), or set ``ONTAP_TLS_VERIFY=false`` to turn
verification off (a WARNING is logged once per client).

Usage:
    from solutions.shared.ontap_client import OntapClient

    client = OntapClient(
        management_endpoint="management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com",
        secret_arn="arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin-XXXXXX"
    )
    volumes = client.list_volumes(svm_name="svm-prod-dev")
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import boto3
import urllib3

logger = logging.getLogger(__name__)

#: Environment variables read when the constructor arguments are not given.
ENV_TLS_VERIFY = "ONTAP_TLS_VERIFY"
ENV_CA_BUNDLE = "ONTAP_CA_BUNDLE"
_FALSE_WORDS = frozenset({"false", "0", "no", "off"})


def resolve_tls_settings(
    verify_ssl: bool | None,
    ca_bundle: str | None,
    environ: Mapping[str, str] | None = None,
) -> tuple[bool, str | None]:
    """Decide whether to verify the server certificate and against which CA bundle.

    Verification is on unless it is explicitly turned off. A value that is not recognised as
    "false" keeps verification on, so a typo cannot disable it.

    Args:
        verify_ssl: Explicit choice, or ``None`` to read ``ONTAP_TLS_VERIFY``.
        ca_bundle: Path of a PEM CA bundle, or ``None`` to read ``ONTAP_CA_BUNDLE``.
        environ: Environment to read; defaults to ``os.environ``.

    Returns:
        ``(verify, bundle_path)``. ``bundle_path`` is ``None`` when verification is off or no
        bundle was given (the default trust store is then used).
    """
    env = os.environ if environ is None else environ
    if verify_ssl is None:
        verify_ssl = env.get(ENV_TLS_VERIFY, "").strip().lower() not in _FALSE_WORDS
    if not verify_ssl:
        return False, None
    bundle = ca_bundle if ca_bundle is not None else env.get(ENV_CA_BUNDLE, "")
    return True, bundle.strip() or None


#: ARP volume states, grouped by what they mean for protection.
#:
#: Seven values, not six. The CLI reference enumerates seven in the parameter list and
#: then describes six in the prose below it, dropping ``paused``; reading only the prose
#: leaves a value that reaches production and matches nothing. A value missing from a
#: mapping falls through to whatever the default branch says, and when that branch reads
#: "not protected" a volume that is still protected gets reported as unprotected. That
#: failure is silent -- nothing raises -- so a test that never supplies the value passes.
#:
#: REST returns underscores (``disable_in_progress``) and the CLI prints hyphens
#: (``disable-in-progress``); the tokens come from the verb, so it is ``disable_``, never
#: ``disabled_``. Normalize before comparing.
ARP_PROTECTING = frozenset({"enabled", "dry_run"})
ARP_NOT_PROTECTING = frozenset({"disabled", "paused", "dry_run_paused", "enable_paused"})
#: Still protecting, on the way out. Discarding the learned state took more than 10
#: minutes on a 20 GiB empty volume, so this is a state operators will observe.
ARP_TRANSITIONAL = frozenset({"disable_in_progress"})


def _normalize_arp_state(state: Any) -> str:
    """Reduce an ARP state to a comparable token.

    Args:
        state: Value from REST or the CLI, in either spelling.

    Returns:
        The lowercase underscore form, or an empty string when absent.
    """
    if not isinstance(state, str):
        return ""
    return state.strip().lower().replace("-", "_")


def classify_arp_state(state: Any) -> str:
    """Say what an ARP state means for protection.

    Args:
        state: Value from REST or the CLI, in either spelling.

    Returns:
        ``protecting``, ``not_protecting``, ``transitional`` or ``unknown``. An
        unrecognised value is ``unknown`` and never silently ``not_protecting``: the
        caller has to decide what to do with a value this code has not seen, rather than
        inheriting an answer from a default branch.
    """
    token = _normalize_arp_state(state)
    if token in ARP_PROTECTING:
        return "protecting"
    if token in ARP_NOT_PROTECTING:
        return "not_protecting"
    if token in ARP_TRANSITIONAL:
        return "transitional"
    return "unknown"


#: One rule that denies every client. ONTAP also denies a client that no rule matches, so the rule
#: makes the intent visible in the policy and in any later review of it.
DENY_ALL_RULE: dict[str, Any] = {
    "clients": [{"match": "0.0.0.0/0"}],
    "ro_rule": ["never"],
    "rw_rule": ["never"],
    "superuser": ["none"],
    "protocols": ["any"],
}


def _is_deny_rule(rule: dict[str, Any]) -> bool:
    """Say whether an export rule, as ONTAP reports it, denies access to everyone.

    A rule whose access fields are missing from the response is not a deny: the caller has no
    evidence that it denies.

    Args:
        rule: One record of ``/protocols/nfs/export-policies/{id}/rules``.

    Returns:
        True only if read and write are ``never`` and superuser is ``none`` or ``never``.
    """
    return (
        rule.get("ro_rule") == ["never"]
        and rule.get("rw_rule") == ["never"]
        and rule.get("superuser") in (["none"], ["never"])
    )


class OntapTlsError(Exception):
    """Raised when the TLS handshake with the management endpoint fails certificate verification."""


@dataclass
class OntapApiError(Exception):
    """Raised when ONTAP REST API returns an error."""

    status_code: int
    message: str
    target: str = ""

    def __str__(self) -> str:
        return f"ONTAP API Error [{self.status_code}]: {self.message} (target: {self.target})"


@dataclass
class OntapClient:
    """Client for ONTAP REST API operations on FSx for ONTAP.

    Attributes:
        management_endpoint: FSx for ONTAP management DNS name or IP.
        secret_arn: ARN of Secrets Manager secret containing fsxadmin credentials.
        verify_ssl: Whether to verify the server certificate. ``None`` (default) reads
            ``ONTAP_TLS_VERIFY`` and verifies unless it is ``false``, ``0``, ``no`` or ``off``.
        ca_bundle: Path of a PEM CA bundle to verify against. ``None`` (default) reads
            ``ONTAP_CA_BUNDLE``; when that is empty too, the default trust store is used.
        timeout: Request timeout in seconds.
        max_retries: Maximum number of retries for transient failures.
    """

    management_endpoint: str
    secret_arn: str
    verify_ssl: bool | None = None
    ca_bundle: str | None = None
    timeout: int = 30
    max_retries: int = 3
    _credentials: dict[str, str] = field(default_factory=dict, init=False, repr=False)
    _http: urllib3.PoolManager = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Initialize HTTP client and fetch credentials."""
        verify, bundle = resolve_tls_settings(self.verify_ssl, self.ca_bundle)
        self.verify_ssl, self.ca_bundle = verify, bundle
        pool_options: dict[str, Any] = {
            "cert_reqs": "CERT_REQUIRED" if verify else "CERT_NONE",
            "timeout": urllib3.Timeout(connect=10, read=self.timeout),
            "retries": urllib3.Retry(total=self.max_retries, backoff_factor=1),
        }
        if verify and bundle:
            if not os.path.isfile(bundle):
                raise FileNotFoundError(f"{ENV_CA_BUNDLE} points to a file that does not exist: {bundle}")
            pool_options["ca_certs"] = bundle
        if not verify:
            # One WARNING per client replaces urllib3's per-request InsecureRequestWarning.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            logger.warning(
                "TLS certificate verification is OFF for the ONTAP management endpoint %s (%s=false). "
                "The endpoint is not authenticated; set %s to turn verification on.",
                self.management_endpoint,
                ENV_TLS_VERIFY,
                ENV_CA_BUNDLE,
            )
        self._http = urllib3.PoolManager(**pool_options)
        self._credentials = self._get_credentials()

    def _get_credentials(self) -> dict[str, str]:
        """Retrieve fsxadmin credentials from Secrets Manager."""
        client = boto3.client("secretsmanager")
        response = client.get_secret_value(SecretId=self.secret_arn)
        secret = json.loads(response["SecretString"])
        return {
            "username": secret.get("username", "fsxadmin"),
            "password": secret["password"],
        }

    @property
    def _base_url(self) -> str:
        """Base URL for ONTAP REST API."""
        return f"https://{self.management_endpoint}/api"

    @property
    def _auth_headers(self) -> dict[str, str]:
        """HTTP headers with Basic authentication."""
        import base64

        credentials = f"{self._credentials['username']}:{self._credentials['password']}"
        encoded = base64.b64encode(credentials.encode()).decode()
        return {
            "Authorization": f"Basic {encoded}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an API request with retry logic.

        Args:
            method: HTTP method (GET, POST, PATCH, DELETE).
            path: API path (e.g., /storage/volumes).
            body: Request body for POST/PATCH.

        Returns:
            Parsed JSON response.

        Raises:
            OntapApiError: On non-2xx response.
        """
        url = f"{self._base_url}{path}"
        encoded_body = json.dumps(body).encode() if body else None

        logger.info(f"ONTAP API {method} {path}")

        response = self._send(
            method,
            url,
            headers=self._auth_headers,
            body=encoded_body,
        )

        if response.status == 202:
            # Async job — poll for completion
            return self._poll_job(response)

        if response.status >= 400:
            error_data = json.loads(response.data.decode()) if response.data else {}
            error_msg = error_data.get("error", {}).get("message", f"HTTP {response.status}")
            raise OntapApiError(
                status_code=response.status,
                message=error_msg,
                target=path,
            )

        if response.data:
            return json.loads(response.data.decode())
        return {}

    def _send(self, method: str, url: str, **kwargs: Any) -> urllib3.HTTPResponse:
        """Send one HTTP request, turning a certificate failure into :class:`OntapTlsError`."""
        try:
            return self._http.request(method, url, **kwargs)
        except urllib3.exceptions.MaxRetryError as exc:
            if isinstance(exc.reason, urllib3.exceptions.SSLError):
                raise self._tls_error() from exc
            raise
        except urllib3.exceptions.SSLError as exc:
            raise self._tls_error() from exc

    def _tls_error(self) -> OntapTlsError:
        """Build the error for a failed certificate verification, naming the two ways out."""
        return OntapTlsError(
            f"TLS verification of the ONTAP management endpoint {self.management_endpoint} failed. "
            f"Set {ENV_CA_BUNDLE} to the Amazon FSx CA bundle for the Region, or set {ENV_TLS_VERIFY}=false "
            "to accept an unauthenticated endpoint."
        )

    def _poll_job(self, response: urllib3.HTTPResponse, poll_interval: float = 2.0) -> dict[str, Any]:
        """Poll an async job until completion.

        Args:
            response: Initial 202 response containing job link.
            poll_interval: Longest wait between polls, in seconds. The first poll comes
                after 0.25 s and the wait doubles up to this value; the volume PATCH of a
                quarantine finished before the first poll of a fixed 2 s interval on AWS,
                so a fixed interval only added waiting time. The total wait stays near
                2 minutes.

        Returns:
            Final job result.
        """
        data = json.loads(response.data.decode()) if response.data else {}
        job_link = data.get("job", {}).get("_links", {}).get("self", {}).get("href", "")

        if not job_link:
            return data

        logger.info(f"Polling job: {job_link}")

        wait = min(0.25, poll_interval)
        deadline = time.monotonic() + 120  # Max 2 minutes
        while time.monotonic() < deadline:
            time.sleep(wait)
            wait = min(wait * 2, poll_interval)
            job_response = self._send(
                "GET",
                f"https://{self.management_endpoint}{job_link}",
                headers=self._auth_headers,
            )
            job_data = json.loads(job_response.data.decode())
            state = job_data.get("state", "")

            if state == "success":
                return job_data
            elif state == "failure":
                error_msg = job_data.get("error", {}).get("message", "Job failed")
                raise OntapApiError(status_code=500, message=error_msg, target=job_link)

        raise OntapApiError(status_code=408, message="Job polling timeout", target=job_link)

    # ------------------------------------------------------------------
    # Volume operations
    # ------------------------------------------------------------------

    def list_volumes(self, svm_name: str | None = None) -> list[dict[str, Any]]:
        """List all volumes, optionally filtered by SVM.

        Args:
            svm_name: Filter by SVM name (optional).

        Returns:
            List of volume records.
        """
        path = "/storage/volumes?fields=name,svm,state,type,space,nas"
        if svm_name:
            path += f"&svm.name={svm_name}"
        result = self._request("GET", path)
        return result.get("records", [])

    def get_volume(self, volume_uuid: str) -> dict[str, Any]:
        """Get volume details by UUID."""
        return self._request("GET", f"/storage/volumes/{volume_uuid}?fields=*")

    def create_snapshot(self, volume_uuid: str, name: str) -> dict[str, Any]:
        """Create a snapshot on a volume.

        Args:
            volume_uuid: Target volume UUID.
            name: Snapshot name.

        Returns:
            Created snapshot record.
        """
        job = self._request(
            "POST",
            f"/storage/volumes/{volume_uuid}/snapshots",
            body={"name": name},
        )
        # Same as create_clone: a 202 yields the job record, not the snapshot.
        found = self._request(
            "GET", f"/storage/volumes/{volume_uuid}/snapshots?name={name}&fields=uuid,name"
        ).get("records", [])
        if len(found) != 1:
            raise OntapApiError(
                status_code=404,
                message=f"snapshot {name} not found after the create call ({len(found)} records)",
                target=f"/storage/volumes/{volume_uuid}/snapshots",
            )
        return {"uuid": found[0]["uuid"], "name": name, "job": job.get("uuid", "")}

    def lock_snapshot(self, volume_uuid: str, name: str, expiry_time: str) -> dict[str, Any]:
        """Set the tamperproof lock expiry of an existing snapshot and read it back.

        Uses ``snaplock_expiry_time``, the lock field of the snapshot (``expiry_time`` is the
        ordinary expiry and does not lock). ONTAP refuses the change on a volume without
        snapshot locking enabled. Run once against FSx for ONTAP (ONTAP 9.19.1P4, 2026-12-09).

        Args:
            volume_uuid: Volume UUID.
            name: Snapshot name.
            expiry_time: Lock expiry, ISO 8601 in UTC.

        Returns:
            The snapshot record after the change (``uuid``, ``name``, ``snaplock_expiry_time``).

        Raises:
            OntapApiError: If the snapshot is not found exactly once, or the read-back shows no
                lock expiry.
        """
        base = f"/storage/volumes/{volume_uuid}/snapshots"
        found = self._request("GET", f"{base}?name={name}&fields=uuid,name").get("records", [])
        if len(found) != 1:
            raise OntapApiError(
                status_code=404,
                message=f"snapshot {name} not found ({len(found)} records)",
                target=base,
            )
        uuid = found[0]["uuid"]
        self._request("PATCH", f"{base}/{uuid}", body={"snaplock_expiry_time": expiry_time})
        after = self._request("GET", f"{base}/{uuid}?fields=uuid,name,snaplock_expiry_time")
        if not after.get("snaplock_expiry_time"):
            raise OntapApiError(
                status_code=409,
                message=f"snapshot {name} shows no lock expiry after the change",
                target=f"{base}/{uuid}",
            )
        return after

    def create_clone(
        self,
        svm_uuid: str,
        parent_volume_uuid: str,
        clone_name: str,
        snapshot_uuid: str | None = None,
        snapshot_name: str | None = None,
    ) -> dict[str, Any]:
        """Create a FlexClone volume.

        Args:
            svm_uuid: SVM UUID for the clone.
            parent_volume_uuid: Source volume UUID.
            clone_name: Name for the clone volume.
            snapshot_uuid: Base snapshot UUID (optional).
            snapshot_name: Base snapshot name (optional). Takes precedence over
                ``snapshot_uuid`` when both are given.

        Returns:
            Created clone volume record.
        """
        body: dict[str, Any] = {
            "name": clone_name,
            "svm": {"uuid": svm_uuid},
            "clone": {
                "parent_volume": {"uuid": parent_volume_uuid},
                "is_flexclone": True,
            },
        }
        if snapshot_name:
            body["clone"]["parent_snapshot"] = {"name": snapshot_name}
        elif snapshot_uuid:
            body["clone"]["parent_snapshot"] = {"uuid": snapshot_uuid}

        job = self._request("POST", "/storage/volumes", body=body)
        # The POST returns 202 and _poll_job returns the job record, whose "uuid" is the
        # job's. On AWS (ONTAP 9.19.1P4) that job UUID was reported as the clone UUID, and a
        # GET of it returned 404. Read the clone back by name to get its own UUID.
        found = self._request(
            "GET", f"/storage/volumes?name={clone_name}&svm.uuid={svm_uuid}&fields=uuid,name"
        ).get("records", [])
        if len(found) != 1:
            raise OntapApiError(
                status_code=404,
                message=f"clone {clone_name} not found after the create job ({len(found)} records)",
                target="/storage/volumes",
            )
        return {"uuid": found[0]["uuid"], "name": clone_name, "job": job.get("uuid", "")}

    # ------------------------------------------------------------------
    # ARP operations
    # ------------------------------------------------------------------

    def enable_arp(self, volume_uuid: str, state: str = "enabled") -> dict[str, Any]:
        """Enable Autonomous Ransomware Protection on a volume.

        **The requested state is not the resulting state.** On ARP/AI (ONTAP 9.16.1 and
        later) there is no learning period, so a request for ``dry_run`` returns 200 and
        the volume lands in ``enabled`` with neither a warning nor an error (measured
        2026-08-15 on ONTAP 9.18.1P3D1). Returning the request would report a volume as
        learning while it is actively protecting, so this reads the state back and says
        whether the two differ. Callers must report ``state``, never the value they asked
        for.

        The default is ``enabled`` rather than ``dry_run`` because ``dry_run`` is not
        reachable on the current model, and a default that silently means something else
        is worse than one that means what it says.

        Args:
            volume_uuid: Target volume UUID.
            state: Requested ARP state. ``enabled`` for active protection; ``dry_run``
                only on the original ARP model (ONTAP 9.10.1 to 9.15.1, and FlexGroup
                through 9.17.1).

        Returns:
            The ARP configuration as read back, plus ``requested`` (what was asked for)
            and ``differs`` (whether ONTAP landed somewhere else).
        """
        self._request(
            "PATCH",
            f"/security/anti-ransomware/volumes/{volume_uuid}",
            body={"state": state},
        )
        actual = self.get_arp_status(volume_uuid)
        result = dict(actual)
        result["requested"] = state
        result["differs"] = _normalize_arp_state(actual.get("state")) != _normalize_arp_state(state)
        return result

    def get_arp_status(self, volume_uuid: str) -> dict[str, Any]:
        """Get ARP status for a volume."""
        return self._request("GET", f"/security/anti-ransomware/volumes/{volume_uuid}")

    # ------------------------------------------------------------------
    # FPolicy operations
    # ------------------------------------------------------------------

    def create_fpolicy_engine(
        self,
        svm_uuid: str,
        name: str,
        primary_servers: list[str],
        port: int = 1344,
        engine_type: str = "synchronous",
    ) -> dict[str, Any]:
        """Create an FPolicy external engine.

        Args:
            svm_uuid: SVM UUID.
            name: Engine name.
            primary_servers: List of server IP addresses.
            port: Server port (default 1344 for ICAP).
            engine_type: 'synchronous' or 'asynchronous'.

        Returns:
            Created engine record.
        """
        return self._request(
            "POST",
            f"/protocols/fpolicy/{svm_uuid}/engines",
            body={
                "name": name,
                "primary_servers": primary_servers,
                "port": port,
                "type": engine_type,
            },
        )

    def create_fpolicy_event(
        self,
        svm_uuid: str,
        name: str,
        file_operations: dict[str, bool],
        protocol: str = "cifs",
    ) -> dict[str, Any]:
        """Create an FPolicy event definition.

        Args:
            svm_uuid: SVM UUID.
            name: Event name.
            file_operations: Dict of operations (e.g., {"write": True, "create": True}).
            protocol: Protocol to monitor ('cifs', 'nfsv3', 'nfsv4').

        Returns:
            Created event record.
        """
        return self._request(
            "POST",
            f"/protocols/fpolicy/{svm_uuid}/events",
            body={
                "name": name,
                "protocol": protocol,
                "file_operations": file_operations,
            },
        )

    def create_fpolicy_policy(
        self,
        svm_uuid: str,
        name: str,
        engine_name: str,
        events: list[str],
        is_mandatory: bool = False,
    ) -> dict[str, Any]:
        """Create an FPolicy policy.

        Args:
            svm_uuid: SVM UUID.
            name: Policy name.
            engine_name: External engine name to use.
            events: List of event names to associate.
            is_mandatory: If True, I/O blocked when server unavailable.

        Returns:
            Created policy record.
        """
        return self._request(
            "POST",
            f"/protocols/fpolicy/{svm_uuid}/policies",
            body={
                "name": name,
                "engine": {"name": engine_name},
                "events": [{"name": e} for e in events],
                "mandatory": is_mandatory,
            },
        )

    def enable_fpolicy(self, svm_uuid: str, policy_name: str, priority: int = 1) -> dict[str, Any]:
        """Enable an FPolicy policy.

        Args:
            svm_uuid: SVM UUID.
            policy_name: Policy name to enable.
            priority: Sequence priority (1 = highest).

        Returns:
            Enablement result.
        """
        return self._request(
            "PATCH",
            f"/protocols/fpolicy/{svm_uuid}/policies/{policy_name}",
            body={"enabled": True, "priority": priority},
        )

    # ------------------------------------------------------------------
    # Export Policy operations (for quarantine)
    #
    # Quarantine is scoped to one volume: the volume is pointed at a deny-all policy and, later,
    # back at the policy it had. No operation here edits or deletes the rules of an existing
    # policy, because a policy such as ``default`` is shared by every volume that uses it.
    # ------------------------------------------------------------------

    def get_export_policy(self, svm_uuid: str, policy_name: str = "default") -> dict[str, Any]:
        """Get an export policy record (``id``, ``name``) by name, or ``{}`` when the SVM has none.

        Args:
            svm_uuid: SVM UUID.
            policy_name: Export policy name.

        Returns:
            The first matching record, or an empty dict.
        """
        query = f"svm.uuid={quote(svm_uuid, safe='')}&name={quote(policy_name, safe='')}"
        result = self._request("GET", f"/protocols/nfs/export-policies?{query}")
        records = result.get("records", [])
        return records[0] if records else {}

    def get_volume_export_policy(self, volume_uuid: str) -> dict[str, Any]:
        """Read the export policy a volume uses (``nas.export_policy.name``).

        Args:
            volume_uuid: ONTAP volume UUID.

        Returns:
            ``volume_name``, ``svm_uuid`` and ``export_policy``. ``export_policy`` is an empty string
            when ONTAP reports no export policy for the volume (for example a LUN-only volume).
        """
        record = self._request("GET", f"/storage/volumes/{volume_uuid}?fields=name,svm,nas.export_policy")
        nas = record.get("nas") or {}
        return {
            "volume_name": record.get("name", ""),
            "svm_uuid": (record.get("svm") or {}).get("uuid", ""),
            "export_policy": (nas.get("export_policy") or {}).get("name", ""),
        }

    def set_volume_export_policy(self, volume_uuid: str, policy_name: str) -> dict[str, Any]:
        """Point a volume at an export policy of its SVM.

        Args:
            volume_uuid: ONTAP volume UUID.
            policy_name: Name of an existing export policy in the volume's SVM.

        Returns:
            The PATCH response.
        """
        return self._request(
            "PATCH",
            f"/storage/volumes/{volume_uuid}",
            body={"nas": {"export_policy": {"name": policy_name}}},
        )

    def ensure_deny_all_export_policy(self, svm_uuid: str, policy_name: str) -> dict[str, Any]:
        """Create the deny-all export policy, or confirm that an existing one only denies.

        An existing policy of that name is reused only if every rule in it denies access. A policy
        that someone has since given an allow rule is refused rather than trusted: pointing a
        quarantined volume at it would leave the volume open.

        Args:
            svm_uuid: SVM UUID.
            policy_name: Name of the quarantine policy.

        Returns:
            The policy record (``id``, ``name``).

        Raises:
            ValueError: If the policy exists and a rule in it allows access, or its rules cannot be
                told to deny.
            OntapApiError: If ONTAP rejects a request and no policy of that name exists afterwards,
                or the new policy cannot be read back.
        """
        policy = self.get_export_policy(svm_uuid, policy_name)
        if not policy:
            try:
                self._request(
                    "POST",
                    "/protocols/nfs/export-policies",
                    body={"name": policy_name, "svm": {"uuid": svm_uuid}, "rules": [dict(DENY_ALL_RULE)]},
                )
            except OntapApiError:
                # Two quarantines in one SVM can both find no policy. The one that loses the create
                # carries on with the policy the other made, after the rule check below; any other
                # failure is raised again.
                policy = self.get_export_policy(svm_uuid, policy_name)
                if not policy:
                    raise
            else:
                policy = self.get_export_policy(svm_uuid, policy_name)
                if not policy:
                    raise OntapApiError(
                        status_code=404,
                        message=f"Export policy '{policy_name}' was created but is not visible in SVM {svm_uuid}",
                        target="/protocols/nfs/export-policies",
                    )
                return policy

        rules_path = f"/protocols/nfs/export-policies/{policy['id']}/rules"
        rules = self._request("GET", f"{rules_path}?fields=*").get("records", [])
        allowing = [rule.get("index") for rule in rules if not _is_deny_rule(rule)]
        if allowing:
            raise ValueError(
                f"Export policy '{policy_name}' allows access (or its rules cannot be read) at rule index "
                f"{allowing}; it will not be used for quarantine."
            )
        if not rules:
            self._request("POST", rules_path, body=dict(DENY_ALL_RULE))
        return policy

    # ------------------------------------------------------------------
    # SVM operations
    # ------------------------------------------------------------------

    def list_svms(self) -> list[dict[str, Any]]:
        """List all SVMs on the file system."""
        result = self._request("GET", "/svm/svms?fields=name,uuid,state")
        return result.get("records", [])

    def get_svm(self, svm_uuid: str) -> dict[str, Any]:
        """Get SVM details by UUID."""
        return self._request("GET", f"/svm/svms/{svm_uuid}?fields=*")

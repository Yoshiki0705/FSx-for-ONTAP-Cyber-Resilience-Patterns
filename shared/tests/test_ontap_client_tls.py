"""TLS settings of OntapClient: verification on by default, CA bundle, explicit opt-out.

The HTTP transport is replaced by a fake ``PoolManager``; nothing here opens a socket.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import urllib3
from ontap_client import (
    ENV_CA_BUNDLE,
    ENV_TLS_VERIFY,
    OntapClient,
    OntapTlsError,
    resolve_tls_settings,
)

ENDPOINT = "management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com"
SECRET = "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:test-secret"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_TLS_VERIFY, raising=False)
    monkeypatch.delenv(ENV_CA_BUNDLE, raising=False)


def build(**kwargs: object) -> tuple[OntapClient, MagicMock]:
    """Create a client with a fake PoolManager; return it with the PoolManager mock."""
    with (
        patch("ontap_client.boto3.client") as boto,
        patch("ontap_client.urllib3.PoolManager") as pool,
    ):
        boto.return_value.get_secret_value.return_value = {"SecretString": json.dumps({"password": "pw-for-tests"})}
        client = OntapClient(management_endpoint=ENDPOINT, secret_arn=SECRET, **kwargs)  # type: ignore[arg-type]
    return client, pool


def pool_kwargs(pool: MagicMock) -> dict[str, object]:
    pool.assert_called_once()
    return pool.call_args.kwargs


def test_verifies_by_default_with_the_default_trust_store() -> None:
    client, pool = build()
    options = pool_kwargs(pool)
    assert options["cert_reqs"] == "CERT_REQUIRED"
    assert "ca_certs" not in options
    assert client.verify_ssl is True


def test_ca_bundle_argument_is_passed_to_the_transport(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("placeholder")
    _, pool = build(ca_bundle=str(bundle))
    options = pool_kwargs(pool)
    assert options["cert_reqs"] == "CERT_REQUIRED"
    assert options["ca_certs"] == str(bundle)


def test_ca_bundle_environment_variable_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("placeholder")
    monkeypatch.setenv(ENV_CA_BUNDLE, str(bundle))
    _, pool = build()
    assert pool_kwargs(pool)["ca_certs"] == str(bundle)


def test_missing_ca_bundle_file_fails_at_construction(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match=ENV_CA_BUNDLE):
        build(ca_bundle=str(tmp_path / "absent.pem"))


@pytest.mark.parametrize("value", ["false", "False", "0", "no", "off", " FALSE "])
def test_environment_opt_out_turns_verification_off(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(ENV_TLS_VERIFY, value)
    client, pool = build()
    options = pool_kwargs(pool)
    assert options["cert_reqs"] == "CERT_NONE"
    assert "ca_certs" not in options
    assert client.verify_ssl is False


@pytest.mark.parametrize("value", ["", "true", "1", "flase", "disabled"])
def test_unrecognised_or_true_values_keep_verification_on(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(ENV_TLS_VERIFY, value)
    _, pool = build()
    assert pool_kwargs(pool)["cert_reqs"] == "CERT_REQUIRED"


def test_explicit_argument_wins_over_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_TLS_VERIFY, "false")
    _, pool = build(verify_ssl=True)
    assert pool_kwargs(pool)["cert_reqs"] == "CERT_REQUIRED"


def test_opt_out_logs_one_warning_per_client(caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_TLS_VERIFY, "false")
    with caplog.at_level(logging.WARNING, logger="ontap_client"):
        client, _ = build()
        client._http = MagicMock()
        client._http.request.return_value = MagicMock(status=200, data=b"{}")
        client.get_volume("uuid-1")
        client.get_volume("uuid-2")
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "verification is OFF" in r.getMessage()]
    assert len(warnings) == 1
    assert ENDPOINT in warnings[0].getMessage()
    assert "pw-for-tests" not in caplog.text


def test_no_warning_when_verification_is_on(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="ontap_client"):
        build()
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_opt_out_ignores_the_bundle(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("placeholder")
    _, pool = build(verify_ssl=False, ca_bundle=str(bundle))
    options = pool_kwargs(pool)
    assert options["cert_reqs"] == "CERT_NONE"
    assert "ca_certs" not in options


def test_certificate_failure_raises_a_tls_error_naming_the_remedies() -> None:
    client, _ = build()
    client._http = MagicMock()
    reason = urllib3.exceptions.SSLError("certificate verify failed")
    client._http.request.side_effect = urllib3.exceptions.MaxRetryError(None, "https://x/api", reason)  # type: ignore[arg-type]
    with pytest.raises(OntapTlsError) as caught:
        client.get_volume("uuid-1")
    message = str(caught.value)
    assert ENV_CA_BUNDLE in message
    assert f"{ENV_TLS_VERIFY}=false" in message
    assert "pw-for-tests" not in message


def test_other_connection_errors_are_not_reported_as_tls() -> None:
    client, _ = build()
    client._http = MagicMock()
    client._http.request.side_effect = urllib3.exceptions.MaxRetryError(
        None,
        "https://x/api",
        urllib3.exceptions.NewConnectionError(None, "refused"),  # type: ignore[arg-type]
    )
    with pytest.raises(urllib3.exceptions.MaxRetryError):
        client.get_volume("uuid-1")


def test_resolve_tls_settings_reads_a_given_environment() -> None:
    assert resolve_tls_settings(None, None, {}) == (True, None)
    assert resolve_tls_settings(None, None, {ENV_CA_BUNDLE: " /opt/b.pem "}) == (True, "/opt/b.pem")
    assert resolve_tls_settings(None, None, {ENV_TLS_VERIFY: "off", ENV_CA_BUNDLE: "/opt/b.pem"}) == (False, None)

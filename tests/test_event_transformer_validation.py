"""Identifier validation in the event transformer.

A scan result reaches the transformer from a queue that outside topics can write to, and a
``MALICIOUS`` verdict becomes a ``MalwareDetected`` event that starts the quarantine workflow for
``volume_id``. The identifier has to be an FSx volume ID before the event is published.
"""

from __future__ import annotations

import json
import os

import pytest

os.environ["EVENT_BUS_NAME"] = "test-security-bus"
os.environ["ENVIRONMENT"] = "dev"

import event_transformer  # noqa: E402
from event_transformer import _transform_event, handler  # noqa: E402

event_transformer.EVENT_BUS_NAME = "test-security-bus"

VOLUME = "fsvol-0123456789abcdef0"
SVM = "svm-0123456789abcdef0"


def scan_result(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "source": "scanner",
        "scanner_name": "vendor",
        "verdict": "MALICIOUS",
        "file_path": "/vol/a.exe",
        "volume_id": VOLUME,
        "svm_id": SVM,
        "file_system_id": "fs-0123456789abcdef0",
        "timestamp": "2026-06-25T10:30:00Z",
    }
    body.update(overrides)
    return body


class TestVolumeIdShape:
    def test_a_valid_volume_id_is_accepted(self) -> None:
        detail = json.loads(_transform_event(scan_result())["Detail"])
        assert detail["volumeId"] == VOLUME

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "fsvol-",
            "fsvol-0123456789abcdef",  # 16 hex characters
            "fsvol-0123456789ABCDEF0",  # upper case
            "fsvol-0123456789abcdef0 ",
            "fsvol-0123456789abcdef0\n",
            "vol-0123456789abcdef0",
            "*",
            "../fsvol-0123456789abcdef0",
            "fsvol-0123456789abcdef0/../x",
            123,
            None,
            ["fsvol-0123456789abcdef0"],
        ],
    )
    def test_a_malicious_verdict_with_a_bad_volume_id_is_rejected(self, bad: object) -> None:
        with pytest.raises(ValueError):
            _transform_event(scan_result(volume_id=bad))

    def test_a_missing_volume_id_is_rejected_for_an_event_that_starts_quarantine(self) -> None:
        body = scan_result()
        del body["volume_id"]
        with pytest.raises(ValueError):
            _transform_event(body)

    def test_a_ransomware_event_needs_a_volume_id_too(self) -> None:
        body = {"source": "arp", "event_type": "ransomware_detected", "timestamp": "2026-06-25T10:30:00Z"}
        with pytest.raises(ValueError):
            _transform_event(body)

    def test_a_file_event_without_a_volume_id_still_passes(self) -> None:
        """A plain file event does not start quarantine; an empty ID stays allowed there."""
        body = {"source": "fpolicy", "event_type": "file_write", "file_path": "/a", "timestamp": "2026-06-25T10:30:00Z"}
        assert json.loads(_transform_event(body)["Detail"])["volumeId"] == ""

    def test_a_file_event_with_a_malformed_volume_id_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            _transform_event({"source": "fpolicy", "event_type": "file_write", "volume_id": "x" * 10})

    @pytest.mark.parametrize("bad", ["svm-1", "svm-0123456789ABCDEF0", "*", 7])
    def test_a_malformed_svm_id_is_rejected_when_present(self, bad: object) -> None:
        with pytest.raises(ValueError):
            _transform_event(scan_result(svm_id=bad))

    def test_an_absent_svm_id_is_allowed(self) -> None:
        """ARP events carry no SVM ID; the quarantine Lambda resolves it from the volume."""
        body = scan_result()
        del body["svm_id"]
        assert json.loads(_transform_event(body)["Detail"])["svmId"] == ""

    def test_the_error_does_not_echo_the_value(self) -> None:
        secret = "fsvol-INJECTED-" + "x" * 5
        with pytest.raises(ValueError) as caught:
            _transform_event(scan_result(volume_id=secret))
        assert secret not in str(caught.value)


class TestHandlerReturnsABadRecordToTheQueue:
    def test_a_bad_record_is_reported_as_a_batch_item_failure_and_nothing_is_published(self, monkeypatch) -> None:
        published: list[object] = []
        monkeypatch.setattr(event_transformer.events_client, "put_events", lambda **kw: published.append(kw) or {"FailedEntryCount": 0, "Entries": []})
        records = [
            {"messageId": "good", "body": json.dumps(scan_result())},
            {"messageId": "bad", "body": json.dumps(scan_result(volume_id="*"))},
        ]
        result = handler({"Records": records}, None)
        assert result["batchItemFailures"] == [{"itemIdentifier": "bad"}]
        (call,) = published
        assert len(call["Entries"]) == 1

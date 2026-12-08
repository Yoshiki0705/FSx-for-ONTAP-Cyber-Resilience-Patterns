"""Pytest configuration — add solution directories to sys.path for imports."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Add project root and solution directories to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "shared"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "event-driven-response" / "lambda"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "ontap-native" / "lambda"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "observability"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "deep-instinct"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "trendai-file-security"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "siem"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "compliance"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "supply-chain"))
sys.path.insert(0, str(PROJECT_ROOT / "solutions" / "config-probe"))


@pytest.fixture
def mock_env_vars():
    """Mock Lambda environment variables for handler tests."""
    env = {
        "EVENT_BUS_NAME": "fsxn-cyber-resilience-security-dev",
        "FILE_SYSTEM_ID": "fs-0123456789abcdef0",
        "ENVIRONMENT": "dev",
        "FSX_SECRET_ARN": "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin-XXXXXX",
    }
    with patch.dict(os.environ, env):
        yield env


@pytest.fixture
def quarantine_env(monkeypatch: pytest.MonkeyPatch):
    """Fakes of FSx, Secrets Manager and the ONTAP REST API behind the quarantine Lambda.

    ``boto3.client`` serves the FSx and Secrets Manager fakes, ``urllib3.PoolManager`` serves the
    ONTAP fake, so the real handler and the real ``OntapClient`` run end to end. The Lambda
    environment is the one the template sets: a concrete secret ARN and no management endpoint.
    """
    import boto3
    import urllib3

    from tests.quarantine_helpers import SECRET_ARN, QuarantineEnv

    env = QuarantineEnv()
    monkeypatch.setattr(boto3, "client", env.boto3_client)
    monkeypatch.setattr(urllib3, "PoolManager", env.pool_manager)
    monkeypatch.setenv("FSX_SECRET_ARN", SECRET_ARN)
    monkeypatch.delenv("FSX_MANAGEMENT_ENDPOINT", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "dev")
    return env

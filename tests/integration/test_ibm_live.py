"""Opt-in IBM Secrets Manager read using the real HTTPX transport."""

from __future__ import annotations

import os
import re

import pytest
from orbit_secrets import MAX_SECRET_BYTES, SecretReference
from pydantic import SecretStr

from orbit_secrets_ibm import IBMSecretsConfig, IBMSecretsProvider

_SERVICE_URL = os.environ.get("ORBIT_IBM_SECRETS_SERVICE_URL")
_SECRET_ID = os.environ.get("ORBIT_IBM_SECRET_ID")
_SECRET_VERSION = os.environ.get("ORBIT_IBM_SECRET_VERSION")
_API_KEY = os.environ.get("IBMCLOUD_API_KEY")
_RESOURCE_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.I
)

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not all((_SERVICE_URL, _SECRET_ID, _API_KEY)),
        reason=(
            "set ORBIT_IBM_SECRETS_SERVICE_URL, ORBIT_IBM_SECRET_ID, and IBMCLOUD_API_KEY "
            "for an isolated non-production secret"
        ),
    ),
]


@pytest.mark.asyncio
async def test_reads_a_real_arbitrary_secret_version() -> None:
    """Verify IAM exchange and an arbitrary-secret read without exposing its payload."""
    assert _SERVICE_URL is not None
    assert _SECRET_ID is not None
    assert _API_KEY is not None
    assert _RESOURCE_ID.fullmatch(_SECRET_ID) is not None
    if _SECRET_VERSION is not None:
        assert _RESOURCE_ID.fullmatch(_SECRET_VERSION) is not None

    provider = IBMSecretsProvider(
        IBMSecretsConfig(service_url=_SERVICE_URL, api_key=SecretStr(_API_KEY))
    )
    try:
        value = await provider.resolve(
            SecretReference(name=_SECRET_ID, version=_SECRET_VERSION)
        )
        secret_bytes = value.reveal()
        assert _RESOURCE_ID.fullmatch(value.version) is not None
        assert len(secret_bytes) <= MAX_SECRET_BYTES
        if _SECRET_VERSION is not None:
            assert value.version == _SECRET_VERSION
    finally:
        await provider.aclose()

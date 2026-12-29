# Copyright 2026-present Orbit Contributors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Contract and transport behavior for IBM Secrets Manager reads."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from orbit_secrets import (
    SecretAccessDeniedError,
    SecretConfigurationError,
    SecretNotFoundError,
    SecretOperationError,
    SecretProviderClosedError,
    SecretReference,
    SecretUnavailableError,
    SecretVersionNotFoundError,
)
from pydantic import SecretStr

from orbit_secrets_ibm import IBMSecretsConfig, IBMSecretsProvider

SECRET_ID = "11111111-1111-4111-8111-111111111111"
VERSION_ID = "22222222-2222-4222-8222-222222222222"
ENDPOINT = "https://instance.secrets-manager.example"


class Response:
    """Small streamed response with the same surface used by the adapter."""

    def __init__(
        self,
        status_code: int,
        payload: Any = None,
        *,
        headers: Mapping[str, str] | None = None,
        raw_body: bytes | None = None,
    ) -> None:
        self.status_code = status_code
        self.payload = payload
        self.headers = headers or {}
        self.raw_body = raw_body

    async def aiter_bytes(self):
        """Yield response bytes in bounded chunks or simulate a transport failure."""
        if isinstance(self.payload, Exception):
            raise self.payload
        body = self.raw_body
        if body is None:
            body = json.dumps(self.payload).encode()
        for offset in range(0, len(body), 65_536):
            yield body[offset : offset + 65_536]


class FakeClient:
    """Queue IAM and secret responses while recording sanitized request metadata."""

    def __init__(self, *, token: Response | Exception | None = None) -> None:
        self.token = token or Response(200, {"access_token": "bearer-test", "expires_in": 3600})
        self.secrets: list[Response | Exception] = []
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self.gets: list[tuple[str, dict[str, Any]]] = []
        self.closed = False

    @asynccontextmanager
    async def stream(self, method: str, url: str, **kwargs: Any):
        """Yield the next queued response and record request metadata."""
        if method == "POST":
            self.posts.append((url, kwargs))
            response = self.token
        else:
            self.gets.append((url, kwargs))
            response = self.secrets.pop(0)
        if isinstance(response, Exception):
            raise response
        yield response

    async def aclose(self) -> None:
        """Record that provider-owned transport was closed."""
        self.closed = True


def make_provider(client: FakeClient) -> IBMSecretsProvider:
    """Build a provider with deterministic transport and a hidden API key."""
    return IBMSecretsProvider(
        IBMSecretsConfig(service_url=ENDPOINT, api_key=SecretStr("api-key-test")),
        client_factory=lambda: client,
    )


def arbitrary(payload: str = "value") -> Response:
    """Build a valid IBM arbitrary-secret version response."""
    return Response(
        200,
        {
            "id": VERSION_ID,
            "secret_type": "arbitrary",
            "payload_available": True,
            "payload": payload,
        },
    )


@pytest.mark.asyncio
async def test_resolve_current_uses_iam_token_and_returns_immutable_version() -> None:
    client = FakeClient()
    client.secrets.append(arbitrary("sëcret"))
    provider = make_provider(client)

    value = await provider.resolve(SecretReference(name=SECRET_ID))

    assert value.reveal() == "sëcret".encode()
    assert value.version == VERSION_ID
    assert client.posts[0][0] == "https://iam.cloud.ibm.com/identity/token"
    assert client.posts[0][1]["data"]["apikey"] == "api-key-test"
    assert client.gets[0][0] == f"{ENDPOINT}/api/v2/secrets/{SECRET_ID}/versions/current"
    assert client.gets[0][1]["headers"]["Authorization"] == "Bearer bearer-test"
    await provider.aclose()


@pytest.mark.asyncio
async def test_explicit_version_and_refresh_are_fresh_reads_with_token_reuse() -> None:
    client = FakeClient()
    client.secrets.extend([arbitrary("one"), arbitrary("two")])
    provider = make_provider(client)
    ref = SecretReference(name=SECRET_ID, version=VERSION_ID)

    first = await provider.resolve(ref)
    second = await provider.refresh(ref)

    assert first.reveal() == b"one"
    assert second.reveal() == b"two"
    assert len(client.posts) == 1
    assert len(client.gets) == 2
    assert all(url.endswith(f"/versions/{VERSION_ID}") for url, _ in client.gets)
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "reference", "error"),
    [
        (401, SecretReference(name=SECRET_ID), SecretAccessDeniedError),
        (403, SecretReference(name=SECRET_ID), SecretAccessDeniedError),
        (404, SecretReference(name=SECRET_ID), SecretNotFoundError),
        (404, SecretReference(name=SECRET_ID, version=VERSION_ID), SecretVersionNotFoundError),
        (410, SecretReference(name=SECRET_ID), SecretNotFoundError),
        (410, SecretReference(name=SECRET_ID, version=VERSION_ID), SecretVersionNotFoundError),
        (408, SecretReference(name=SECRET_ID), SecretUnavailableError),
        (429, SecretReference(name=SECRET_ID), SecretUnavailableError),
        (503, SecretReference(name=SECRET_ID), SecretUnavailableError),
    ],
)
async def test_http_status_mapping(
    status: int, reference: SecretReference, error: type[Exception]
) -> None:
    client = FakeClient()
    client.secrets.append(Response(status, {"message": "must not leak"}))
    provider = make_provider(client)

    with pytest.raises(error) as captured:
        await provider.resolve(reference)

    assert "must not leak" not in str(captured.value)
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "version",
    ["../../other", "not-a-uuid", "CURRENT", ""],
)
async def test_invalid_reference_is_rejected_before_network(version: str) -> None:
    client = FakeClient()
    provider = make_provider(client)

    with pytest.raises((SecretConfigurationError, ValueError)):
        reference = SecretReference(name=SECRET_ID, version=version)
        await provider.resolve(reference)

    assert not client.posts
    assert not client.gets
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        Response(200, {"secret_type": "username_password", "payload_available": True}),
        Response(200, {"secret_type": "arbitrary", "payload_available": False}),
        Response(
            200,
            {"secret_type": "arbitrary", "payload_available": True, "id": "bad", "payload": "x"},
        ),
        Response(
            200,
            {
                "secret_type": "arbitrary",
                "payload_available": True,
                "id": VERSION_ID,
                "payload": 42,
            },
        ),
        Response(200, ValueError("provider secret leaked")),
        Response(200, {}, headers={"content-length": "999999999"}),
        Response(200, {}, headers={"content-length": "not-a-number"}),
    ],
)
async def test_invalid_or_unsupported_response_is_sanitized(response: Response) -> None:
    client = FakeClient()
    client.secrets.append(response)
    provider = make_provider(client)

    with pytest.raises(SecretOperationError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert "provider secret leaked" not in str(captured.value)
    await provider.aclose()


@pytest.mark.asyncio
async def test_secret_response_without_content_length_is_capped_while_streaming() -> None:
    from orbit_secrets_ibm.provider import _MAX_SECRET_RESPONSE_BYTES

    client = FakeClient()
    client.secrets.append(Response(200, raw_body=b"x" * (_MAX_SECRET_RESPONSE_BYTES + 1)))
    provider = make_provider(client)

    with pytest.raises(SecretOperationError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert captured.value.code == "invalid-provider-response"
    await provider.aclose()


@pytest.mark.asyncio
async def test_iam_response_without_content_length_is_capped_while_streaming() -> None:
    from orbit_secrets_ibm.provider import _MAX_IAM_RESPONSE_BYTES

    client = FakeClient(token=Response(200, raw_body=b"x" * (_MAX_IAM_RESPONSE_BYTES + 1)))
    provider = make_provider(client)

    with pytest.raises(SecretOperationError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert captured.value.code == "invalid-identity-response"
    assert not client.gets
    await provider.aclose()


@pytest.mark.asyncio
async def test_transport_timeout_maps_to_retryable_error() -> None:
    client = FakeClient()
    client.secrets.append(httpx.ReadTimeout("secret text must not leak"))
    provider = make_provider(client)

    with pytest.raises(SecretUnavailableError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert captured.value.retryable
    assert "secret text must not leak" not in str(captured.value)
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_iam_permission_errors_are_normalized(status: int) -> None:
    client = FakeClient(token=Response(status, {"message": "api key contents"}))
    provider = make_provider(client)

    with pytest.raises(SecretAccessDeniedError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert "api key contents" not in str(captured.value)
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [408, 429, 503])
async def test_iam_transient_http_statuses_are_retryable(status: int) -> None:
    client = FakeClient(token=Response(status, {"message": "provider response must not leak"}))
    provider = make_provider(client)

    with pytest.raises(SecretUnavailableError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert captured.value.retryable
    assert "provider response must not leak" not in str(captured.value)
    assert not client.gets
    await provider.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("access_token", "expires_in"),
    [
        ("", 3600),
        ("token with whitespace", 3600),
        ("token\nvalue", 3600),
        ("t" * 16_385, 3600),
        ("bearer-test", True),
        ("bearer-test", 0),
        ("bearer-test", 86_401),
        pytest.param("bearer-test", 10**1_000, id="oversized-expiry"),
    ],
)
async def test_invalid_iam_token_bounds_are_rejected(access_token: str, expires_in: object) -> None:
    client = FakeClient(
        token=Response(200, {"access_token": access_token, "expires_in": expires_in})
    )
    provider = make_provider(client)

    with pytest.raises(SecretOperationError) as captured:
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert captured.value.code == "invalid-identity-response"
    assert not client.gets
    assert provider._access_token is None
    await provider.aclose()


@pytest.mark.asyncio
async def test_missing_api_key_fails_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IBMCLOUD_API_KEY", raising=False)
    client = FakeClient()
    provider = IBMSecretsProvider(
        IBMSecretsConfig(service_url=ENDPOINT), client_factory=lambda: client
    )

    with pytest.raises(SecretConfigurationError):
        await provider.resolve(SecretReference(name=SECRET_ID))

    assert not client.posts
    assert not client.gets
    await provider.aclose()


@pytest.mark.asyncio
async def test_cancellation_propagates_and_close_drains_active_read() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    class BlockingClient(FakeClient):
        @asynccontextmanager
        async def stream(self, method: str, url: str, **kwargs: Any):
            """Block one active request until the test allows it to finish."""
            if method == "GET":
                self.gets.append((url, kwargs))
                started.set()
                await release.wait()
                yield arbitrary()
                return
            async with super().stream(method, url, **kwargs) as response:
                yield response

    client = BlockingClient()
    provider = make_provider(client)
    request = asyncio.create_task(provider.resolve(SecretReference(name=SECRET_ID)))
    await started.wait()
    closing = asyncio.create_task(provider.aclose())
    await asyncio.sleep(0)

    with pytest.raises(SecretProviderClosedError):
        await provider.resolve(SecretReference(name=SECRET_ID))
    assert not client.closed

    release.set()
    await request
    await closing
    assert client.closed

    class CanceledClient(FakeClient):
        @asynccontextmanager
        async def stream(self, method: str, url: str, **kwargs: Any):
            """Simulate cancellation by the active HTTP operation."""
            if method == "GET":
                self.gets.append((url, kwargs))
                raise asyncio.CancelledError
            async with super().stream(method, url, **kwargs) as response:
                yield response

    canceled_client = CanceledClient()
    canceled_provider = make_provider(canceled_client)
    with pytest.raises(asyncio.CancelledError):
        await canceled_provider.resolve(SecretReference(name=SECRET_ID))
    await canceled_provider.aclose()


@pytest.mark.asyncio
async def test_close_is_idempotent_and_rejects_future_reads() -> None:
    client = FakeClient()
    client.secrets.append(arbitrary())
    provider = make_provider(client)

    await provider.resolve(SecretReference(name=SECRET_ID))
    await provider.aclose()
    await provider.aclose()

    assert client.closed
    with pytest.raises(SecretProviderClosedError):
        await provider.resolve(SecretReference(name=SECRET_ID))


def test_configuration_rejects_plain_http_and_paths() -> None:
    with pytest.raises(ValueError):
        IBMSecretsConfig(service_url="http://instance.example")
    with pytest.raises(ValueError):
        IBMSecretsConfig(service_url="https://instance.example/path")

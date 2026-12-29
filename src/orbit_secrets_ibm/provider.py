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
"""Bounded asynchronous IBM Cloud Secrets Manager provider."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Protocol, cast
from urllib.parse import quote

import httpx
from orbit_secrets import (
    MAX_SECRET_BYTES,
    SecretAccessDeniedError,
    SecretConfigurationError,
    SecretNotFoundError,
    SecretOperationError,
    SecretProviderClosedError,
    SecretReference,
    SecretUnavailableError,
    SecretValue,
    SecretVersionNotFoundError,
)

from orbit_secrets_ibm.config import IBMSecretsConfig

_RESOURCE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.I)
_VERSION_ALIAS = frozenset({"current", "previous"})
_MAX_ACCESS_TOKEN_LENGTH = 16_384
_MAX_ACCESS_TOKEN_LIFETIME_SECONDS = 86_400
_MAX_IAM_RESPONSE_BYTES = 65_536
_MAX_SECRET_RESPONSE_BYTES = MAX_SECRET_BYTES * 6 + 65_536


class _HTTPResponse(Protocol):
    """Streaming response interface used to cap provider data before buffering it."""

    status_code: int
    headers: Mapping[str, str]

    def aiter_bytes(self) -> AsyncIterator[bytes]:
        """Yield decoded response bytes without buffering the full response."""


class _HTTPClient(Protocol):
    """Async transport contract used by the provider and deterministic tests."""

    def stream(
        self, method: str, url: str, **kwargs: Any
    ) -> AbstractAsyncContextManager[_HTTPResponse]:
        """Open a streamed IAM or secret request."""

    async def aclose(self) -> None:
        """Close the owned HTTP transport."""


class IBMSecretsProvider:
    """Read IBM arbitrary secrets through the Orbit Secrets async contract.

    The HTTP client and short-lived IAM token are created lazily. Concurrent operations share a
    bounded client, but resolved values are never cached. Shutdown stops new work, drains active
    requests, clears the token, and closes the client.
    """

    def __init__(
        self,
        config: IBMSecretsConfig,
        *,
        client_factory: Callable[[], _HTTPClient] | None = None,
    ) -> None:
        """Create the adapter without resolving credentials or opening network resources.

        Args:
            config: Validated service endpoint and request settings.
            client_factory: Optional async HTTP client factory, primarily for deterministic tests.
        """
        if not isinstance(config, IBMSecretsConfig):
            raise TypeError("config must be an IBMSecretsConfig instance.")
        self.config = config
        self._client_factory = client_factory or self._default_client_factory
        self._client: _HTTPClient | None = None
        self._client_lock = asyncio.Lock()
        self._token_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._condition = asyncio.Condition()
        self._semaphore = asyncio.Semaphore(config.max_concurrency)
        self._active = 0
        self._closing = False
        self._closed = False
        self._access_token: str | None = None
        self._token_expiry = 0.0

    def _default_client_factory(self) -> _HTTPClient:
        """Create an HTTPX client that does not follow endpoint redirects."""
        return cast(
            _HTTPClient,
            httpx.AsyncClient(
                timeout=self.config.request_timeout_seconds,
                follow_redirects=False,
            ),
        )

    async def _get_client(self) -> _HTTPClient:
        """Create and return the single lazily owned HTTP client."""
        async with self._client_lock:
            if self._client is None:
                self._client = self._client_factory()
            return self._client

    @asynccontextmanager
    async def _use_client(self) -> AsyncIterator[_HTTPClient]:
        """Count active work and hold a concurrency slot until the request finishes."""
        async with self._condition:
            if self._closing or self._closed:
                raise SecretProviderClosedError()
            self._active += 1
        try:
            async with self._semaphore:
                yield await self._get_client()
        finally:
            async with self._condition:
                self._active -= 1
                self._condition.notify_all()

    async def _get_access_token(self, client: _HTTPClient) -> str:
        """Exchange the configured IBM API key for a reusable short-lived bearer token."""
        now = time.monotonic()
        if self._access_token is not None and now < self._token_expiry - 60:
            return self._access_token
        async with self._token_lock:
            now = time.monotonic()
            if self._access_token is not None and now < self._token_expiry - 60:
                return self._access_token
            api_key = (
                self.config.api_key.get_secret_value()
                if self.config.api_key is not None
                else os.environ.get("IBMCLOUD_API_KEY")
            )
            if not api_key or not api_key.strip():
                raise SecretConfigurationError()
            try:
                async with client.stream(
                    "POST",
                    self.config.iam_url,
                    data={
                        "grant_type": "urn:ibm:params:oauth:grant-type:apikey",
                        "apikey": api_key,
                    },
                    headers={"Accept": "application/json"},
                    timeout=self.config.request_timeout_seconds,
                ) as response:
                    if response.status_code in (401, 403):
                        raise SecretAccessDeniedError()
                    if response.status_code in (408, 429) or response.status_code >= 500:
                        raise SecretUnavailableError()
                    if not 200 <= response.status_code < 300:
                        raise SecretOperationError("identity-failed")
                    payload = await _read_json(
                        response,
                        _MAX_IAM_RESPONSE_BYTES,
                        error_code="invalid-identity-response",
                    )
            except asyncio.CancelledError:
                raise
            except httpx.TimeoutException:
                raise SecretUnavailableError() from None
            except httpx.HTTPError:
                raise SecretUnavailableError() from None
            if not isinstance(payload, Mapping):
                raise SecretOperationError("invalid-identity-response")
            token = payload.get("access_token")
            expires_in = payload.get("expires_in")
            if (
                not isinstance(token, str)
                or not 1 <= len(token) <= _MAX_ACCESS_TOKEN_LENGTH
                or any(ord(character) < 33 or ord(character) > 126 for character in token)
                or isinstance(expires_in, bool)
                or not isinstance(expires_in, int)
                or not 1 <= expires_in <= _MAX_ACCESS_TOKEN_LIFETIME_SECONDS
            ):
                raise SecretOperationError("invalid-identity-response")
            self._access_token = token
            self._token_expiry = time.monotonic() + expires_in
            return token

    async def resolve(self, reference: SecretReference) -> SecretValue:
        """Resolve a current or explicit IBM arbitrary secret version as bounded UTF-8 bytes.

        Args:
            reference: IBM secret UUID and optional version UUID or ``current``/``previous`` alias.

        Returns:
            The decoded secret payload and immutable version UUID returned by IBM.

        Raises:
            SecretConfigurationError: The IBM resource ID or version identifier is invalid.
            SecretNotFoundError: IBM has no matching secret for an implicit current-version read.
            SecretVersionNotFoundError: IBM has no matching explicitly requested version.
            SecretAccessDeniedError: IBM rejects the configured identity or read permission.
            SecretUnavailableError: The request timed out, was throttled, or IBM is unavailable.
            SecretOperationError: IBM returned an invalid or unsupported response.
        """
        if not isinstance(reference, SecretReference):
            raise TypeError("reference must be a SecretReference.")
        if _RESOURCE_ID.fullmatch(reference.name) is None:
            raise SecretConfigurationError()
        version = reference.version
        if (
            version is not None
            and _RESOURCE_ID.fullmatch(version) is None
            and version not in _VERSION_ALIAS
        ):
            raise SecretConfigurationError()

        version_segment = quote(version or "current", safe="")
        secret_segment = quote(reference.name, safe="")
        url = (
            f"{self.config.service_url.rstrip('/')}/api/v2/secrets/"
            f"{secret_segment}/versions/{version_segment}"
        )
        try:
            async with asyncio.timeout(self.config.request_timeout_seconds):
                async with self._use_client() as client:
                    token = await self._get_access_token(client)
                    async with client.stream(
                        "GET",
                        url,
                        headers={
                            "Accept": "application/json",
                            "Authorization": f"Bearer {token}",
                        },
                        timeout=self.config.request_timeout_seconds,
                    ) as response:
                        if response.status_code in (401, 403):
                            raise SecretAccessDeniedError()
                        if response.status_code == 404:
                            if reference.version is None:
                                raise SecretNotFoundError()
                            raise SecretVersionNotFoundError()
                        if response.status_code == 410:
                            if reference.version is not None:
                                raise SecretVersionNotFoundError()
                            raise SecretNotFoundError()
                        if response.status_code in (408, 429) or response.status_code >= 500:
                            raise SecretUnavailableError()
                        if not 200 <= response.status_code < 300:
                            raise SecretOperationError("provider-rejected-request")
                        payload = await _read_json(response, _MAX_SECRET_RESPONSE_BYTES)
                        return _decode_response(payload)
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            raise SecretUnavailableError() from None
        except httpx.TimeoutException:
            raise SecretUnavailableError() from None
        except httpx.HTTPError:
            raise SecretUnavailableError() from None

    async def refresh(self, reference: SecretReference) -> SecretValue:
        """Perform another provider read, preserving any explicitly requested version."""
        return await self.resolve(reference)

    async def aclose(self) -> None:
        """Stop new reads, drain active calls, clear the IAM token, and close the HTTP client."""
        async with self._close_lock:
            if self._closed:
                return
            async with self._condition:
                self._closing = True
                await self._condition.wait_for(lambda: self._active == 0)
                client = self._client
            try:
                if client is not None:
                    await client.aclose()
            except asyncio.CancelledError:
                raise
            except Exception:
                raise SecretOperationError("client-close-failed") from None
            self._access_token = None
            self._closed = True

    async def __aenter__(self) -> IBMSecretsProvider:
        """Return this provider for ``async with`` lifecycle ownership."""
        if self._closing or self._closed:
            raise SecretProviderClosedError()
        return self

    async def __aexit__(self, *_: object) -> None:
        """Close provider-owned resources when leaving an async context."""
        await self.aclose()


async def _read_json(
    response: _HTTPResponse,
    maximum_bytes: int,
    *,
    error_code: str = "invalid-provider-response",
) -> Any:
    """Decode JSON only after enforcing a strict streamed response-byte limit."""
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except (TypeError, ValueError):
            raise SecretOperationError(error_code) from None
        if not 0 <= declared_length <= maximum_bytes:
            raise SecretOperationError(error_code)
    body = bytearray()
    try:
        async for chunk in response.aiter_bytes():
            if not isinstance(chunk, bytes) or len(body) + len(chunk) > maximum_bytes:
                raise SecretOperationError(error_code)
            body.extend(chunk)
        return json.loads(body)
    except SecretOperationError:
        raise
    except (TypeError, ValueError, UnicodeError):
        raise SecretOperationError(error_code) from None


def _decode_response(payload: Any) -> SecretValue:
    """Validate an already-bounded IBM version response without retaining unrelated fields."""
    try:
        if not isinstance(payload, Mapping):
            raise ValueError
        if (
            payload.get("secret_type") != "arbitrary"
            or payload.get("payload_available") is not True
        ):
            raise SecretOperationError("unsupported-secret-type")
        version = payload.get("id")
        secret_text = payload.get("payload")
        if not isinstance(version, str) or _RESOURCE_ID.fullmatch(version) is None:
            raise ValueError
        if not isinstance(secret_text, str):
            raise ValueError
        secret_bytes = secret_text.encode("utf-8", errors="strict")
        if len(secret_bytes) > MAX_SECRET_BYTES:
            raise ValueError
        return SecretValue(secret_bytes, version)
    except SecretOperationError:
        raise
    except (TypeError, ValueError, UnicodeError):
        raise SecretOperationError("invalid-provider-response") from None


__all__ = ["IBMSecretsProvider"]

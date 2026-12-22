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
"""Validated IBM Cloud Secrets Manager adapter settings."""

from __future__ import annotations

import math
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictInt, StrictStr, model_validator


class IBMSecretsConfig(BaseModel):
    """Service endpoint, credential, and finite request limits for IBM secret reads.

    If ``api_key`` is omitted, ``IBMCLOUD_API_KEY`` is read when the first request begins. The
    secret value is hidden from model representation. ``service_url`` must be the trusted endpoint
    of the IBM Secrets Manager instance to which the IAM token should be sent.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    service_url: StrictStr
    api_key: SecretStr | None = Field(default=None, repr=False)
    iam_url: StrictStr = "https://iam.cloud.ibm.com/identity/token"
    request_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    max_concurrency: StrictInt = Field(default=8, ge=1, le=64)

    @model_validator(mode="after")
    def validate_settings(self) -> IBMSecretsConfig:
        """Reject unsafe endpoints and non-finite timeout values before network work."""
        if not math.isfinite(self.request_timeout_seconds):
            raise ValueError("request_timeout_seconds must be finite.")
        for field_name, value in (("service_url", self.service_url), ("iam_url", self.iam_url)):
            parsed = urlsplit(value)
            allowed_path = "" if field_name == "service_url" else "/identity/token"
            if (
                value != value.strip()
                or any(ord(character) < 32 or ord(character) == 127 for character in value)
                or parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.path not in {allowed_path, f"{allowed_path}/"}
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    f"{field_name} must be an HTTPS endpoint without credentials, "
                    "query, or fragment."
                )
        return self


__all__ = ["IBMSecretsConfig"]

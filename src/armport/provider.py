"""Model-provider boundary.

Providers receive one JSON object and must return one JSON object. This keeps the
pipeline independent of a particular inference server or model SDK.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import threading
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .errors import ModelRequestLimitError, ProviderError
from .io import write_json


class ModelProvider(ABC):
    @abstractmethod
    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        """Return one structured response."""


class CommandProvider(ModelProvider):
    """Invoke a local adapter with request JSON on stdin and response JSON on stdout."""

    def __init__(self, command: str, *, timeout_seconds: int = 600):
        self.arguments = shlex.split(command)
        if not self.arguments:
            raise ProviderError("provider command is empty")
        self.timeout_seconds = timeout_seconds

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            completed = subprocess.run(
                self.arguments,
                input=json.dumps(request, separators=(",", ":")),
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ProviderError(f"provider command failed: {error}") from error
        if completed.returncode != 0:
            detail = completed.stderr.strip()[-2000:]
            raise ProviderError(
                f"provider exited with {completed.returncode}: {detail}"
            )
        return _decode_response(completed.stdout)


class HttpJsonProvider(ModelProvider):
    """POST the native ARMport request contract to an HTTP inference adapter."""

    def __init__(
        self,
        url: str,
        *,
        token_env: str = "ARMPORT_API_KEY",
        timeout_seconds: int = 600,
    ):
        self.url = url
        self.token = os.environ.get(token_env)
        self.timeout_seconds = timeout_seconds

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        operation = urllib.request.Request(
            self.url,
            data=json.dumps(request, separators=(",", ":")).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                operation, timeout=self.timeout_seconds
            ) as response:
                content = response.read().decode("utf-8")
        except (OSError, urllib.error.HTTPError) as error:
            raise ProviderError(f"provider HTTP request failed: {error}") from error
        return _decode_response(content)


class RecordingProvider(ModelProvider):
    """Write requests for inspection; useful before a production model is attached."""

    def __init__(self, directory: Path):
        self.directory = directory
        self.count = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.count += 1
        task = str(request.get("task", "request"))
        write_json(self.directory / f"{self.count:05d}-{task}.json", request)
        raise ProviderError(
            "request recorded but no model response is available; configure "
            "--provider-command or --provider-url"
        )


class BoundedModelProvider(ModelProvider):
    """Bound provider overlap and total requests for one production run."""

    def __init__(
        self,
        provider: ModelProvider,
        *,
        model_jobs: int,
        request_limit: int | None = None,
    ):
        if model_jobs <= 0:
            raise ValueError("model_jobs must be positive")
        if request_limit is not None and request_limit <= 0:
            raise ValueError("model request limit must be positive")
        self.provider = provider
        self.configured_model_jobs = model_jobs
        self.effective_model_jobs = (
            1 if isinstance(provider, RecordingProvider) else model_jobs
        )
        self.request_limit = request_limit
        self._semaphore = threading.BoundedSemaphore(self.effective_model_jobs)
        self._lock = threading.Lock()
        self._request_count = 0
        self._rejected_count = 0
        self._active = 0
        self._peak_active = 0
        self._reported_usage: dict[str, float] = {}
        self._reported_cost: dict[str, float] = {}

    def set_effective_jobs(self, worker_limit: int) -> None:
        """Apply the final function-worker cap before the first request."""

        if worker_limit < 0:
            raise ValueError("model worker limit must be nonnegative")
        with self._lock:
            if self._request_count or self._active:
                raise RuntimeError("model worker limit is already active")
            effective = min(self.configured_model_jobs, worker_limit)
            if isinstance(self.provider, RecordingProvider) and effective:
                effective = 1
            self.effective_model_jobs = effective
            self._semaphore = threading.BoundedSemaphore(max(effective, 1))

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self.effective_model_jobs == 0:
                self._rejected_count += 1
                raise ModelRequestLimitError(
                    "model request rejected because no function worker is available"
                )
            if (
                self.request_limit is not None
                and self._request_count >= self.request_limit
            ):
                self._rejected_count += 1
                raise ModelRequestLimitError(
                    "model request limit exhausted before provider contact"
                )
            self._request_count += 1
        with self._semaphore:
            with self._lock:
                self._active += 1
                self._peak_active = max(self._peak_active, self._active)
            try:
                response = self.provider.invoke(request)
            finally:
                with self._lock:
                    self._active -= 1
            self._record_reported_values(response)
            return response

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "configured_jobs": self.configured_model_jobs,
                "effective_jobs": self.effective_model_jobs,
                "request_count": self._request_count,
                "request_limit": self.request_limit,
                "limit_rejections": self._rejected_count,
                "peak_active": self._peak_active,
                "reported_usage": dict(sorted(self._reported_usage.items())),
                "reported_cost": dict(sorted(self._reported_cost.items())),
            }

    def _record_reported_values(self, response: dict[str, Any]) -> None:
        metadata = response.get("model_metadata", {})
        if not isinstance(metadata, dict):
            return
        with self._lock:
            for source_name, destination in (
                ("usage", self._reported_usage),
                ("cost", self._reported_cost),
            ):
                values = metadata.get(source_name, {})
                if isinstance(values, (int, float)) and not isinstance(values, bool):
                    destination["total"] = destination.get("total", 0.0) + float(values)
                    continue
                if not isinstance(values, dict):
                    continue
                for name, value in values.items():
                    if isinstance(value, (int, float)) and not isinstance(value, bool):
                        destination[str(name)] = destination.get(str(name), 0.0) + float(value)


def _decode_response(content: str) -> dict[str, Any]:
    try:
        value = json.loads(content)
    except json.JSONDecodeError as error:
        excerpt = content.strip()[:500]
        raise ProviderError(f"provider returned invalid JSON: {excerpt}") from error
    if not isinstance(value, dict):
        raise ProviderError("provider response must be a JSON object")
    return value

"""Model-provider boundary.

Providers receive one JSON object and must return one JSON object. This keeps the
pipeline independent of a particular inference server or model SDK.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .errors import ProviderError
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


def _decode_response(content: str) -> dict[str, Any]:
    try:
        value = json.loads(content)
    except json.JSONDecodeError as error:
        excerpt = content.strip()[:500]
        raise ProviderError(f"provider returned invalid JSON: {excerpt}") from error
    if not isinstance(value, dict):
        raise ProviderError("provider response must be a JSON object")
    return value


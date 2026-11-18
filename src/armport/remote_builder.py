"""Bounded SSH commands for the provisioned Android builder."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import BinaryIO

from .errors import InputError

DEFAULT_TIMEOUT_SECONDS = 1800
_ENVIRONMENT_FIELDS = {
    "ARMPORT_WORKER_HOST", "ARMPORT_WORKER_PORT", "ARMPORT_WORKER_SSH_KEY",
}


class RemoteBuilder:
    def __init__(self, host: str, port: int, key: Path | None, *,
                 error_code: str = "SR_REMOTE_BUILDER", connect_timeout: int = 20):
        if (not host or host.startswith("-") or any(value.isspace() for value in host)
                or not 1 <= port <= 65535):
            raise InputError(f"{error_code}: invalid or missing SSH host or port")
        if key is not None and not key.is_file():
            raise InputError(f"{error_code}: SSH key is unavailable: {key}")
        self.error_code = error_code
        options = ["ssh", "-p", str(port), "-o", "BatchMode=yes",
                   "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
                   "-o", f"ConnectTimeout={connect_timeout}"]
        if key is not None:
            options.extend(["-i", str(key)])
        self.command = (*options, host)

    @classmethod
    def from_env(cls, *, host: str | None = None, port: int | None = None,
                 key: Path | None = None, error_code: str = "SR_REMOTE_BUILDER",
                 env_file: Path = Path(".env")) -> RemoteBuilder:
        values: dict[str, str] = {}
        if env_file.is_file():
            for line in env_file.read_text().splitlines():
                name, separator, value = line.strip().partition("=")
                if separator and name in _ENVIRONMENT_FIELDS:
                    values.setdefault(name, value.strip().strip("'\""))

        def setting(name: str, default: str = "") -> str:
            return os.environ.get(name) or values.get(name) or default

        try:
            selected_port = port if port is not None else int(setting("ARMPORT_WORKER_PORT", "2222"))
        except ValueError as failure:
            raise InputError(f"{error_code}: invalid SSH port") from failure
        return cls(host or setting("ARMPORT_WORKER_HOST"), selected_port,
                   key or Path(setting("ARMPORT_WORKER_SSH_KEY",
                                       str(Path.home() / ".ssh" / "id_dropbear"))).expanduser(),
                   error_code=error_code)

    def execute(self, script: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS,
                runner=None, **options) -> subprocess.CompletedProcess:
        try:
            return (runner or subprocess.run)([*self.command, script], timeout=timeout, **options)
        except subprocess.TimeoutExpired as failure:
            raise InputError(f"{self.error_code}: SSH command timed out after {timeout:g}s") from failure
        except OSError as failure:
            raise InputError(f"{self.error_code}: SSH could not start: {failure.strerror}") from failure

    def run(self, script: str, *, stdin: bytes | BinaryIO | None = None,
            timeout: float = DEFAULT_TIMEOUT_SECONDS) -> bytes:
        input_options = {"input": stdin} if isinstance(stdin, bytes) else {
            "stdin": stdin if stdin is not None else subprocess.DEVNULL,
        }
        result = self.execute(script, timeout=timeout, capture_output=True, check=False, **input_options)
        if result.returncode:
            lines = [
                line.strip() for line in result.stderr.decode("utf-8", "replace").splitlines()
                if line.strip() and "dropbear" not in line and "Welcome" not in line
                and not line.strip().startswith("See /workspace/")
            ]
            detail = next((line for line in lines if "error:" in line),
                          lines[0] if lines else "remote command failed")
            raise InputError(f"{self.error_code}: {detail[:240]}")
        return result.stdout

"""Bounded SSH commands for the provisioned Android builder."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from typing import BinaryIO

from .errors import InputError
from .io import env_setting, required_setting

DEFAULT_TIMEOUT_SECONDS = 1800

# Builder scripts read these variables; the values come from .env.
_ANDROID_TOOL_SETTINGS = (("ANDROID_NDK_ROOT", "ARMPORT_WORKER_NDK_ROOT"),
                          ("ANDROID_SDK_ROOT", "ARMPORT_WORKER_SDK_ROOT"),
                          ("ANDROID_DEBUG_KEYSTORE", "ARMPORT_WORKER_KEYSTORE"))


def android_tool_env(env_file: Path = Path(".env")) -> str:
    """Shell assignments, ending in a space, for the configured builder toolchain."""

    return "".join(f"{variable}={shlex.quote(value)} " for variable, name in _ANDROID_TOOL_SETTINGS
                   if (value := env_setting(name, env_file)))


def builder_work_dir(name: str, env_file: Path = Path(".env"), prefix: str = "ARMPORT_WORKER") -> str:
    """``name`` inside the builder's scratch directory, ``<prefix>_WORK_DIR``."""

    return f"{required_setting(f'{prefix}_WORK_DIR', env_file).rstrip('/')}/{name}"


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
                 env_file: Path = Path(".env"), prefix: str = "ARMPORT_WORKER") -> RemoteBuilder:
        """Fill unset arguments from ``<prefix>_HOST``/``_PORT``/``_SSH_KEY``.

        Without a configured key, ssh uses its default identities.
        """

        def setting(name: str) -> str:
            return env_setting(f"{prefix}_{name}", env_file) or ""

        try:
            selected_port = port if port is not None else int(setting("PORT") or "2222")
        except ValueError as failure:
            raise InputError(f"{error_code}: invalid SSH port") from failure
        configured_key = setting("SSH_KEY")
        return cls(host or setting("HOST"), selected_port,
                   key or (Path(configured_key).expanduser() if configured_key else None),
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
            # Login banners precede the command's own output, so without an
            # explicit "error:" line the last line is the diagnostic.
            lines = [line.strip() for line in result.stderr.decode("utf-8", "replace").splitlines()
                     if line.strip()]
            detail = next((line for line in lines if "error:" in line),
                          lines[-1] if lines else "remote command failed")
            raise InputError(f"{self.error_code}: {detail[:240]}")
        return result.stdout

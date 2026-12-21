"""Machine-local test inputs from ARMPORT_* settings (environment, then .env)."""

from __future__ import annotations

from pathlib import Path

from armport.io import env_setting

ROOT = Path(__file__).resolve().parents[1]


def configured_path(name: str) -> Path | None:
    """The configured path, or ``None`` so tests can skip when it is unset."""

    value = env_setting(name, ROOT / ".env")
    return Path(value).expanduser() if value else None


MOD_CPP_DIR = configured_path("ARMPORT_MOD_CPP_DIR")
MOD_SDK_DIR = configured_path("ARMPORT_MOD_SDK_DIR")
MOD_THREAD_STATE_FIXTURE = configured_path("ARMPORT_MOD_THREAD_STATE_FIXTURE")
GAME_LIB_DIR = configured_path("ARMPORT_GAME_LIB_DIR")


def available(*paths: Path | None) -> bool:
    return all(path is not None and path.exists() for path in paths)

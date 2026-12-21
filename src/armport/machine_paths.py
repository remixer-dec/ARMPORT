"""Machine-local paths from the environment or ``.env`` (see .env.example).

Each accessor resolves when called, so an unset path fails only the command
that needs it. Local paths must sit under ARMPORT_MOUNT_ROOT when stages run
in the docker/ containers, which mount only that tree.
"""

from __future__ import annotations

from pathlib import Path

from .io import env_setting, required_setting


def _local(name: str) -> Path:
    return Path(required_setting(name)).expanduser()


def _remote(name: str) -> str:
    return required_setting(name).rstrip("/")


def mod_frontend_dir() -> Path:
    """Mod frontend project checkout, for tools that read the whole project."""

    return _local("ARMPORT_MOD_FRONTEND_DIR")


def mod_cpp_dir() -> Path:
    return _local("ARMPORT_MOD_CPP_DIR")


def mod_sdk_dir() -> Path:
    return _local("ARMPORT_MOD_SDK_DIR")


def mod_thread_state_fixture() -> Path:
    return _local("ARMPORT_MOD_THREAD_STATE_FIXTURE")


def worker_ndk_root() -> str:
    return _remote("ARMPORT_WORKER_NDK_ROOT")


def worker_toolchain_bin() -> str:
    """The builder's NDK LLVM ``bin/`` directory, with a trailing slash."""

    return worker_ndk_root() + "/toolchains/llvm/prebuilt/linux-aarch64/bin/"


def worker_sdk_root() -> str:
    return (env_setting("ARMPORT_WORKER_SDK_ROOT") or "/opt/android-sdk").rstrip("/")


def worker_apk_dir() -> str:
    """Builder directory that receives finished APKs for installation."""

    return _remote("ARMPORT_WORKER_APK_DIR")


def worker_frontend_dir() -> str:
    """Mod frontend project checkout on the builder."""

    return _remote("ARMPORT_WORKER_FRONTEND_DIR")


def worker_mod_inputs_dir() -> str:
    """Published native inputs (``jniLibs/``) of the builder's frontend."""

    return _remote("ARMPORT_WORKER_MOD_INPUTS_DIR")


def worker_variant_dir() -> str:
    """Builder directory shared by the mod build tools."""

    return _remote("ARMPORT_WORKER_VARIANT_DIR")

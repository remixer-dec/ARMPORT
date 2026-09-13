from __future__ import annotations

from pathlib import Path

from armport.mproj_bindings import MprojBindingProfile
from armport.mproj_bridge import MprojCache, MprojFragment, MprojFuture


def _cache() -> MprojCache:
    fragments = (
        MprojFragment(0x1000, 0, 1, 0, 0, code=b"\x00" * 4),
        MprojFragment(0x1001, 1, 1, 1, 0, code=b"\x01" * 4),
    )
    return MprojCache(
        path=Path("fixture.cache"),
        sha256="a" * 64,
        size=8,
        signature_version=3,
        source_inode=0,
        source_device=0,
        source_mtime_seconds=0,
        source_mtime_nanoseconds=0,
        source_size=0,
        source_mapping_base=0,
        source_mapping_size=0,
        recorded_source_path="fixture",
        fragment_hash_slots=(0, 1),
        fragments=fragments,
        futures=(MprojFuture(0x2000, 0, 2),),
        binding_profiles=(
            MprojBindingProfile(b"\x00" * 48),
            MprojBindingProfile(b"\x01" * 48),
        ),
        metadata_size=0,
        code_offset=0,
        code_size=8,
        code_image_size=12,
        code=b"\x00" * 8,
        code_image=b"\x00" * 12,
        source_signature_kind="filesystem_identity",
        source_signature_offset=0,
        source_signature_size=0,
        source_crc32=None,
        source_build_id="",
        producer_build_id="b" * 40,
    )

"""Which ARMv7 libraries of an APK hold the game's code."""

from __future__ import annotations

import zipfile
from pathlib import Path

ABI = "armeabi-v7a"
ABI_DIRECTORY = f"lib/{ABI}/"
# A packaged library this many times smaller than its namesake only loads it.
_LOADER_RATIO = 4


def armv7_library_entries(archive: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    """Library name to archive entry, in name order.

    Some APKs package small loader stubs in ``lib/armeabi-v7a`` and keep the
    real libraries in another ``armeabi-v7a`` directory, such as
    ``assets/libs/armeabi-v7a``; the real one is returned for those.
    """

    packaged: dict[str, zipfile.ZipInfo] = {}
    elsewhere: dict[str, zipfile.ZipInfo] = {}
    for item in archive.infolist():
        directory, _, name = item.filename.rpartition("/")
        if not name.endswith(".so"):
            continue
        if directory + "/" == ABI_DIRECTORY:
            packaged[name] = item
        elif directory.rpartition("/")[2] == ABI:
            if name not in elsewhere or item.file_size > elsewhere[name].file_size:
                elsewhere[name] = item
    result = {**elsewhere, **packaged}
    for name in packaged.keys() & elsewhere.keys():
        if elsewhere[name].file_size >= _LOADER_RATIO * packaged[name].file_size:
            result[name] = elsewhere[name]
    return dict(sorted(result.items()))


def armv7_library(apk: Path, name: str) -> bytes | None:
    """The game's own copy of one library, or None."""

    with zipfile.ZipFile(apk) as archive:
        entry = armv7_library_entries(archive).get(name)
        return archive.read(entry) if entry else None

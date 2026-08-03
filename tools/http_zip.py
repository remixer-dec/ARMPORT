#!/usr/bin/env python3
"""List or extract selected members from a remote ZIP using HTTP ranges."""

from __future__ import annotations

import argparse
import io
import os
import re
import urllib.request
import zipfile
from pathlib import Path


class HttpRangeFile(io.RawIOBase):
    def __init__(self, url: str, *, timeout: int = 120) -> None:
        self.url = url
        self.timeout = timeout
        request = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            self.length = int(response.headers["Content-Length"])
        self.position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_CUR:
            offset += self.position
        elif whence == os.SEEK_END:
            offset += self.length
        if offset < 0:
            raise ValueError("negative seek position")
        self.position = min(offset, self.length)
        return self.position

    def read(self, size: int = -1) -> bytes:
        if self.position >= self.length:
            return b""
        if size < 0:
            end = self.length - 1
        else:
            end = min(self.position + size, self.length) - 1
        request = urllib.request.Request(
            self.url,
            headers={"Range": f"bytes={self.position}-{end}"},
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            if response.status != 206:
                raise OSError("server ignored the HTTP range request")
            expected = end - self.position + 1
            data = response.read(expected + 1)
        if len(data) != expected:
            raise OSError("server returned an invalid HTTP range")
        self.position += len(data)
        return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--list", metavar="REGEX")
    parser.add_argument(
        "--extract",
        action="append",
        default=[],
        metavar="MEMBER=OUTPUT",
    )
    parser.add_argument("--max-member-mib", type=int, default=512)
    parser.add_argument(
        "--sparse",
        action="store_true",
        help="seek over all-zero chunks while extracting large disk images",
    )
    arguments = parser.parse_args()

    with zipfile.ZipFile(HttpRangeFile(arguments.url)) as archive:
        if arguments.list is not None:
            pattern = re.compile(arguments.list)
            for info in archive.infolist():
                if pattern.search(info.filename):
                    print(f"{info.file_size}\t{info.filename}")
        for specification in arguments.extract:
            member, separator, output = specification.partition("=")
            if not separator or not member or not output:
                parser.error("--extract must be MEMBER=OUTPUT")
            info = archive.getinfo(member)
            if info.file_size > arguments.max_member_mib * 1024 * 1024:
                raise SystemExit(f"{member} exceeds the member size limit")
            destination = Path(output)
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(f".{destination.name}.partial")
            try:
                with archive.open(info) as source, temporary.open("wb") as sink:
                    _copy_member(
                        source,
                        sink,
                        size=info.file_size,
                        sparse=arguments.sparse,
                    )
                os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
    return 0


def _copy_member(
    source: zipfile.ZipExtFile,
    sink: io.BufferedWriter,
    *,
    size: int,
    sparse: bool,
) -> None:
    while chunk := source.read(1024 * 1024):
        if sparse and not chunk.strip(b"\0"):
            sink.seek(len(chunk), os.SEEK_CUR)
        else:
            sink.write(chunk)
    sink.truncate(size)


if __name__ == "__main__":
    raise SystemExit(main())

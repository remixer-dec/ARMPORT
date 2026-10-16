#!/usr/bin/env python3
"""Save a bounded device artifact as binary through ADB MCP, with compact output.

Base64 exists only in protocol memory; it is never printed or stored as text.
No container ADB process is used. The configured MCP URL is read from Codex.
"""
import argparse
import base64
import json
from pathlib import Path
import shlex
import tomllib
from urllib.request import Request, urlopen


class AdbMcp:
    def __init__(self, config):
        settings = tomllib.loads(Path(config).read_text())["mcp_servers"]["adb"]
        self.url = settings["url"]
        self.headers = settings.get("http_headers", {})
        self.session = None
        self.serial = 0
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                     "clientInfo": {"name": "armport-artifact-pull", "version": "1"}})
        self.request("notifications/initialized", None, notification=True)

    def request(self, method, params, notification=False):
        self.serial += 1
        value = {"jsonrpc": "2.0", "method": method}
        if not notification: value["id"] = self.serial
        if params is not None: value["params"] = params
        headers = {**self.headers, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self.session: headers["Mcp-Session-Id"] = self.session
        with urlopen(Request(self.url, data=json.dumps(value).encode(), headers=headers), timeout=45) as response:
            self.session = response.headers.get("Mcp-Session-Id", self.session)
            raw = response.read(24 * 1024 * 1024 + 1)
            kind = response.headers.get("Content-Type", "")
        if notification: return None
        if len(raw) > 24 * 1024 * 1024: raise ValueError("MCP artifact response exceeds budget")
        if "text/event-stream" in kind:
            messages = [json.loads(line[6:]) for line in raw.decode().splitlines() if line.startswith("data: ")]
            value = next((m for m in messages if m.get("id") == self.serial), None)
        else:
            value = json.loads(raw)
        if not value or "error" in value: raise ValueError("MCP artifact operation failed")
        result = value["result"]
        if result.get("isError"): raise ValueError("ADB MCP reported an artifact error")
        return result

    def pull(self, remote):
        path = shlex.quote(remote)
        command = (f"test -f {path} && test \"$(stat -c %s {path})\" -le 16777216 "
                   f"&& base64 {path}")
        result = self.request("tools/call", {"name": "execute_adb_shell_command", "arguments": {"command": command}})
        encoded = "".join(c["text"] for c in result.get("content", []) if c.get("type") == "text")
        data = base64.b64decode("".join(encoded.split()), validate=True)
        if len(data) > 16 * 1024 * 1024: raise ValueError("Decoded artifact exceeds budget")
        return data

    def shell(self, command):
        result = self.request("tools/call", {"name": "execute_adb_shell_command",
                                           "arguments": {"command": command}})
        return "".join(c["text"] for c in result.get("content", []) if c.get("type") == "text")

    def pull_chunk(self, remote, offset, length=1024 * 1024):
        """Read exactly the requested append-only prefix without a text artifact."""
        if type(offset) is not int or type(length) is not int or offset < 0 or not 0 < length <= 1024 * 1024:
            raise ValueError("Invalid MCP binary chunk range")
        path = shlex.quote(remote)
        encoded = self.shell(f'test -f {path} && test "$(stat -c %s {path})" -ge {offset + length} '
                             f'&& dd if={path} bs=65536 skip={offset} count={length} iflag=skip_bytes,count_bytes 2>/dev/null | base64')
        data = base64.b64decode("".join(encoded.split()), validate=True)
        if len(data) != length:
            raise ValueError("MCP binary chunk is incomplete")
        return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=Path("/root/.codex_2/config.toml"))
    p.add_argument("--remote", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if args.output.exists(): p.error("artifact output already exists")
    data = AdbMcp(args.config).pull(args.remote)
    if args.output.suffix.lower() == ".png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Device screenshot is not a complete PNG input")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as stream: stream.write(data)
    print(f"adb_mcp_artifact=SAVED bytes={len(data)} file={args.output.name}")


if __name__ == "__main__":
    main()

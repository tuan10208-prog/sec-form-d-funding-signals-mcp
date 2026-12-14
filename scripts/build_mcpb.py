#!/usr/bin/env python3
"""Deterministic allowlist .mcpb bundle builder for sec-form-d-funding-signals-mcp."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import tomllib
from typing import Any
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXED_TIMESTAMP: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
DEFAULT_OUTPUT_REL = Path("dist") / "sec-form-d-funding-signals-mcp.mcpb"
ALLOWLIST_FILES: tuple[str, ...] = (
    "LICENSE",
    "README.md",
    "pyproject.toml",
    "assets/icon.png",
)
TEXT_EXTENSIONS: frozenset[str] = frozenset({".py", ".toml", ".md", ".txt", ".json"})
DISPLAY_NAME = "SEC EDGAR Form D Startup Funding Leads & Signals MCP"


def _read_normalized_bytes(path: Path, *, is_text: bool) -> bytes:
    raw = path.read_bytes()
    if is_text:
        return raw.replace(b"\r\n", b"\n")
    return raw


def build_mcpb_manifest(root: Path) -> dict[str, Any]:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject.get("project") or {}
    version = str(project["version"])
    name = str(project["name"])
    description = str(project.get("description") or "")

    actor_path = root / ".actor" / "actor.json"
    display_name = DISPLAY_NAME
    if actor_path.is_file():
        actor_cfg = json.loads(actor_path.read_text(encoding="utf-8"))
        display_name = str(actor_cfg.get("title") or DISPLAY_NAME)

    from src.mcp_server import MCP_TOOLS

    return {
        "manifest_version": "0.4",
        "name": name,
        "display_name": display_name,
        "version": version,
        "description": description,
        "author": {
            "name": "AURELIA Labs",
            "url": "https://apify.com/aurelia-labs/sec-form-d-funding-signals-mcp",
        },
        "repository": {
            "type": "git",
            "url": "https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp",
        },
        "homepage": "https://apify.com/aurelia-labs/sec-form-d-funding-signals-mcp",
        "documentation": "https://github.com/tuan10208-prog/sec-form-d-funding-signals-mcp#readme",
        "icon": "assets/icon.png",
        "icons": [
            {
                "src": "assets/icon.png",
                "size": "512x512",
            }
        ],
        "license": "MIT",
        "keywords": list(project.get("keywords") or []),
        "server": {
            "type": "uv",
            "entry_point": "src/mcp_server.py",
            "mcp_config": {
                "command": "uv",
                "args": [
                    "run",
                    "--directory",
                    "${__dirname}",
                    "python",
                    "-m",
                    "src.mcp_server",
                ],
            },
        },
        "tools": [
            {
                "name": str(t["name"]),
                "description": str(t.get("description") or ""),
            }
            for t in MCP_TOOLS
        ],
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {
                "python": str(project.get("requires-python") or ">=3.10"),
            },
        },
    }


def collect_mcpb_entries(root: Path) -> list[tuple[str, bytes]]:
    entries: list[tuple[str, bytes]] = []

    for rel in ALLOWLIST_FILES:
        file_path = root / rel
        if not file_path.is_file():
            raise FileNotFoundError(f"Required allowlist file missing for .mcpb build: {rel}")
        is_text = file_path.name == "LICENSE" or file_path.suffix.lower() in TEXT_EXTENSIONS
        entries.append((rel, _read_normalized_bytes(file_path, is_text=is_text)))

    src_dir = root / "src"
    if not src_dir.is_dir():
        raise FileNotFoundError("Required directory missing for .mcpb build: src/")
    src_py = [p for p in sorted(src_dir.glob("*.py")) if p.is_file()]
    if not src_py:
        raise FileNotFoundError("No Python modules found under src/")
    for py_file in src_py:
        entries.append((py_file.relative_to(root).as_posix(), _read_normalized_bytes(py_file, is_text=True)))

    manifest = build_mcpb_manifest(root)
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    entries.append(("manifest.json", manifest_bytes))

    entries.sort(key=lambda item: item[0])
    return entries


def build_mcpb_bytes(root: Path) -> tuple[bytes, list[str], str]:
    entries = collect_mcpb_entries(root)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, content in entries:
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=FIXED_TIMESTAMP)
            zinfo.create_system = 3
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, content)
    archive_bytes = buf.getvalue()
    sha256 = hashlib.sha256(archive_bytes).hexdigest()
    return archive_bytes, [name for name, _ in entries], sha256


def build_mcpb_file(root: Path, output_path: Path | None = None) -> dict[str, Any]:
    root = root.resolve()
    out_path = (output_path if output_path is not None else root / DEFAULT_OUTPUT_REL).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    archive_bytes, files, sha256 = build_mcpb_bytes(root)
    out_path.write_bytes(archive_bytes)
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = str((pyproject.get("project") or {}).get("version") or "")
    return {
        "ok": True,
        "output_path": str(out_path),
        "version": version,
        "sha256": sha256,
        "size_bytes": len(archive_bytes),
        "files": files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic .mcpb bundle using an explicit allowlist.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)

    out_path = Path(args.output) if args.output else None
    result = build_mcpb_file(Path(args.root), output_path=out_path)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

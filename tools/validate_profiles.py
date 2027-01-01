#!/usr/bin/env python3
"""Validate platform/profiles.toml before any multi-platform build."""

from __future__ import annotations

import sys
import tomllib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE_FILE = ROOT / "platform" / "profiles.toml"

PLATFORMS = {"windows", "linux", "macos", "harmonyos"}
ARCHES = {"x86", "x64", "arm64"}
STATUSES = {"ready", "shell", "planned", "blocked"}
RENDER_ENGINES = {
    "impeller-d3d12",
    "impeller-vulkan",
    "impeller-metal",
    "d3d12",
    "vulkan",
    "metal",
    "arkui",
    "gdi",
}
FALLBACKS = {"none", "d3d11", "opengl"}


def fail(message: str) -> None:
    raise SystemExit(f"platform profiles invalid: {message}")


def main() -> int:
    if not PROFILE_FILE.is_file():
        fail(f"missing {PROFILE_FILE}")

    data = tomllib.loads(PROFILE_FILE.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        fail("schema must be 1")

    installer = data.get("windows_installer", {})
    if installer.get("default_renderer") != "d3d12":
        fail("windows_installer.default_renderer must be d3d12")
    if installer.get("fallback_renderer") != "d3d11":
        fail("windows_installer.fallback_renderer must be d3d11")

    profiles = data.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        fail("at least one [[profiles]] entry is required")

    seen: set[str] = set()
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)

    for index, profile in enumerate(profiles, start=1):
        prefix = f"profiles[{index}]"
        required = {
            "id",
            "platform",
            "arch",
            "languages",
            "app_framework",
            "ui_framework",
            "render_engine",
            "render_fallback",
            "status",
            "default",
        }
        missing = required - profile.keys()
        if missing:
            fail(f"{prefix} missing {sorted(missing)}")

        profile_id = profile["id"]
        if not isinstance(profile_id, str) or not profile_id:
            fail(f"{prefix}.id must be a non-empty string")
        if profile_id in seen:
            fail(f"duplicate profile id: {profile_id}")
        seen.add(profile_id)

        platform = profile["platform"]
        arch = profile["arch"]
        if platform not in PLATFORMS:
            fail(f"{profile_id}: unsupported platform {platform!r}")
        if arch not in ARCHES:
            fail(f"{profile_id}: unsupported arch {arch!r}")
        if profile["status"] not in STATUSES:
            fail(f"{profile_id}: unsupported status {profile['status']!r}")
        if profile["render_engine"] not in RENDER_ENGINES:
            fail(f"{profile_id}: unsupported render_engine")
        if profile["render_fallback"] not in FALLBACKS:
            fail(f"{profile_id}: unsupported render_fallback")
        if not isinstance(profile["default"], bool):
            fail(f"{profile_id}: default must be boolean")
        if not isinstance(profile["languages"], list) or not profile["languages"]:
            fail(f"{profile_id}: languages must be a non-empty list")
        if platform == "harmonyos":
            if profile.get("native_bridge") != "qw_ohos_invoke":
                fail(f"{profile_id}: harmonyos profile must pin native_bridge=qw_ohos_invoke")
            if profile.get("bridge_version") != "ohos-json-v2":
                fail(f"{profile_id}: harmonyos profile must pin bridge_version=ohos-json-v2")
            header = ROOT / "shells" / "harmonyos-pc" / "napi" / "qw_ohos_bridge.h"
            if not header.is_file():
                fail(f"{profile_id}: missing {header}")
            text = header.read_text(encoding="utf-8")
            if "qw_ohos_invoke" not in text or "ohos-json-v2" not in text:
                fail(f"{profile_id}: HarmonyOS bridge header does not match contract")
            for rel in (
                "shells/harmonyos-pc/napi/qw_ohos_module.cpp",
                "shells/harmonyos-pc/entry/src/main/module.json5",
                "shells/harmonyos-pc/scripts/build_hap.sh",
            ):
                if not (ROOT / rel).is_file():
                    fail(f"{profile_id}: missing HarmonyOS shell file {rel}")

        grouped[(platform, arch)].append(profile)

    for (platform, arch), group in sorted(grouped.items()):
        defaults = [item["id"] for item in group if item["default"]]
        if len(defaults) != 1:
            fail(f"{platform}/{arch} must have exactly one default, got {defaults}")

    ready = sum(item["status"] == "ready" for item in profiles)
    shell = sum(item["status"] == "shell" for item in profiles)
    print(
        f"platform profiles ok: {len(profiles)} profiles, "
        f"{ready} ready, {shell} shell, {len(grouped)} platform/arch groups"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

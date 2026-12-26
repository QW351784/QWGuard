#!/usr/bin/env python3
"""并行跑 QWGuard 本地静态检查，缩短提交前等待时间。

默认同时执行：
- i18n 词条/动态模板校验
- 平台配置校验
- NativeI18n Dart 回归
- Rust 后端 cargo check --lib
可选 --full 追加设置页 AI 搜索多语言回归（缺 package_config 时先 flutter pub get）。
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLUTTER_BIN = Path("/home/user/flutter/bin")
CARGO_BIN = Path.home() / ".cargo" / "bin"


def tool(name: str) -> str:
    local = FLUTTER_BIN / name if name in ("dart", "flutter") else CARGO_BIN / name if name == "cargo" else None
    if local and local.is_file():
        return str(local)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"找不到可执行文件：{name}")


def run_step(name: str, argv: list[str], cwd: Path = ROOT, timeout: int = 900):
    started = time.time()
    env = os.environ.copy()
    paths = [str(FLUTTER_BIN), str(CARGO_BIN)]
    if env.get("PATH"):
        paths.append(env["PATH"])
    env["PATH"] = os.pathsep.join(paths)
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
        )
        return name, proc.returncode, time.time() - started, proc.stdout
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return name, 124, time.time() - started, out + f"\nTIMEOUT after {timeout}s"
    except Exception as exc:
        return name, 1, time.time() - started, f"{type(exc).__name__}: {exc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="并行执行 QWGuard 本地静态检查")
    parser.add_argument("--full", action="store_true", help="追加 AI 搜索多语言回归")
    parser.add_argument("--jobs", type=int, default=4, help="最大并发数")
    args = parser.parse_args()

    steps: list[tuple[str, list[str], Path]] = [
        ("i18n 词表", ["python3", "tools/check_i18n.py"], ROOT),
        ("平台配置", ["python3", "tools/validate_profiles.py"], ROOT),
        ("NativeI18n", [tool("dart"), "run", "tools/test_native_i18n.dart"], ROOT),
        ("Treemap 布局", [tool("dart"), "app/tool/test_treemap.dart"], ROOT),
        ("Rust cargo check", [tool("cargo"), "check", "--lib", "--locked"], ROOT / "native"),
    ]
    if args.full:
        pkg = ROOT / "app" / ".dart_tool" / "package_config.json"
        if not pkg.is_file():
            rc = subprocess.run([tool("flutter"), "pub", "get"], cwd=ROOT / "app").returncode
            if rc != 0:
                print("ERROR: flutter pub get 失败，无法运行 AI 搜索回归")
                return rc
        steps.append(
            (
                "AI 搜索回归",
                [tool("dart"), "--packages=app/.dart_tool/package_config.json", "app/tool/test_ai_search.dart"],
                ROOT,
            )
        )

    started = time.time()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(args.jobs, len(steps)))) as pool:
        futures = [pool.submit(run_step, name, argv, cwd) for name, argv, cwd in steps]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            name, rc, elapsed, _ = result
            print(f"[{'PASS' if rc == 0 else 'FAIL'}] {name} ({elapsed:.1f}s)", flush=True)

    failed = [r for r in results if r[1] != 0]
    if failed:
        for name, rc, elapsed, out in failed:
            print(f"\n===== {name} (exit {rc}) =====")
            print(out.rstrip()[-4000:])
        print(f"\nFAILED {len(failed)}/{len(results)}，总耗时 {time.time()-started:.1f}s")
        return 1
    print(f"\nOK {len(results)} 项全过，总耗时 {time.time()-started:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
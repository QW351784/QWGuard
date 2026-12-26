#!/usr/bin/env python3
"""GitHub Actions artifact 多线程分段续传下载器。

用途：绕过单连接超时/断流，快速拉取 CI 安装包产物。
- 通过 GitHub API 解析 artifact，自动获取带签名的下载地址；
- 支持 Range 的产物按固定分块并发下载，每个分块独立落盘，可断点续传；
- 自动重试 5xx/超时/断流，签名过期或 403 时重新解析下载地址；
- 下载完成后拼装并校验 zip 完整性，同时输出大小与 SHA-256。

示例：
  python3 tools/fetch_artifact.py --repo QW351784/QWGuard \
    --run-id 51837536120 \
    --artifact-name qwguard-windows-x64-task4-installer \
    --out deliver/task4.zip --threads 16
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

API = "https://api.github.com"
UA = "qwguard-artifact-fetch/1.0"
DEFAULT_CHUNK = 4 * 1024 * 1024


def read_token(explicit: str | None) -> str:
    if explicit:
        return explicit.strip()
    for key in ("GH_TOKEN", "GITHUB_TOKEN"):
        value = os.environ.get(key)
        if value and value.strip():
            return value.strip()
    token_file = Path.home() / ".config" / "qwguard" / "github_token"
    if token_file.is_file():
        return token_file.read_text(encoding="utf-8").strip()
    raise SystemExit("没有 GitHub token：请设置 GH_TOKEN，或写入 ~/.config/qwguard/github_token")


def api_json(url: str, token: str):
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": UA,
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def find_artifact(repo: str, run_id: str, name: str, token: str) -> dict:
    page = 1
    matches: list[dict] = []
    while page <= 10:
        data = api_json(
            f"{API}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}",
            token,
        )
        artifacts = data.get("artifacts", [])
        matches.extend(a for a in artifacts if a.get("name") == name)
        if len(artifacts) < 100:
            break
        page += 1
    if not matches:
        raise SystemExit(f"run {run_id} 中找不到 artifact：{name}")
    artifact = matches[-1]  # 同名时取最新创建的一项
    if artifact.get("expired"):
        raise SystemExit(f"artifact 已过期：{name} (id={artifact.get('id')})")
    return artifact


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def signed_url(archive_url: str, token: str) -> tuple[str, int, bool]:
    """返回 (签名下载地址, 总字节数, 是否支持 Range)。

    先带 Authorization 请求 API 拿 302 Location，再去掉 Authorization 请求签名地址，
    避免 urllib 把 GitHub Bearer token 转发到 Azure Blob 导致 401。
    """
    req = urllib.request.Request(
        archive_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": UA,
            "Range": "bytes=0-0",
        },
    )
    opener = urllib.request.build_opener(NoRedirect)
    try:
        resp = opener.open(req, timeout=120)
        location = None
    except urllib.error.HTTPError as exc:
        if exc.code not in (301, 302, 303, 307, 308):
            raise
        location = exc.headers.get("Location")
        resp = None
    if location:
        blob_req = urllib.request.Request(
            location, headers={"Range": "bytes=0-0", "User-Agent": UA}
        )
        with urllib.request.urlopen(blob_req, timeout=120) as blob_resp:
            final_url = blob_resp.geturl()
            content_range = blob_resp.headers.get("Content-Range", "")
            match = re.match(r"bytes\s+\d+-\d+/(\d+)", content_range)
            if blob_resp.status == 206 and match:
                return final_url, int(match.group(1)), True
            length = blob_resp.headers.get("Content-Length")
            if not length:
                raise RuntimeError("下载响应缺少 Content-Length")
            return final_url, int(length), False
    if resp is None:
        raise RuntimeError("GitHub artifact API 未返回下载地址")
    with resp:
        final_url = resp.geturl()
        content_range = resp.headers.get("Content-Range", "")
        match = re.match(r"bytes\s+\d+-\d+/(\d+)", content_range)
        if resp.status == 206 and match:
            return final_url, int(match.group(1)), True
        length = resp.headers.get("Content-Length")
        if not length:
            raise RuntimeError("下载响应缺少 Content-Length")
        return final_url, int(length), False


class SignedURL:
    def __init__(self, archive_url: str, token: str):
        self.archive_url = archive_url
        self.token = token
        self._lock = threading.Lock()
        self._url, self.total, self.range_ok = signed_url(archive_url, token)

    def get(self) -> str:
        with self._lock:
            return self._url

    def refresh(self, old_url: str) -> str:
        with self._lock:
            if self._url != old_url:
                return self._url
            self._url, _, _ = signed_url(self.archive_url, self.token)
            return self._url


def fetch_range(url: str, start: int, end: int, dest: Path, signed: SignedURL) -> int:
    expected = end - start + 1
    if dest.is_file() and dest.stat().st_size == expected:
        return 0
    tmp = dest.with_suffix(".tmp")
    last_err: Exception | None = None
    for attempt in range(1, 8):
        current = signed.get()
        req = urllib.request.Request(
            current,
            headers={"Range": f"bytes={start}-{end}", "User-Agent": UA},
        )
        try:
            written = 0
            with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as fh:
                if resp.status != 206:
                    raise RuntimeError(f"分段请求返回 HTTP {resp.status}，拒绝整包回退")
                while True:
                    block = resp.read(256 * 1024)
                    if not block:
                        break
                    fh.write(block)
                    written += len(block)
            if written != expected:
                raise RuntimeError(f"分段长度不符：期望 {expected}，实际 {written}")
            os.replace(tmp, dest)
            return expected
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code in (401, 403):
                signed.refresh(current)
            elif exc.code < 500 and exc.code != 429:
                raise
        except Exception as exc:  # 超时、断流、长度不符都重试
            last_err = exc
        time.sleep(min(2 ** attempt, 15))
    raise RuntimeError(f"分段 {start}-{end} 下载失败：{last_err}")


def download_single(url: str, archive_url: str, dest: Path, signed: SignedURL) -> int:
    tmp = dest.with_suffix(".tmp")
    last_err: Exception | None = None
    for attempt in range(1, 8):
        current = signed.get()
        req = urllib.request.Request(current, headers={"User-Agent": UA})
        try:
            done = 0
            with urllib.request.urlopen(req, timeout=300) as resp, tmp.open("wb") as fh:
                while True:
                    block = resp.read(1024 * 1024)
                    if not block:
                        break
                    fh.write(block)
                    done += len(block)
            if done != signed.total:
                raise RuntimeError(f"长度不符：期望 {signed.total}，实际 {done}")
            os.replace(tmp, dest)
            return done
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code in (401, 403):
                signed.refresh(current)
            elif exc.code < 500 and exc.code != 429:
                raise
        except Exception as exc:
            last_err = exc
        time.sleep(min(2 ** attempt, 15))
    raise RuntimeError(f"单线程下载失败：{last_err}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="GitHub Actions artifact 多线程分段续传下载")
    parser.add_argument("--repo", required=True, help="owner/repo")
    parser.add_argument("--run-id", required=True, help="Actions run id")
    parser.add_argument("--artifact-name", required=True, help="artifact 名称")
    parser.add_argument("--out", required=True, help="输出 zip 路径")
    parser.add_argument("--threads", type=int, default=16, help="并发分段数（默认 16）")
    parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK, help="分段大小字节（默认 4MiB）")
    parser.add_argument("--no-verify-zip", action="store_true", help="跳过 zip 完整性校验")
    parser.add_argument("--fresh", action="store_true", help="删除已有分块后重新下载")
    args = parser.parse_args()

    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    token = read_token(None)
    artifact = find_artifact(args.repo, args.run_id, args.artifact_name, token)
    archive_url = artifact["archive_download_url"]
    signed = SignedURL(archive_url, token)
    total = signed.total
    print(f"artifact={artifact['name']} id={artifact['id']} bytes={total:,} range={signed.range_ok}", flush=True)

    if out.is_file() and out.stat().st_size > 0:
        print(f"已存在输出文件，跳过下载：{out} ({out.stat().st_size:,} bytes)", flush=True)
        return 0

    parts_dir = out.parent / f".{out.name}.parts"
    manifest = parts_dir / "manifest.json"
    if args.fresh and parts_dir.exists():
        shutil.rmtree(parts_dir)
    parts_dir.mkdir(parents=True, exist_ok=True)
    expected_meta = {"total": total, "artifact_id": artifact["id"]}
    old_meta = None
    if manifest.is_file():
        try:
            old_meta = json.loads(manifest.read_text(encoding="utf-8"))
        except Exception:
            old_meta = None
    if old_meta != expected_meta:
        for old in parts_dir.glob("*.part"):
            old.unlink()
        if manifest.exists():
            manifest.unlink()
        manifest.write_text(json.dumps(expected_meta), encoding="utf-8")

    started = time.time()
    if signed.range_ok:
        chunk_size = max(1024 * 1024, args.chunk_size)
        ranges: list[tuple[int, int, int, Path]] = []
        start = 0
        idx = 0
        while start < total:
            end = min(total - 1, start + chunk_size - 1)
            ranges.append((idx, start, end, parts_dir / f"{idx:05d}.part"))
            idx += 1
            start = end + 1
        done_bytes = 0
        done_lock = threading.Lock()
        part_len = {idx: end - start + 1 for idx, start, end, _ in ranges}
        for _, _, _, path in ranges:
            if path.is_file() and path.stat().st_size == part_len[int(path.stem)]:
                done_bytes += path.stat().st_size
        print(f"分块={len(ranges)} 并发={max(1, args.threads)} 已有={done_bytes:,}/{total:,}", flush=True)

        def worker(item):
            idx, start, end, path = item
            got = fetch_range(signed.get(), start, end, path, signed)
            nonlocal done_bytes
            if got:
                with done_lock:
                    done_bytes += got
                    pct = done_bytes * 100 / total
                    print(f"进度 {done_bytes:,}/{total:,} ({pct:.1f}%)", flush=True)
            return got

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            futures = [pool.submit(worker, item) for item in ranges]
            for fut in concurrent.futures.as_completed(futures):
                fut.result()

        tmp_out = out.with_suffix(out.suffix + ".assembling")
        with tmp_out.open("wb") as dst:
            for _, _, _, path in ranges:
                with path.open("rb") as src:
                    shutil.copyfileobj(src, dst, length=2 * 1024 * 1024)
        os.replace(tmp_out, out)
    else:
        print("服务端未返回 206，回退为单连接下载", flush=True)
        download_single(signed.get(), archive_url, out, signed)

    elapsed = time.time() - started
    size = out.stat().st_size
    if size != total:
        raise SystemExit(f"输出大小不符：{size} != {total}")
    if not args.no_verify_zip and out.suffix.lower() == ".zip":
        with zipfile.ZipFile(out) as zf:
            bad = zf.testzip()
            if bad:
                raise SystemExit(f"zip 校验失败：损坏成员 {bad}")
    digest = sha256_file(out)
    print(f"OK {out} size={size} sha256={digest} elapsed={elapsed:.1f}s speed={size / max(elapsed, 0.001) / 1048576:.1f}MiB/s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
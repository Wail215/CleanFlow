"""Reproducible filesystem scan benchmark for CleanFlow.

Creates a disposable directory tree, runs the same Windows-native scanner used
by the space analyzer, validates the file count, and removes the dataset.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import tempfile
import time
from pathlib import Path

import psutil

from core.disk import _get_cluster_size, _scan_dir_native


def create_dataset(root: Path, directory_count: int, files_per_directory: int) -> float:
    started = time.perf_counter()
    payload = b"CleanFlow benchmark\n"
    for directory_index in range(directory_count):
        directory = root / f"d{directory_index:04d}"
        directory.mkdir()
        for file_index in range(files_per_directory):
            (directory / f"f{file_index:04d}.tmp").write_bytes(payload)
        if (directory_index + 1) % 25 == 0:
            print(f"created {(directory_index + 1) * files_per_directory:,} files", flush=True)
    return time.perf_counter() - started


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directories", type=int, default=300)
    parser.add_argument("--files-per-directory", type=int, default=1000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()

    expected_files = args.directories * args.files_per_directory
    root = Path(tempfile.mkdtemp(prefix="cleanflow-benchmark-"))
    process = psutil.Process()
    baseline_rss = process.memory_info().rss

    try:
        creation_seconds = create_dataset(root, args.directories, args.files_per_directory)
        cluster_size = _get_cluster_size(str(root))
        runs: list[dict[str, float | int]] = []

        for run_number in range(1, args.runs + 1):
            rss_before = process.memory_info().rss
            started = time.perf_counter()
            total_size, file_count = _scan_dir_native(str(root), cluster_size)
            elapsed = time.perf_counter() - started
            rss_after = process.memory_info().rss
            if file_count != expected_files:
                raise RuntimeError(f"expected {expected_files} files, scanner returned {file_count}")
            runs.append(
                {
                    "run": run_number,
                    "seconds": round(elapsed, 4),
                    "files_per_second": round(file_count / elapsed),
                    "file_count": file_count,
                    "allocated_bytes": total_size,
                    "rss_delta_bytes": rss_after - rss_before,
                }
            )
            print(json.dumps(runs[-1], ensure_ascii=False), flush=True)

        result = {
            "scanner": "core.disk._scan_dir_native",
            "windows": platform.platform(),
            "python": platform.python_version(),
            "filesystem": os.path.splitdrive(str(root))[0] or "unknown",
            "directories": args.directories,
            "files": expected_files,
            "bytes_per_file": len(b"CleanFlow benchmark\n"),
            "creation_seconds": round(creation_seconds, 4),
            "process_rss_baseline_bytes": baseline_rss,
            "runs": runs,
        }
        print("RESULT=" + json.dumps(result, ensure_ascii=False), flush=True)
        return 0
    finally:
        if args.keep:
            print(f"kept benchmark directory: {root}", flush=True)
        else:
            cleanup_started = time.perf_counter()
            shutil.rmtree(root)
            print(f"removed benchmark dataset in {time.perf_counter() - cleanup_started:.2f}s", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

# Filesystem scan benchmark

This benchmark creates a disposable filesystem tree and measures the Windows-native scanner used by CleanFlow's space analyzer.

```powershell
.venv\Scripts\python.exe -m benchmarks.benchmark_scan `
  --directories 300 --files-per-directory 1000 --runs 3
```

The dataset is created below the operating-system temporary directory and removed automatically. Pass `--keep` only when you explicitly want to inspect it afterward.

## Recorded result

- Date: 2026-08-18
- OS: Windows 10.0.26200 (value reported by Python)
- Python: 3.10.11
- Volume: C:
- Layout: 300 directories × 1,000 files
- Total: 300,000 files
- Payload: 20 bytes per file
- Scanner: `core.disk._scan_dir_native()`
- Dataset creation: 104.0283 seconds
- Run 1: 0.3454 seconds, 868,465 files/second
- Run 2: 0.2722 seconds, 1,102,034 files/second
- Run 3: 0.2673 seconds, 1,122,543 files/second

All three runs returned exactly 300,000 files. These numbers apply to directory enumeration by the space analyzer. Cache matching, duplicate hashing, antivirus activity, disk type, and real-world directory layouts can materially change performance.

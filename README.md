# OS-SYSMON

A lightweight, single-binary Linux CPU and memory monitor written in **C** with zero external dependencies, built for **WSL 2** and Linux.

It reads kernel metrics directly from `/proc` (no `top`, `free`, or `ps`) and displays them simultaneously in a flicker-free ANSI terminal dashboard and an embedded web console.

## Features

- **Direct `/proc` telemetry** — Parses `/proc/stat`, `/proc/meminfo`, and `/proc/uptime` every second (`--interval`).
- **Dual interface** — Live ANSI terminal dashboard + single-viewport web UI (`http://localhost:8080`) with a 60-second `<canvas>` chart, progress bars, and `Ready` / `Blocked` process counts.
- **Live thresholds & alerts** — Adjust CPU and Memory alert limits on the fly via sliders or `POST /api/thresholds`. Breaches trigger a visual alert banner, a terminal bell (`\a`), and timestamped logging to `alerts.log` (with a 5-second cooldown).
- **Self-contained C build** — Standard C/POSIX + `pthreads` only. Compiles `index.html` into the binary via `#embed` on GCC 15+/Clang 19+ (falls back to reading `index.html` from disk on older compilers).

## Quick Start

**Requirements:** Linux or Windows WSL 2, `gcc` (or `clang`), and `make`.

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
make
./sysmon
```

Then open **http://localhost:8080** in your browser. Press `Ctrl+C` in the terminal to exit cleanly.

> **Tip:** To test alerting during a live demo, click **Demo Alert: 5%** in the web UI, then click **Reset: 75%**.

## CLI Options

| Flag | Default | Range | Description |
| :--- | :--- | :--- | :--- |
| `--cpu` | `75` | `1`–`100` | CPU alert threshold (%) |
| `--mem` | `75` | `1`–`100` | Memory alert threshold (%) |
| `--interval` | `1` | `>= 1` | Sampling interval (seconds) |
| `--port` | `8080` | `1`–`65535` | Web server port |

Example:

```bash
./sysmon --cpu 80 --mem 70 --interval 1 --port 9090
```

## Kernel Metrics

| Source | Fields Used | Formula |
| :--- | :--- | :--- |
| `/proc/stat` | `cpu` (`user`..`steal`), `procs_running`, `procs_blocked` | `CPU % = ((Δtotal − Δ(idle + iowait)) / Δtotal) × 100` |
| `/proc/meminfo` | `MemTotal`, `MemAvailable` | `Memory % = ((MemTotal − MemAvailable) / MemTotal) × 100` |
| `/proc/uptime` | System uptime (seconds) | Formatted as `HHh MMm SSs` (or `Dd HHh MMm SSs`) |

## HTTP API

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Serves the web dashboard (`index.html`) |
| `/api/metrics` | `GET` | Returns current CPU, memory, uptime, process counts, 60s history, and recent alerts |
| `/api/thresholds` | `GET` / `POST` | Reads or updates `cpu` and `mem` thresholds (`1`–`100`) |

Example threshold update:

```bash
curl -X POST http://localhost:8080/api/thresholds \
  -H "Content-Type: application/json" \
  -d '{"cpu": 60, "mem": 75}'
```

## Project Files

```text
├── main.c        # /proc parsers, ANSI terminal UI, alert engine, and HTTP server
├── index.html    # Web dashboard (HTML/CSS/Canvas, no external JS dependencies)
├── Makefile      # Build & clean targets
└── .gitignore    # Ignores compiled binary (sysmon) and alerts.log
```

## Troubleshooting

- **Port already in use:** Run with `--port 8081` (or any free port) and open `http://localhost:8081`.
- **Non-Linux OS:** Requires `/proc/stat`, `/proc/meminfo`, and `/proc/uptime`, so it must be compiled and run inside WSL 2 or Linux.

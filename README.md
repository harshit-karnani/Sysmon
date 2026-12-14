# OS-SYSMON — Linux Kernel CPU & Memory Monitor

A single-binary Linux system telemetry monitor written in Go with **zero external third-party dependencies**, built for **WSL 2** and native Linux environments.

Instead of wrapping userspace utilities (`top`, `free`, or `ps`), `sysmon` reads kernel statistics directly from the `/proc` virtual filesystem and renders them simultaneously to a flicker-free ANSI terminal dashboard and an embedded, projector-ready web console.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [How Kernel Metrics Are Calculated](#how-kernel-metrics-are-calculated)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Quick Start](#quick-start)
- [CLI Flags](#cli-flags)
- [Alerting & `alerts.log` Behavior](#alerting--alertslog-behavior)
- [HTTP API Reference](#http-api-reference)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)

---

## Key Capabilities

- **Zero-Dependency Single Binary**: Uses only the Go standard library (`net/http`, `embed`, `bufio`, `flag`, `sync`, `os/signal`). The frontend (`index.html`) is compiled directly into the executable via `//go:embed index.html`.
- **Direct `/proc` Sampling**: Parses `/proc/stat`, `/proc/meminfo`, and `/proc/uptime` directly at a configurable interval (default `1s`).
- **Dual Real-Time Interface**:
  - **ANSI Terminal Dashboard**: Flicker-free terminal UI (`\x1b[H`, `\x1b[K`, `\x1b[J`, with alternate screen buffer on TTY) showing system uptime, color-coded Unicode progress bars (`green` → `yellow` → `red`), `procs_running` vs. `procs_blocked` counts, an active breach banner, and the last 4 logged alerts.
  - **Light-Mode Web Telemetry Console**: Single-viewport dashboard served at `http://localhost:8080` featuring live CPU/Memory cards, threshold tick markers, a 60-second rolling HTML5 `<canvas>` line/area chart with dashed limit lines and hover tooltips, interactive threshold sliders, one-click `"Demo Alert: 5%"` / `"Reset: 75%"` preset buttons, and a recent breaches table.
- **Live Threshold Updates & Cooldown Alerting**: Adjust thresholds on the fly via web UI sliders or `POST /api/thresholds` without restarting the binary.

---

## How Kernel Metrics Are Calculated

| Kernel Source | Extracted Fields | Calculation & Purpose |
| :--- | :--- | :--- |
| **`/proc/stat`** | `cpu` (`user`, `nice`, `system`, `idle`, `iowait`, `irq`, `softirq`, `steal`), `procs_running`, `procs_blocked` | Sums the 8 CPU tick columns for `total` and `idle + iowait` for `idleTicks`. Between consecutive samples:<br>`CPU % = ((Δtotal − ΔidleTicks) / Δtotal) × 100`<br>Tracks runnable (`procs_running`) and I/O-blocked (`procs_blocked`) task counts. |
| **`/proc/meminfo`** | `MemTotal`, `MemAvailable` (fallback `MemFree`) | Computes active usage using kernel-estimated available memory:<br>`Used KB = MemTotal − MemAvailable`<br>`Memory % = (Used KB / MemTotal) × 100` (also exposed in `MB` via `/ 1024`). |
| **`/proc/uptime`** | First floating-point field (uptime in seconds) | Formats total uptime as `XXh XXm XXs` (or `Xd XXh XXm XXs` when ≥ 1 day). |

---

## Architecture

```text
  /proc/stat ─┐
  /proc/meminfo┼─► Sampler Loop (--interval) ─► Monitor State (sync.RWMutex)
  /proc/uptime ┘        │                        ├──► 60-sample History Ring
                        │                        ├──► Threshold Evaluator + 5s Cooldown
                        │                        │      ├──► Terminal Bell (\a)
                        │                        │      └──► Append to alerts.log
                        ▼                        │
              ANSI Terminal Renderer ◄───────────┼──────────► HTTP Server (:8080)
              (Stdout TTY Dashboard)                         ├── GET  /               (embedded index.html)
                                                             ├── GET  /api/metrics    (JSON snapshot)
                                                             └── POST /api/thresholds (live update)
```

1. On startup, `sysmon` takes a baseline `/proc/stat` sample and a `150ms` warmup delta so the initial frame displays real CPU utilization immediately.
2. Any existing entries in `alerts.log` (up to the latest 50) are loaded into memory on startup.
3. A `sync.RWMutex`-protected `Monitor` shares the latest snapshot between the terminal UI loop and the HTTP server. Updating thresholds via `POST /api/thresholds` immediately re-evaluates alert state and notifies the terminal UI to redraw.

---

## Requirements

- **Operating System**: **Linux** or **Windows with WSL 2** (relies on Linux `/proc/stat`, `/proc/meminfo`, and `/proc/uptime`; will not run natively on Windows outside WSL or on macOS).
- **Go Toolchain**: Go matching `go.mod` (`go 1.26.8` or newer). No external Go modules, Node.js, or CDN runtime dependencies are required (`index.html` uses system sans-serif/monospace fallbacks when offline).

---

## Quick Start

1. **Clone the repository** inside WSL 2 or Linux:
   ```bash
   git clone https://github.com/<your-username>/<your-repo>.git
   cd <your-repo>
   ```

2. **Build the single binary**:
   ```bash
   go build -o sysmon main.go
   ```

3. **Run the monitor**:
   ```bash
   ./sysmon
   ```

4. **Open the web console**:
   Navigate to **http://localhost:8080** in your browser (WSL 2 automatically forwards `localhost` ports to the Windows host browser).

5. **Exit cleanly**:
   Press `Ctrl+C` in the terminal to restore the cursor/alternate screen buffer and gracefully shut down the HTTP server.

---

## CLI Flags

| Flag | Default | Valid Range | Description |
| :--- | :--- | :--- | :--- |
| `--cpu` | `75` | `1` – `100` | Initial CPU alert threshold percentage |
| `--mem` | `75` | `1` – `100` | Initial Memory alert threshold percentage |
| `--interval` | `1` | `>= 1` | Kernel sampling interval in seconds |
| `--port` | `8080` | `1` – `65535` | HTTP server listen port |

Example with custom settings:

```bash
./sysmon --cpu 80 --mem 70 --interval 1 --port 9090
```

---

## Alerting & `alerts.log` Behavior

- When `CPU % > cpu_threshold` or `Memory % > mem_threshold`, `sysmon` activates the alert state (`alert_active: true`) on both the terminal banner and the web console.
- A **5-second cooldown** (`alertCooldown`) prevents duplicate log spam during sustained spikes. When the cooldown allows:
  - A terminal bell (`\a`) is emitted.
  - A timestamped RFC3339 line is appended to `alerts.log` in the working directory:
    ```text
    2026-12-14T14:31:31Z | MEM | 24.3% | 1.0% | Memory 24.3% exceeded threshold 1.0%
    ```
- **Live Demo Tip**: Click **"Demo Alert: 5%"** in the web console's *Live Threshold Controls* card to lower both thresholds to `5%`, observe the breach banner and `alerts.log` entry immediately, and click **"Reset: 75%"** to return to normal.

---

## HTTP API Reference

### `GET /`
Serves the embedded `index.html` dashboard (`text/html; charset=utf-8`).

### `GET /api/metrics`
Returns the latest telemetry snapshot, 60-second history array, and recent `alerts.log` entries:

```json
{
  "timestamp": 1797258710158,
  "uptime_seconds": 831.74,
  "uptime": "00h 13m 51s",
  "cpu": 0.55,
  "mem_percent": 24.35,
  "mem_used_mb": 910.09,
  "mem_total_mb": 3737.21,
  "procs_running": 2,
  "procs_blocked": 0,
  "cpu_threshold": 75,
  "mem_threshold": 75,
  "cpu_alert": false,
  "mem_alert": false,
  "alert_active": false,
  "alert_message": "",
  "history": [
    { "timestamp": 1797258710158, "label": "14:31:50", "cpu": 0.6, "mem": 24.4 }
  ],
  "alerts": []
}
```

### `GET /api/thresholds` & `POST /api/thresholds`
Read or update alert thresholds live (partial updates with only `cpu` or `mem` are supported; values must be between `1` and `100`):

```bash
curl -X POST http://localhost:8080/api/thresholds \
  -H "Content-Type: application/json" \
  -d '{"cpu": 60, "mem": 75}'
```

---

## Project Structure

```text
.
├── main.go       # /proc parsers, ANSI terminal dashboard, HTTP server, and alert engine
├── index.html    # Embedded light-mode HTML/CSS/Canvas telemetry console
├── go.mod        # Go module file (standard library only, zero external dependencies)
├── .gitignore    # Excludes compiled binaries (sysmon, *.exe) and runtime alerts.log
└── README.md     # Documentation
```

---

## Troubleshooting

- **`error starting web server on port 8080: listen tcp :8080: bind: address already in use`**:
  Another service is already using port `8080`. Start `sysmon` on a different port:
  ```bash
  ./sysmon --port 8081
  ```
- **Running on a non-Linux OS**:
  If run on native Windows or macOS, `/proc/stat` will not exist and `sysmon` will exit with an error reading `/proc` metrics. Build and run inside **WSL 2** or a Linux host.
- **Offline environments**:
  The web console attempts to load `Plus Jakarta Sans` and `JetBrains Mono` from Google Fonts when online, and automatically falls back to native system sans-serif and monospace fonts when offline.

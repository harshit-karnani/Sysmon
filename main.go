package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed index.html
var indexHTML []byte

const (
	alertsLogPath = "alerts.log"
	alertCooldown = 5 * time.Second
	maxHistory    = 60
	maxAlertsMem  = 50
	termAlertShow = 4
)

type cpuSample struct {
	idle         uint64
	total        uint64
	procsRunning int
	procsBlocked int
}

type memInfo struct {
	totalKB     uint64
	availableKB uint64
	usedKB      uint64
	usedMB      float64
	totalMB     float64
	percent     float64
}

type MetricPoint struct {
	Timestamp int64   `json:"timestamp"`
	Label     string  `json:"label"`
	CPU       float64 `json:"cpu"`
	Mem       float64 `json:"mem"`
}

type AlertEntry struct {
	Timestamp string  `json:"timestamp"`
	Metric    string  `json:"metric"`
	Value     float64 `json:"value"`
	Threshold float64 `json:"threshold"`
	Message   string  `json:"message"`
	Raw       string  `json:"raw"`
}

type MetricsSnapshot struct {
	Timestamp     int64         `json:"timestamp"`
	UptimeSeconds float64       `json:"uptime_seconds"`
	Uptime        string        `json:"uptime"`
	CPU           float64       `json:"cpu"`
	MemPercent    float64       `json:"mem_percent"`
	MemUsedMB     float64       `json:"mem_used_mb"`
	MemTotalMB    float64       `json:"mem_total_mb"`
	ProcsRunning  int           `json:"procs_running"`
	ProcsBlocked  int           `json:"procs_blocked"`
	CPUThreshold  float64       `json:"cpu_threshold"`
	MemThreshold  float64       `json:"mem_threshold"`
	CPUAlert      bool          `json:"cpu_alert"`
	MemAlert      bool          `json:"mem_alert"`
	AlertActive   bool          `json:"alert_active"`
	AlertMessage  string        `json:"alert_message"`
	History       []MetricPoint `json:"history"`
	Alerts        []AlertEntry  `json:"alerts"`
}

type thresholdRequest struct {
	CPU *float64 `json:"cpu"`
	Mem *float64 `json:"mem"`
}

type thresholdResponse struct {
	CPU float64 `json:"cpu"`
	Mem float64 `json:"mem"`
}

type Monitor struct {
	mu           sync.RWMutex
	prevCPU      cpuSample
	hasPrevCPU   bool
	cpuThreshold float64
	memThreshold float64
	latest       MetricsSnapshot
	history      []MetricPoint
	alerts       []AlertEntry
	lastAlertLog time.Time
	pendingBell  bool
	renderCh     chan struct{}
}

func newMonitor(cpuThr, memThr float64) *Monitor {
	m := &Monitor{
		cpuThreshold: cpuThr,
		memThreshold: memThr,
		history:      make([]MetricPoint, 0, maxHistory),
		alerts:       make([]AlertEntry, 0, maxAlertsMem),
		renderCh:     make(chan struct{}, 1),
	}
	m.loadExistingAlerts()
	return m
}

func (m *Monitor) notifyRender() {
	select {
	case m.renderCh <- struct{}{}:
	default:
	}
}

func (m *Monitor) loadExistingAlerts() {
	f, err := os.Open(alertsLogPath)
	if err != nil {
		return
	}
	defer f.Close()

	var loaded []AlertEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		loaded = append(loaded, parseAlertLogLine(line))
	}
	if len(loaded) > maxAlertsMem {
		loaded = loaded[len(loaded)-maxAlertsMem:]
	}
	m.alerts = loaded
}

func parseAlertLogLine(line string) AlertEntry {
	parts := strings.SplitN(line, " | ", 5)
	if len(parts) == 5 {
		val, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(parts[2]), "%"), 64)
		thr, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(parts[3]), "%"), 64)
		return AlertEntry{
			Timestamp: strings.TrimSpace(parts[0]),
			Metric:    strings.TrimSpace(parts[1]),
			Value:     val,
			Threshold: thr,
			Message:   strings.TrimSpace(parts[4]),
			Raw:       line,
		}
	}
	return AlertEntry{
		Timestamp: "",
		Metric:    "ALERT",
		Message:   line,
		Raw:       line,
	}
}

func readProcStat() (cpuSample, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuSample{}, err
	}
	defer f.Close()

	var sample cpuSample
	var foundCPU bool
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				return cpuSample{}, fmt.Errorf("unexpected /proc/stat cpu line: %q", line)
			}
			// Sum first 8 CPU tick columns (user..steal); guest columns are already accounted in user/nice.
			limit := min(len(fields), 9)
			var total uint64
			for i := 1; i < limit; i++ {
				v, err := strconv.ParseUint(fields[i], 10, 64)
				if err != nil {
					return cpuSample{}, fmt.Errorf("parse /proc/stat field %d: %w", i, err)
				}
				total += v
			}
			idle, err := strconv.ParseUint(fields[4], 10, 64)
			if err != nil {
				return cpuSample{}, fmt.Errorf("parse /proc/stat idle: %w", err)
			}
			var iowait uint64
			if len(fields) > 5 {
				iowait, err = strconv.ParseUint(fields[5], 10, 64)
				if err != nil {
					return cpuSample{}, fmt.Errorf("parse /proc/stat iowait: %w", err)
				}
			}
			sample.idle = idle + iowait
			sample.total = total
			foundCPU = true
		} else if strings.HasPrefix(line, "procs_running ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				sample.procsRunning, _ = strconv.Atoi(fields[1])
			}
		} else if strings.HasPrefix(line, "procs_blocked ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				sample.procsBlocked, _ = strconv.Atoi(fields[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return cpuSample{}, err
	}
	if !foundCPU {
		return cpuSample{}, errors.New("aggregate cpu line not found in /proc/stat")
	}
	return sample, nil
}

func readProcMeminfo() (memInfo, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return memInfo{}, err
	}
	defer f.Close()

	var totalKB, availableKB, freeKB uint64
	var hasTotal, hasAvailable, hasFree bool

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			totalKB = val
			hasTotal = true
		case "MemAvailable":
			availableKB = val
			hasAvailable = true
		case "MemFree":
			freeKB = val
			hasFree = true
		}
		if hasTotal && hasAvailable {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return memInfo{}, err
	}
	if !hasTotal || totalKB == 0 {
		return memInfo{}, errors.New("MemTotal missing or zero in /proc/meminfo")
	}
	if !hasAvailable {
		if hasFree {
			availableKB = freeKB
		} else {
			return memInfo{}, errors.New("MemAvailable missing in /proc/meminfo")
		}
	}

	var usedKB uint64
	if totalKB > availableKB {
		usedKB = totalKB - availableKB
	}

	return memInfo{
		totalKB:     totalKB,
		availableKB: availableKB,
		usedKB:      usedKB,
		usedMB:      float64(usedKB) / 1024.0,
		totalMB:     float64(totalKB) / 1024.0,
		percent:     (float64(usedKB) / float64(totalKB)) * 100.0,
	}, nil
}

func readProcUptime() (float64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, errors.New("empty /proc/uptime")
	}
	return strconv.ParseFloat(fields[0], 64)
}

func formatUptime(seconds float64) string {
	totalSec := int64(seconds)
	if totalSec < 0 {
		totalSec = 0
	}
	days := totalSec / 86400
	hours := (totalSec % 86400) / 3600
	mins := (totalSec % 3600) / 60
	secs := totalSec % 60
	if days > 0 {
		return fmt.Sprintf("%dd %02dh %02dm %02ds", days, hours, mins, secs)
	}
	return fmt.Sprintf("%02dh %02dm %02ds", hours, mins, secs)
}

func (m *Monitor) collectSample() error {
	stat, err := readProcStat()
	if err != nil {
		return err
	}
	mem, err := readProcMeminfo()
	if err != nil {
		return err
	}
	uptimeSec, err := readProcUptime()
	if err != nil {
		return err
	}

	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	var cpuPct float64
	if m.hasPrevCPU && stat.total > m.prevCPU.total {
		deltaTotal := stat.total - m.prevCPU.total
		var deltaIdle uint64
		if stat.idle >= m.prevCPU.idle {
			deltaIdle = stat.idle - m.prevCPU.idle
		}
		if deltaIdle > deltaTotal {
			deltaIdle = deltaTotal
		}
		cpuPct = (float64(deltaTotal-deltaIdle) / float64(deltaTotal)) * 100.0
	}
	m.prevCPU = stat
	m.hasPrevCPU = true

	m.history = append(m.history, MetricPoint{
		Timestamp: now.UnixMilli(),
		Label:     now.Format("15:04:05"),
		CPU:       math.Round(cpuPct*10) / 10,
		Mem:       math.Round(mem.percent*10) / 10,
	})
	if len(m.history) > maxHistory {
		m.history = m.history[len(m.history)-maxHistory:]
	}

	m.latest.Timestamp = now.UnixMilli()
	m.latest.UptimeSeconds = uptimeSec
	m.latest.Uptime = formatUptime(uptimeSec)
	m.latest.CPU = cpuPct
	m.latest.MemPercent = mem.percent
	m.latest.MemUsedMB = mem.usedMB
	m.latest.MemTotalMB = mem.totalMB
	m.latest.ProcsRunning = stat.procsRunning
	m.latest.ProcsBlocked = stat.procsBlocked

	m.evaluateAlertsLocked(now)
	m.rebuildSnapshotSlicesLocked()
	return nil
}

func (m *Monitor) evaluateAlertsLocked(now time.Time) {
	cpuAlert := m.latest.CPU > m.cpuThreshold
	memAlert := m.latest.MemPercent > m.memThreshold
	m.latest.CPUThreshold = m.cpuThreshold
	m.latest.MemThreshold = m.memThreshold
	m.latest.CPUAlert = cpuAlert
	m.latest.MemAlert = memAlert
	m.latest.AlertActive = cpuAlert || memAlert

	var parts []string
	if cpuAlert {
		parts = append(parts, fmt.Sprintf("CPU %.1f%% > %.1f%%", m.latest.CPU, m.cpuThreshold))
	}
	if memAlert {
		parts = append(parts, fmt.Sprintf("MEM %.1f%% > %.1f%%", m.latest.MemPercent, m.memThreshold))
	}
	m.latest.AlertMessage = strings.Join(parts, " | ")

	if !m.latest.AlertActive {
		return
	}

	if !m.lastAlertLog.IsZero() && now.Sub(m.lastAlertLog) < alertCooldown {
		return
	}

	var entries []AlertEntry
	ts := now.Format(time.RFC3339)
	if cpuAlert {
		msg := fmt.Sprintf("CPU %.1f%% exceeded threshold %.1f%%", m.latest.CPU, m.cpuThreshold)
		entries = append(entries, AlertEntry{
			Timestamp: ts,
			Metric:    "CPU",
			Value:     m.latest.CPU,
			Threshold: m.cpuThreshold,
			Message:   msg,
			Raw:       fmt.Sprintf("%s | CPU | %.1f%% | %.1f%% | %s", ts, m.latest.CPU, m.cpuThreshold, msg),
		})
	}
	if memAlert {
		msg := fmt.Sprintf("Memory %.1f%% exceeded threshold %.1f%%", m.latest.MemPercent, m.memThreshold)
		entries = append(entries, AlertEntry{
			Timestamp: ts,
			Metric:    "MEM",
			Value:     m.latest.MemPercent,
			Threshold: m.memThreshold,
			Message:   msg,
			Raw:       fmt.Sprintf("%s | MEM | %.1f%% | %.1f%% | %s", ts, m.latest.MemPercent, m.memThreshold, msg),
		})
	}

	if len(entries) > 0 {
		m.appendAlertLog(entries)
		m.alerts = append(m.alerts, entries...)
		if len(m.alerts) > maxAlertsMem {
			m.alerts = m.alerts[len(m.alerts)-maxAlertsMem:]
		}
		m.lastAlertLog = now
		m.pendingBell = true
	}
}

func (m *Monitor) appendAlertLog(entries []AlertEntry) {
	f, err := os.OpenFile(alertsLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	for _, e := range entries {
		_, _ = fmt.Fprintln(f, e.Raw)
	}
}

func (m *Monitor) rebuildSnapshotSlicesLocked() {
	histCopy := make([]MetricPoint, len(m.history))
	copy(histCopy, m.history)
	alertsCopy := make([]AlertEntry, len(m.alerts))
	copy(alertsCopy, m.alerts)
	m.latest.History = histCopy
	m.latest.Alerts = alertsCopy
}

func (m *Monitor) getSnapshot() MetricsSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	snap := m.latest
	snap.History = make([]MetricPoint, len(m.latest.History))
	copy(snap.History, m.latest.History)
	snap.Alerts = make([]AlertEntry, len(m.latest.Alerts))
	copy(snap.Alerts, m.latest.Alerts)
	return snap
}

func (m *Monitor) consumePendingBell() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.pendingBell
	m.pendingBell = false
	return b
}

func (m *Monitor) getThresholds() thresholdResponse {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return thresholdResponse{CPU: m.cpuThreshold, Mem: m.memThreshold}
}

func (m *Monitor) setThresholds(cpu, mem *float64) (thresholdResponse, error) {
	if cpu != nil && (math.IsNaN(*cpu) || math.IsInf(*cpu, 0) || *cpu < 1 || *cpu > 100) {
		return thresholdResponse{}, errors.New("cpu threshold must be between 1 and 100")
	}
	if mem != nil && (math.IsNaN(*mem) || math.IsInf(*mem, 0) || *mem < 1 || *mem > 100) {
		return thresholdResponse{}, errors.New("mem threshold must be between 1 and 100")
	}

	m.mu.Lock()
	if cpu != nil {
		m.cpuThreshold = *cpu
	}
	if mem != nil {
		m.memThreshold = *mem
	}
	if m.hasPrevCPU {
		m.evaluateAlertsLocked(time.Now())
		m.rebuildSnapshotSlicesLocked()
	}
	res := thresholdResponse{CPU: m.cpuThreshold, Mem: m.memThreshold}
	m.mu.Unlock()

	m.notifyRender()
	return res, nil
}

func isTTY(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func progressColor(pct, threshold float64) string {
	if pct > threshold {
		return "\x1b[91m" // Red on breach
	}
	if pct >= threshold*0.7 {
		return "\x1b[93m" // Yellow approaching threshold
	}
	return "\x1b[92m" // Green nominal
}

func renderProgressBar(pct, threshold float64, width int) string {
	clamped := max(0.0, min(100.0, pct))
	filled := int(math.Round((clamped / 100.0) * float64(width)))
	filled = max(0, min(width, filled))
	color := progressColor(pct, threshold)
	reset := "\x1b[0m"
	dim := "\x1b[90m"
	return fmt.Sprintf("%s%s%s%s%s",
		color, strings.Repeat("█", filled),
		dim, strings.Repeat("░", width-filled),
		reset,
	)
}

func renderTerminalDashboard(snap MetricsSnapshot, port int, intervalSec int, ringBell bool) string {
	var b strings.Builder
	const barWidth = 32

	// Move cursor to top-left without clearing whole screen first (flicker-free)
	b.WriteString("\x1b[H")

	line := func(s string) {
		b.WriteString(s)
		b.WriteString("\x1b[K\n")
	}

	bold := "\x1b[1m"
	cyan := "\x1b[96m"
	dim := "\x1b[90m"
	reset := "\x1b[0m"

	line(fmt.Sprintf("%s%s OS-SYSMON %s %s| WSL2 Kernel Monitor | Web: http://localhost:%d%s",
		bold, cyan, reset, dim, port, reset))
	line(fmt.Sprintf("%s----------------------------------------------------------------------------%s", dim, reset))
	line(fmt.Sprintf(" Uptime : %s%-18s%s   Interval: %ds   Sampled: %s",
		bold, snap.Uptime, reset, intervalSec, time.UnixMilli(snap.Timestamp).Format("15:04:05")))
	line("")

	if snap.AlertActive {
		line(fmt.Sprintf("\x1b[41;97;1m  ⚠ ALERT ACTIVE: %-58s \x1b[0m", snap.AlertMessage))
	} else {
		line(fmt.Sprintf("\x1b[42;30;1m  ● STATUS NOMINAL %-57s \x1b[0m", "All metrics within configured thresholds"))
	}
	line("")

	cpuBar := renderProgressBar(snap.CPU, snap.CPUThreshold, barWidth)
	memBar := renderProgressBar(snap.MemPercent, snap.MemThreshold, barWidth)

	line(fmt.Sprintf(" CPU Usage : [%s] %s%5.1f%%%s  %s(Threshold: %5.1f%%)%s",
		cpuBar, progressColor(snap.CPU, snap.CPUThreshold), snap.CPU, reset, dim, snap.CPUThreshold, reset))
	line(fmt.Sprintf(" RAM Usage : [%s] %s%5.1f%%%s  %s(%.0f / %.0f MB | Thr: %5.1f%%)%s",
		memBar, progressColor(snap.MemPercent, snap.MemThreshold), snap.MemPercent, reset,
		dim, snap.MemUsedMB, snap.MemTotalMB, snap.MemThreshold, reset))
	line("")

	blockedColor := "\x1b[92m"
	if snap.ProcsBlocked > 0 {
		blockedColor = "\x1b[93m"
	}
	line(fmt.Sprintf(" Processes : \x1b[92mReady/Running: %-4d%s   |   %sBlocked (I/O): %-4d%s",
		snap.ProcsRunning, reset, blockedColor, snap.ProcsBlocked, reset))
	line("")

	line(fmt.Sprintf("%s Recent Alerts (Last %d from %s):%s", bold, termAlertShow, alertsLogPath, reset))
	line(fmt.Sprintf("%s----------------------------------------------------------------------------%s", dim, reset))
	if len(snap.Alerts) == 0 {
		line(fmt.Sprintf(" %s(No threshold breaches logged yet)%s", dim, reset))
	} else {
		start := max(0, len(snap.Alerts)-termAlertShow)
		for i := len(snap.Alerts) - 1; i >= start; i-- {
			a := snap.Alerts[i]
			ts := a.Timestamp
			if len(ts) > 19 {
				ts = ts[:19]
			}
			line(fmt.Sprintf(" \x1b[91m•\x1b[0m %s%-19s%s  %-3s  %s",
				dim, ts, reset, a.Metric, a.Message))
		}
	}
	line("")
	line(fmt.Sprintf("%s Press Ctrl+C to exit%s", dim, reset))

	// Clear any leftover lines below the dashboard
	b.WriteString("\x1b[J")
	if ringBell {
		b.WriteByte('\a')
	}
	return b.String()
}

func startHTTPServer(mon *Monitor, port int) (*http.Server, net.Listener, error) {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})

	mux.HandleFunc("/api/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(mon.getSnapshot())
	})

	mux.HandleFunc("/api/thresholds", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(mon.getThresholds())
		case http.MethodPost:
			var req thresholdRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
				http.Error(w, "invalid JSON payload", http.StatusBadRequest)
				return
			}
			if req.CPU == nil && req.Mem == nil {
				http.Error(w, "cpu or mem threshold required", http.StatusBadRequest)
				return
			}
			updated, err := mon.setThresholds(req.CPU, req.Mem)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(updated)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	addr := fmt.Sprintf(":%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "http server error: %v\n", err)
		}
	}()

	return srv, ln, nil
}

func main() {
	cpuThr := flag.Float64("cpu", 75, "CPU alert threshold percentage (1-100)")
	memThr := flag.Float64("mem", 75, "Memory alert threshold percentage (1-100)")
	interval := flag.Int("interval", 1, "Sampling interval in seconds (>= 1)")
	port := flag.Int("port", 8080, "HTTP server port")
	flag.Parse()

	if *cpuThr < 1 || *cpuThr > 100 || *memThr < 1 || *memThr > 100 {
		fmt.Fprintln(os.Stderr, "error: --cpu and --mem must be between 1 and 100")
		os.Exit(1)
	}
	if *interval < 1 {
		fmt.Fprintln(os.Stderr, "error: --interval must be >= 1")
		os.Exit(1)
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "error: --port must be between 1 and 65535")
		os.Exit(1)
	}

	mon := newMonitor(*cpuThr, *memThr)

	// Take baseline CPU sample and a short warmup delta so the first frame has live CPU %.
	if baseline, err := readProcStat(); err == nil {
		mon.mu.Lock()
		mon.prevCPU = baseline
		mon.hasPrevCPU = true
		mon.mu.Unlock()
		time.Sleep(150 * time.Millisecond)
	}
	if err := mon.collectSample(); err != nil {
		fmt.Fprintf(os.Stderr, "error reading /proc metrics: %v\n", err)
		os.Exit(1)
	}

	srv, _, err := startHTTPServer(mon, *port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error starting web server on port %d: %v\n", *port, err)
		os.Exit(1)
	}

	tty := isTTY(os.Stdout)
	if tty {
		_, _ = os.Stdout.WriteString("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
		defer func() {
			_, _ = os.Stdout.WriteString("\x1b[?25h\x1b[?1049l")
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	draw := func() {
		snap := mon.getSnapshot()
		bell := mon.consumePendingBell()
		_, _ = os.Stdout.WriteString(renderTerminalDashboard(snap, *port, *interval, bell))
	}

	draw()

	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutdownCtx)
			cancel()
			return
		case <-ticker.C:
			if err := mon.collectSample(); err == nil {
				draw()
			}
		case <-mon.renderCh:
			draw()
		}
	}
}

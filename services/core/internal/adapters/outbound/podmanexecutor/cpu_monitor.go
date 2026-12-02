package podmanexecutor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultCPUQuotaPeriod = 100 * time.Millisecond

// CgroupCPUReader reads cumulative cgroup v2 CPU time (usage_usec) for a
// container's cgroup subtree.
type CgroupCPUReader interface {
	ReadUsageUsec(ctx context.Context, cgroupPath string) (uint64, error)
}

// CPUMonitorConfig configures cumulative per-attempt CPU limit enforcement.
// Because RLIMIT_CPU is per process, cumulative enforcement combines cgroup v2
// cpu.max (CPUQuotaCores over QuotaPeriod), periodic bounded-timeout sampling
// of cgroup v2 cpu.stat usage_usec, and fail-closed stop upon exceedance or
// monitor failure.
type CPUMonitorConfig struct {
	Limit          time.Duration
	QuotaPeriod    time.Duration
	SampleInterval time.Duration
	ReadTimeout    time.Duration
	StopGrace      time.Duration
	CPUQuotaCores  float64
	Reader         CgroupCPUReader
	OnExceed       func(ctx context.Context, reason string) error
}

// CPUMonitor enforces cumulative per-attempt CPU time and fails closed if
// cgroup reading fails, stalls past ReadTimeout, or returns non-monotonic data.
type CPUMonitor struct {
	cfg CPUMonitorConfig
}

// NewCPUMonitor constructs a CPUMonitor, failing closed on invalid budgets or
// missing collaborators.
func NewCPUMonitor(cfg CPUMonitorConfig) (*CPUMonitor, error) {
	if cfg.Limit <= 0 || cfg.SampleInterval <= 0 || cfg.StopGrace <= 0 || cfg.CPUQuotaCores <= 0 {
		return nil, fmt.Errorf("%w: positive limit, sample interval, stop grace, and cpu quota cores required", ErrInvalidConfig)
	}
	if cfg.QuotaPeriod < 0 || cfg.ReadTimeout < 0 {
		return nil, fmt.Errorf("%w: negative quota period or read timeout forbidden", ErrInvalidConfig)
	}
	if cfg.Reader == nil || cfg.OnExceed == nil {
		return nil, fmt.Errorf("%w: cgroup reader and OnExceed callback required", ErrInvalidConfig)
	}
	if cfg.QuotaPeriod == 0 {
		cfg.QuotaPeriod = defaultCPUQuotaPeriod
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = cfg.SampleInterval
	}
	return &CPUMonitor{cfg: cfg}, nil
}

// MaxOvershootBound returns the analytical monitor-side CPU overshoot bound
// covering one CFS quota period, one sampling interval, one bounded read
// timeout, and the stop grace window at rate CPUQuotaCores:
//
//	overshoot_monitor <= (QuotaPeriod + SampleInterval + ReadTimeout + StopGrace) * CPUQuotaCores
//
// Actual wall time until termination is proved adds kernel/runtime SIGKILL and
// reap latency (T_kill_reap), which must be bounded and measured empirically in
// runtime qualification (see Owner Decision Card DEC-2).
func (m *CPUMonitor) MaxOvershootBound() time.Duration {
	if m == nil {
		return 0
	}
	window := m.cfg.QuotaPeriod + m.cfg.SampleInterval + m.cfg.ReadTimeout + m.cfg.StopGrace
	return time.Duration(float64(window) * m.cfg.CPUQuotaCores)
}

// Watch polls cumulative cgroup v2 usage_usec until ctx is canceled (workload
// exited cleanly), Limit is reached, or reading fails/stalls. Limit exceedance,
// read errors, stalled reads, and non-monotonic rollbacks all invoke OnExceed
// fail-closed with a bounded stop context before returning.
func (m *CPUMonitor) Watch(ctx context.Context, cgroupPath string) error {
	if m == nil || ctx == nil || strings.TrimSpace(cgroupPath) == "" {
		return ErrInvalidConfig
	}
	limitUsec := uint64(m.cfg.Limit / time.Microsecond)
	var lastUsec uint64

	triggerStop := func(reason string, baseErr error) error {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.cfg.StopGrace)
		stopErr := m.cfg.OnExceed(sctx, reason)
		cancel()
		if stopErr != nil {
			return fmt.Errorf("%w (fail-closed stop error: %v)", baseErr, stopErr)
		}
		return baseErr
	}

	readBounded := func() (uint64, bool, error) {
		rctx, cancel := context.WithTimeout(ctx, m.cfg.ReadTimeout)
		defer cancel()
		type readRes struct {
			usec uint64
			err  error
		}
		ch := make(chan readRes, 1)
		go func() {
			u, err := m.cfg.Reader.ReadUsageUsec(rctx, cgroupPath)
			ch <- readRes{usec: u, err: err}
		}()
		select {
		case res := <-ch:
			if res.err != nil && ctx.Err() != nil {
				return 0, true, nil
			}
			return res.usec, false, res.err
		case <-rctx.Done():
			if ctx.Err() != nil {
				return 0, true, nil
			}
			return 0, false, fmt.Errorf("cgroup read stalled past %v", m.cfg.ReadTimeout)
		}
	}

	checkOnce := func() (done bool, err error) {
		usec, canceled, rerr := readBounded()
		if canceled {
			return true, nil
		}
		if rerr != nil {
			return true, triggerStop("cpu_monitor_read_failed", fmt.Errorf("%w: %v", ErrCPUMonitorFailed, rerr))
		}
		if usec < lastUsec {
			return true, triggerStop("cpu_monitor_non_monotonic", fmt.Errorf("%w: non-monotonic usage_usec (%d < %d)", ErrCPUMonitorFailed, usec, lastUsec))
		}
		lastUsec = usec
		if usec >= limitUsec {
			return true, triggerStop("cpu_time_limit_exceeded", fmt.Errorf("%w: observed %dus >= limit %dus", ErrCPUTimeLimitExceeded, usec, limitUsec))
		}
		return false, nil
	}

	if done, err := checkOnce(); done {
		return err
	}
	ticker := time.NewTicker(m.cfg.SampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if done, err := checkOnce(); done {
				return err
			}
		}
	}
}

// ParseCgroupV2CPUStat extracts cumulative usage_usec from Linux cgroup v2
// cpu.stat content, failing closed on missing, malformed, or negative values.
func ParseCgroupV2CPUStat(data []byte) (uint64, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "usage_usec" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("%w: invalid usage_usec %q", ErrCPUMonitorFailed, fields[1])
			}
			return v, nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("%w: scan cpu.stat: %v", ErrCPUMonitorFailed, err)
	}
	return 0, fmt.Errorf("%w: usage_usec missing from cpu.stat", ErrCPUMonitorFailed)
}

func validateCgroupDir(cgroupPath string) (string, error) {
	p := filepath.Clean(strings.TrimSpace(cgroupPath))
	if !filepath.IsAbs(p) || p == "/" {
		return "", fmt.Errorf("%w: cgroup path %q must be an absolute non-root directory", ErrCPUMonitorFailed, cgroupPath)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("%w: stat cgroup dir %q: %v", ErrCPUMonitorFailed, p, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("%w: cgroup path %q must be a real directory (not symlink)", ErrCPUMonitorFailed, p)
	}
	return p, nil
}

// FileCgroupCPUReader reads cumulative cgroup v2 cpu.stat usage_usec from a
// validated, non-symlink cgroup directory.
type FileCgroupCPUReader struct{}

// ReadUsageUsec reads cumulative CPU time (usage_usec) from cpu.stat inside cgroupPath.
func (FileCgroupCPUReader) ReadUsageUsec(ctx context.Context, cgroupPath string) (uint64, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	p, err := validateCgroupDir(cgroupPath)
	if err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(p)
	if err != nil {
		return 0, fmt.Errorf("%w: open cgroup root %q: %v", ErrCPUMonitorFailed, p, err)
	}
	defer root.Close()
	sfi, err := root.Lstat("cpu.stat")
	if err != nil {
		return 0, fmt.Errorf("%w: stat cpu.stat: %v", ErrCPUMonitorFailed, err)
	}
	if sfi.Mode()&os.ModeSymlink != 0 || !sfi.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: cpu.stat must be a regular file", ErrCPUMonitorFailed)
	}
	f, err := root.Open("cpu.stat")
	if err != nil {
		return 0, fmt.Errorf("%w: open cpu.stat: %v", ErrCPUMonitorFailed, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return 0, fmt.Errorf("%w: read cpu.stat: %v", ErrCPUMonitorFailed, err)
	}
	return ParseCgroupV2CPUStat(data)
}

// FreezeCgroup requests a freeze and waits for cgroup.events to confirm it.
// The caller must provide a deadline and an attempt-owned cgroup directory.
func FreezeCgroup(ctx context.Context, cgroupPath string) error {
	if ctx == nil {
		return fmt.Errorf("%w: freeze requires a context with a deadline", ErrCPUMonitorFailed)
	}
	if _, ok := ctx.Deadline(); !ok {
		return fmt.Errorf("%w: freeze requires a context with a deadline", ErrCPUMonitorFailed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: freeze canceled: %w", ErrCPUMonitorFailed, err)
	}
	p, err := validateCgroupDir(cgroupPath)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(p)
	if err != nil {
		return fmt.Errorf("%w: open cgroup root %q: %v", ErrCPUMonitorFailed, p, err)
	}
	defer root.Close()
	sfi, err := root.Lstat("cgroup.freeze")
	if err != nil {
		return fmt.Errorf("%w: stat cgroup.freeze: %v", ErrCPUMonitorFailed, err)
	}
	if sfi.Mode()&os.ModeSymlink != 0 || !sfi.Mode().IsRegular() {
		return fmt.Errorf("%w: cgroup.freeze must be a regular file", ErrCPUMonitorFailed)
	}
	f, err := root.OpenFile("cgroup.freeze", os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("%w: open cgroup.freeze: %v", ErrCPUMonitorFailed, err)
	}
	_, werr := f.Write([]byte("1\n"))
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("%w: write cgroup.freeze: %v", ErrCPUMonitorFailed, werr)
	}
	if cerr != nil {
		return fmt.Errorf("%w: close cgroup.freeze: %v", ErrCPUMonitorFailed, cerr)
	}

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: wait for freeze confirmation: %w", ErrCPUMonitorFailed, err)
		}
		frozen, err := readCgroupFrozen(root)
		if err != nil {
			return fmt.Errorf("%w: read freeze confirmation: %w", ErrCPUMonitorFailed, err)
		}
		if frozen && ctx.Err() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func readCgroupFrozen(root *os.Root) (bool, error) {
	info, err := root.Lstat("cgroup.events")
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("cgroup.events must be a regular file")
	}
	file, err := root.Open("cgroup.events")
	if err != nil {
		return false, err
	}
	defer file.Close()

	const maxEventsBytes = 4 << 10
	data, err := io.ReadAll(io.LimitReader(file, maxEventsBytes+1))
	if err != nil {
		return false, err
	}
	if len(data) > maxEventsBytes {
		return false, fmt.Errorf("cgroup.events exceeds %d bytes", maxEventsBytes)
	}
	var found, frozen bool
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "frozen" {
			continue
		}
		if found || len(fields) != 2 || (fields[1] != "0" && fields[1] != "1") {
			return false, fmt.Errorf("invalid frozen entry in cgroup.events")
		}
		found, frozen = true, fields[1] == "1"
	}
	if !found {
		return false, fmt.Errorf("missing frozen entry in cgroup.events")
	}
	return frozen, nil
}

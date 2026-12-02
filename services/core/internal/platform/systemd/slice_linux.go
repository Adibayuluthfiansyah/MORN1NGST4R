//go:build linux

// Package systemd provides the Linux user-manager boundary for workload slices.
package systemd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	systemctl     = "/usr/bin/systemctl"
	systemdRun    = "/usr/bin/systemd-run"
	cgroupRoot    = "/sys/fs/cgroup"
	commandBudget = 5 * time.Second
)

var ErrSliceBinding = errors.New("systemd: workload slice binding unavailable or changed")

// SliceController operates on the current user's manager and uses fixed
// executables and arguments for slice lifecycle operations.
type SliceController struct {
	uid int
	run func(context.Context, string, ...string) (string, error)
}

func NewSliceController() (*SliceController, error) {
	uid := os.Geteuid()
	if uid <= 0 {
		return nil, fmt.Errorf("%w: rootless user manager required", ErrSliceBinding)
	}
	runtimeDir := "/run/user/" + strconv.Itoa(uid)
	return &SliceController{uid: uid, run: func(ctx context.Context, binary string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, commandBudget)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{"LC_ALL=C", "XDG_RUNTIME_DIR=" + runtimeDir, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus"}
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("systemd: %s %s: %w", filepath.Base(binary), args[1], err)
		}
		return string(out), nil
	}}, nil
}

func unitNames(key [32]byte) (slice, anchor string) {
	base := "morningstarm8" + hex.EncodeToString(key[:])
	return base + ".slice", base + ".service"
}

func anchorDescription(slice string) string { return "Morningstar M8 anchor for " + slice }

// Prepare creates or recovers the anchor for an already journaled attempt.
// The caller must serialize provisioning with its durable create intent.
func (c *SliceController) Prepare(ctx context.Context, key [32]byte) (Slice, error) {
	ref, found, err := c.Lookup(ctx, key)
	if err != nil || found {
		return ref, err
	}
	slice, anchor := unitNames(key)
	_, startErr := c.run(ctx, systemdRun, "--user", "--quiet", "--collect", "--no-ask-password",
		"--unit="+anchor, "--slice="+slice, "--description="+anchorDescription(slice),
		"--property=Type=exec", "/usr/bin/sleep", "infinity")
	// Recover an acknowledged or already committed unit by its manager state.
	ref, found, err = c.Lookup(ctx, key)
	if err != nil || !found {
		return Slice{}, errors.Join(ErrSliceBinding, startErr, err)
	}
	return ref, nil
}

// Lookup resolves the same binding from a fresh process. An unexpected unit
// or hierarchy is treated as ambiguous and never used for mutation.
func (c *SliceController) Lookup(ctx context.Context, key [32]byte) (Slice, bool, error) {
	if c == nil || c.uid <= 0 || c.run == nil || ctx == nil || key == ([32]byte{}) {
		return Slice{}, false, ErrSliceBinding
	}
	name, anchor := unitNames(key)
	a, err := c.show(ctx, anchor)
	if err != nil {
		return Slice{}, false, err
	}
	s, err := c.show(ctx, name)
	if err != nil {
		return Slice{}, false, err
	}
	if a["Id"] != anchor || s["Id"] != name {
		return Slice{}, false, ErrSliceBinding
	}
	// systemd synthesizes a slice on lookup even before it has a cgroup.
	if a["LoadState"] == "not-found" && a["ActiveState"] == "inactive" &&
		s["ActiveState"] == "inactive" && s["ControlGroup"] == "" &&
		(s["LoadState"] == "not-found" || (s["LoadState"] == "loaded" && s["FragmentPath"] == "")) {
		return Slice{}, false, nil
	}
	uid := strconv.Itoa(c.uid)
	path := "/user.slice/user-" + uid + ".slice/user@" + uid + ".service/" + name
	invocation := a["InvocationID"]
	invocationBytes, hexErr := hex.DecodeString(invocation)
	if a["LoadState"] != "loaded" || a["ActiveState"] != "active" || a["Transient"] != "yes" ||
		a["Description"] != anchorDescription(name) || hexErr != nil || len(invocationBytes) != 16 ||
		s["LoadState"] != "loaded" || s["ActiveState"] != "active" ||
		s["FragmentPath"] != "" || s["ControlGroup"] != path || a["ControlGroup"] != path+"/"+anchor {
		return Slice{}, false, ErrSliceBinding
	}
	return Slice{Name: name, Cgroup: path, InvocationID: invocation}, true, nil
}

func (c *SliceController) show(ctx context.Context, unit string) (map[string]string, error) {
	raw, err := c.run(ctx, systemctl, "--user", "show", "--no-pager",
		"--property=Id,Description,LoadState,ActiveState,Transient,InvocationID,ControlGroup,FragmentPath", unit)
	if err != nil {
		return nil, err
	}
	props := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return nil, ErrSliceBinding
		}
		if _, duplicate := props[key]; duplicate {
			return nil, ErrSliceBinding
		}
		props[key] = value
	}
	return props, nil
}

func (c *SliceController) verify(ctx context.Context, key [32]byte, ref Slice) error {
	current, found, err := c.Lookup(ctx, key)
	if err != nil {
		return err
	}
	if !found || current != ref {
		return ErrSliceBinding
	}
	return nil
}

// Freeze requests containment and independently checks the kernel read-back.
func (c *SliceController) Freeze(ctx context.Context, key [32]byte, ref Slice) error {
	if err := c.verify(ctx, key, ref); err != nil {
		return err
	}
	if _, err := c.run(ctx, systemctl, "--user", "freeze", "--no-ask-password", ref.Name); err != nil {
		return err
	}
	return c.VerifyFrozen(ctx, key, ref)
}

func (c *SliceController) VerifyFrozen(ctx context.Context, key [32]byte, ref Slice) error {
	if err := c.verify(ctx, key, ref); err != nil {
		return err
	}
	frozen, err := kernelFrozen(ref)
	if err != nil {
		return err
	}
	if !frozen {
		return ErrSliceBinding
	}
	return c.verify(ctx, key, ref)
}

func kernelFrozen(ref Slice) (bool, error) {
	data, err := os.ReadFile(filepath.Join(cgroupRoot, ref.Cgroup, "cgroup.events"))
	if err != nil {
		return false, fmt.Errorf("%w: read cgroup.events: %v", ErrSliceBinding, err)
	}
	var found, frozen bool
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "frozen ") {
			if found || (line != "frozen 0" && line != "frozen 1") {
				return false, ErrSliceBinding
			}
			found, frozen = true, line == "frozen 1"
		}
	}
	if !found {
		return false, ErrSliceBinding
	}
	return frozen, nil
}

// Release removes the anchor and its slice after the caller has proved
// terminal removal and fenced future use of the attempt. A remaining child
// cgroup other than the anchor prevents teardown.
func (c *SliceController) Release(ctx context.Context, key [32]byte, ref Slice) error {
	if err := c.verify(ctx, key, ref); err != nil {
		return err
	}
	_, anchor := unitNames(key)
	entries, err := os.ReadDir(filepath.Join(cgroupRoot, ref.Cgroup))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != anchor {
			return ErrSliceBinding
		}
	}
	if err := c.verify(ctx, key, ref); err != nil {
		return err
	}
	procs, err := os.ReadFile(filepath.Join(cgroupRoot, ref.Cgroup, "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(procs)) != "" {
		return ErrSliceBinding
	}
	frozen, err := kernelFrozen(ref)
	if err != nil {
		return err
	}
	// systemd refuses a stop job on a frozen unit. Only terminal teardown
	// may thaw, after confirming the slice has no remaining workload.
	if frozen {
		if _, err := c.run(ctx, systemctl, "--user", "thaw", "--no-ask-password", ref.Name); err != nil {
			return err
		}
	}
	if err := c.verify(ctx, key, ref); err != nil {
		return err
	}
	if _, err := c.run(ctx, systemctl, "--user", "stop", "--no-ask-password", anchor, ref.Name); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(cgroupRoot, ref.Cgroup)); !errors.Is(err, os.ErrNotExist) {
		return ErrSliceBinding
	}
	return nil
}

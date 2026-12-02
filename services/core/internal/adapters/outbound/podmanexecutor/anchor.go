package podmanexecutor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/systemd"
)

// AnchorController provisions and recovers a local systemd user slice.
type AnchorController interface {
	Prepare(context.Context, [32]byte) (systemd.Slice, error)
	Lookup(context.Context, [32]byte) (systemd.Slice, bool, error)
	Freeze(context.Context, [32]byte, systemd.Slice) error
	VerifyFrozen(context.Context, [32]byte, systemd.Slice) error
	Release(context.Context, [32]byte, systemd.Slice) error
}

func anchorKey(own containerexecutor.OwnershipBinding) [32]byte {
	// OwnershipBinding consists solely of named scalar fields.
	data, _ := json.Marshal(own)
	return sha256.Sum256(data)
}

func (e *Executor) PrepareAttemptAnchor(ctx context.Context, own containerexecutor.OwnershipBinding) (string, error) {
	if err := e.checkFence(own); err != nil {
		return "", err
	}
	if e.anchors == nil {
		if e.mockTransport {
			return "", nil
		}
		return "", fmt.Errorf("%w: systemd anchor controller required", ErrInvalidConfig)
	}
	ref, err := e.anchors.Prepare(ctx, anchorKey(own))
	if err != nil {
		return "", err
	}
	if ref.InvocationID == "" {
		return "", containerexecutor.ErrIdentityMismatch
	}
	return ref.InvocationID, nil
}

func (e *Executor) lookupBoundAnchor(ctx context.Context, own containerexecutor.OwnershipBinding, invocation string) (systemd.Slice, error) {
	if e.anchors == nil {
		if e.mockTransport && invocation == "" {
			return systemd.Slice{}, nil
		}
		return systemd.Slice{}, fmt.Errorf("%w: systemd anchor controller required", ErrInvalidConfig)
	}
	if invocation == "" {
		return systemd.Slice{}, containerexecutor.ErrIdentityMismatch
	}
	ref, found, err := e.anchors.Lookup(ctx, anchorKey(own))
	if err != nil {
		return systemd.Slice{}, err
	}
	if !found || ref.Name == "" || ref.Cgroup == "" || ref.InvocationID != invocation {
		return systemd.Slice{}, containerexecutor.ErrIdentityMismatch
	}
	return ref, nil
}

func (e *Executor) verifyRunningAnchor(ctx context.Context, req containerexecutor.StartRequest, anchor systemd.Slice) error {
	status, data, err := e.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(req.InstanceID)+"/json", nil)
	if err != nil || status != http.StatusOK {
		return containerexecutor.ErrIdentityMismatch
	}
	var raw podmanInspectJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return containerexecutor.ErrIdentityMismatch
	}
	own, proved := parseOwnershipLabels(raw.Config.Labels)
	if !proved || own != req.Ownership || raw.ID != req.InstanceID || raw.HostConfig.CgroupParent != anchor.Name ||
		raw.State.CgroupPath != anchor.Cgroup+"/libpod-"+req.InstanceID+".scope" || raw.State.ConmonPid < 1 {
		return containerexecutor.ErrIdentityMismatch
	}
	data, err = os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", raw.State.ConmonPid))
	monitorGroup := strings.TrimPrefix(strings.TrimSpace(string(data)), "0::")
	if err != nil || !strings.HasPrefix(monitorGroup, "/") ||
		monitorGroup == anchor.Cgroup || strings.HasPrefix(monitorGroup, anchor.Cgroup+"/") {
		return containerexecutor.ErrIdentityMismatch
	}
	current, err := e.lookupBoundAnchor(ctx, req.Ownership, req.AnchorInvocationRef)
	if err != nil || current != anchor {
		return containerexecutor.ErrIdentityMismatch
	}
	return nil
}

// VerifyAndFreezeAttemptFence verifies the original durable anchor invocation,
// container ownership, backend generation, workload scope, and conmon placement
// outside the slice, then freezes the slice and confirms kernel read-back.
func (e *Executor) VerifyAndFreezeAttemptFence(ctx context.Context, req containerexecutor.FenceRequest) (containerexecutor.FenceProof, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.FenceProof{}, err
	}
	if strings.TrimSpace(req.InstanceID) == "" || strings.TrimSpace(req.AnchorInvocationRef) == "" {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	if e.anchors == nil {
		return containerexecutor.FenceProof{}, fmt.Errorf("%w: systemd anchor controller required", ErrInvalidConfig)
	}
	anchor, err := e.lookupBoundAnchor(ctx, req.Ownership, req.AnchorInvocationRef)
	if err != nil {
		return containerexecutor.FenceProof{}, err
	}
	status, data, err := e.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(req.InstanceID)+"/json", nil)
	if err != nil || status != http.StatusOK {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	var raw podmanInspectJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	own, proved := parseOwnershipLabels(raw.Config.Labels)
	if !proved || own != req.Ownership || raw.ID != req.InstanceID || raw.HostConfig.CgroupParent != anchor.Name {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	state := mapPodmanState(raw.State.Status)
	expectedScope := anchor.Cgroup + "/libpod-" + req.InstanceID + ".scope"
	if raw.State.CgroupPath != "" && raw.State.CgroupPath != expectedScope {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	if state == containerexecutor.StateRunning && (raw.State.CgroupPath != expectedScope || raw.State.ConmonPid < 1) {
		return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
	}
	if raw.State.ConmonPid > 0 {
		cgData, cgErr := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", raw.State.ConmonPid))
		if cgErr != nil {
			// If conmon already exited (ENOENT) and container is not running,
			// verify the slice is frozen below; if container is still running,
			// missing /proc/<pid>/cgroup fails closed.
			if state == containerexecutor.StateRunning || !os.IsNotExist(cgErr) {
				return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
			}
		} else {
			monitorGroup := strings.TrimPrefix(strings.TrimSpace(string(cgData)), "0::")
			if !strings.HasPrefix(monitorGroup, "/") ||
				monitorGroup == anchor.Cgroup || strings.HasPrefix(monitorGroup, anchor.Cgroup+"/") {
				return containerexecutor.FenceProof{}, containerexecutor.ErrIdentityMismatch
			}
		}
	}
	key := anchorKey(req.Ownership)
	if err := e.anchors.Freeze(ctx, key, anchor); err != nil {
		return containerexecutor.FenceProof{}, err
	}
	if err := e.anchors.VerifyFrozen(ctx, key, anchor); err != nil {
		return containerexecutor.FenceProof{}, err
	}
	return containerexecutor.FenceProof{
		Confirmed:           true,
		Ownership:           req.Ownership,
		InstanceID:          req.InstanceID,
		AnchorInvocationRef: req.AnchorInvocationRef,
		SliceName:           anchor.Name,
		SliceCgroup:         anchor.Cgroup,
		Frozen:              true,
		ConmonOutsideSlice:  true,
	}, nil
}

// VerifyAttemptFenceHeld re-verifies the exact original anchor invocation and
// kernel frozen state before evidence retention, removal, and terminal commit.
func (e *Executor) VerifyAttemptFenceHeld(ctx context.Context, req containerexecutor.FenceRequest) error {
	if err := e.checkFence(req.Ownership); err != nil {
		return err
	}
	if strings.TrimSpace(req.AnchorInvocationRef) == "" {
		return containerexecutor.ErrIdentityMismatch
	}
	if e.anchors == nil {
		return fmt.Errorf("%w: systemd anchor controller required", ErrInvalidConfig)
	}
	anchor, err := e.lookupBoundAnchor(ctx, req.Ownership, req.AnchorInvocationRef)
	if err != nil {
		return err
	}
	return e.anchors.VerifyFrozen(ctx, anchorKey(req.Ownership), anchor)
}

// ReleaseAttemptAnchor tears down the exact bound anchor slice only after the
// attempt has reached terminal state and future dispatch is fenced.
func (e *Executor) ReleaseAttemptAnchor(ctx context.Context, own containerexecutor.OwnershipBinding, anchorInvocationRef string) error {
	if err := e.checkFence(own); err != nil {
		return err
	}
	if e.anchors == nil {
		if e.mockTransport && anchorInvocationRef == "" {
			return nil
		}
		return fmt.Errorf("%w: systemd anchor controller required", ErrInvalidConfig)
	}
	if strings.TrimSpace(anchorInvocationRef) == "" {
		return containerexecutor.ErrIdentityMismatch
	}
	key := anchorKey(own)
	ref, found, err := e.anchors.Lookup(ctx, key)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if ref.InvocationID != anchorInvocationRef {
		return containerexecutor.ErrIdentityMismatch
	}
	return e.anchors.Release(ctx, key, ref)
}

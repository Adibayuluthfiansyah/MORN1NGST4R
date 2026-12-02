//go:build linux

package systemd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSliceRejectsReplacedAnchorBeforeFreeze(t *testing.T) {
	key := [32]byte{1}
	controller := SliceController{uid: 1234}
	name, anchor := unitNames(key)
	path := "/user.slice/user-1234.slice/user@1234.service/" + name
	controller.run = func(_ context.Context, binary string, args ...string) (string, error) {
		if binary != systemctl || len(args) < 2 || args[1] != "show" {
			t.Fatalf("unexpected mutation: %s %v", binary, args)
		}
		switch args[len(args)-1] {
		case name:
			return unitOutput(name, path, "", "", false), nil
		case anchor:
			return unitOutput(anchor, path+"/"+anchor, anchorDescription(name), strings.Repeat("b", 32), true), nil
		default:
			t.Fatalf("unexpected unit: %v", args)
			return "", nil
		}
	}
	ref := Slice{Name: name, Cgroup: path, InvocationID: strings.Repeat("a", 32)}
	if err := controller.Freeze(t.Context(), key, ref); err == nil {
		t.Fatal("a replaced anchor was accepted")
	}
}

func TestSliceUserManagerLifecycle(t *testing.T) {
	if os.Getenv("MORNINGSTAR_REQUIRE_SYSTEMD_SLICE_TESTS") != "1" {
		t.Skip("requires explicit opt-in to the local systemd user manager")
	}
	key := [32]byte{1, 2, 3}
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	creator := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSliceCreatorProcess$")
	creator.Env = append(os.Environ(), "MORNINGSTAR_TEST_SLICE_CREATOR="+hex.EncodeToString(key[:]))
	out, err := creator.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	creator.Stderr = os.Stderr
	if err := creator.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = creator.Process.Kill()
		_ = creator.Wait()
	})
	var ref Slice
	err = json.NewDecoder(out).Decode(&ref)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewSliceController()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := restarted.Release(ctx, key, ref); err != nil {
			t.Errorf("release exact test slice: %v", err)
		}
	})
	if err := creator.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := creator.Wait(); err == nil {
		t.Fatal("creator exited before the deliberate kill")
	}
	if got, found, err := restarted.Lookup(ctx, key); err != nil || !found || got != ref {
		t.Fatalf("lookup after creator process death = %+v, %v, %v", got, found, err)
	}
	if got, err := restarted.Prepare(ctx, key); err != nil || got != ref {
		t.Fatalf("repeat prepare = %+v, %v", got, err)
	}
	if err := restarted.Freeze(ctx, key, ref); err != nil {
		t.Fatal(err)
	}
	if err := restarted.VerifyFrozen(ctx, key, ref); err != nil {
		t.Fatal(err)
	}
}

func TestSliceCreatorProcess(t *testing.T) {
	raw := os.Getenv("MORNINGSTAR_TEST_SLICE_CREATOR")
	if raw == "" || os.Getenv("MORNINGSTAR_REQUIRE_SYSTEMD_SLICE_TESTS") != "1" {
		return
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		t.Fatal("invalid test slice key")
	}
	controller, err := NewSliceController()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := controller.Prepare(t.Context(), [32]byte(decoded))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(ref); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute)
}

func unitOutput(name, path, description, invocation string, transient bool) string {
	transientValue := "no"
	if transient {
		transientValue = "yes"
	}
	return fmt.Sprintf("Id=%s\nDescription=%s\nLoadState=loaded\nActiveState=active\nTransient=%s\nInvocationID=%s\nControlGroup=%s\n",
		name, description, transientValue, invocation, path)
}

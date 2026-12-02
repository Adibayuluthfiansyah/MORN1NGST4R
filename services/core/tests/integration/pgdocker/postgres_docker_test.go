// Package pgdocker_test verifies the optional D-67b PostgreSQL 18.7 Docker
// provisioning profile using a validated local rootless Docker Unix socket,
// disposable container and volume, private 0700 outer directory, 0770 group
// socket leaf and socket file, peer-only HBA authentication, zero TCP listener,
// zero passwords, all four least-privilege roles, forward migrations
// 00001-00023, real record persistence across container restart, verified
// label-checked cleanup, and external recovery marker generation mismatch
// detection (CC-15).
//
// Offline negative/cleanup unit tests in this package always run without a
// Docker daemon. The live disposable container test is opt-in: set
// MORNINGSTAR_REQUIRE_DOCKER_PG_TESTS=1 to execute against the pinned local
// rootless Docker PostgreSQL 18.7 image.
package pgdocker_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/recoverymarker"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/recovery"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const (
	pinnedPostgres18Image = "docker.io/library/postgres@sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3"
	validationLabelKey    = "dev.morningstar.validation"

	dockerShortTimeout = 10 * time.Second
	dockerOpTimeout    = 20 * time.Second
	dockerProbeTimeout = 2 * time.Second
)

var errCleanupUnverified = errors.New("pgdocker: cleanup unverified; session recorded for reconciliation")

type execFunc func(ctx context.Context, stdin io.Reader, args ...string) (string, error)

type dockerCLI struct {
	host   string
	execFn execFunc
}

func newDockerCLI(host string, customExec execFunc) *dockerCLI {
	if customExec != nil {
		return &dockerCLI{host: host, execFn: customExec}
	}
	return &dockerCLI{
		host: host,
		execFn: func(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", host}, args...)...)
			cmd.Stdin = stdin
			var out, errBuf bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errBuf
			if err := cmd.Run(); err != nil {
				return "", fmt.Errorf("docker %s failed: %w (stdout=%q stderr=%q)", strings.Join(args, " "), err, strings.TrimSpace(out.String()), strings.TrimSpace(errBuf.String()))
			}
			return strings.TrimSpace(out.String()), nil
		},
	}
}

func (c *dockerCLI) run(parent context.Context, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return c.execFn(ctx, nil, args...)
}

func (c *dockerCLI) runWithStdin(parent context.Context, timeout time.Duration, stdin io.Reader, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return c.execFn(ctx, stdin, args...)
}

// validateDockerSocketHost restricts the harness to the approved local
// user-owned rootless Docker Unix socket. Remote endpoints, TCP/SSH/HTTP
// schemes, rootful /var/run/docker.sock, symlinks, foreign-owned sockets, and
// world-accessible sockets are refused before any Docker command runs.
func validateDockerSocketHost(rawHost string, uid int, xdgRuntimeDir string) (string, error) {
	approved := []string{fmt.Sprintf("/run/user/%d/docker.sock", uid)}
	if xdg := strings.TrimSpace(xdgRuntimeDir); xdg != "" && filepath.IsAbs(xdg) && filepath.Clean(xdg) == xdg {
		if dfi, err := os.Lstat(xdg); err == nil && dfi.IsDir() && dfi.Mode()&os.ModeSymlink == 0 {
			if st, ok := dfi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && dfi.Mode().Perm()&0o077 == 0 {
				cand := filepath.Join(xdg, "docker.sock")
				if !slices.Contains(approved, cand) {
					approved = append(approved, cand)
				}
			}
		}
	}

	host := strings.TrimSpace(rawHost)
	if host == "" {
		host = "unix://" + approved[0]
	}
	if strings.ContainsAny(host, " \t\r\n") || !strings.HasPrefix(host, "unix://") {
		return "", fmt.Errorf("docker host %q refused: only local unix:// socket is permitted", host)
	}
	sockPath := strings.TrimPrefix(host, "unix://")
	if !filepath.IsAbs(sockPath) || filepath.Clean(sockPath) != sockPath {
		return "", fmt.Errorf("docker socket path %q refused: must be a clean absolute path", sockPath)
	}
	if !slices.Contains(approved, sockPath) {
		return "", fmt.Errorf("docker socket %q refused: not in approved user runtime paths %v", sockPath, approved)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return "", fmt.Errorf("docker socket %q stat failed: %w", sockPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("docker socket %q refused: symlink is not permitted", sockPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("docker socket %q refused: not a Unix domain socket", sockPath)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid {
		return "", fmt.Errorf("docker socket %q refused: not owned by uid %d", sockPath, uid)
	}
	if fi.Mode().Perm()&0o007 != 0 {
		return "", fmt.Errorf("docker socket %q refused: world-accessible mode %o", sockPath, fi.Mode().Perm())
	}
	return "unix://" + sockPath, nil
}

// verifyRootlessDaemon queries docker info with a bounded timeout and refuses
// any daemon that does not explicitly report rootless mode.
func verifyRootlessDaemon(ctx context.Context, cli *dockerCLI) error {
	out, err := cli.run(ctx, dockerShortTimeout, "info", "--format", "{{json .SecurityOptions}}")
	if err != nil {
		return fmt.Errorf("verify rootless docker daemon: %w", err)
	}
	var opts []string
	if err := json.Unmarshal([]byte(out), &opts); err != nil {
		return fmt.Errorf("parse docker SecurityOptions %q: %w", out, err)
	}
	for _, opt := range opts {
		if opt == "name=rootless" || opt == "rootless" || strings.HasPrefix(opt, "name=rootless,") {
			return nil
		}
	}
	return fmt.Errorf("docker daemon is not running in rootless mode (SecurityOptions=%v)", opts)
}

func prepareValidatedDockerClient(ctx context.Context, rawHost string, uid int, xdgRuntimeDir string, customExec execFunc) (*dockerCLI, error) {
	validatedHost, err := validateDockerSocketHost(rawHost, uid, xdgRuntimeDir)
	if err != nil {
		return nil, err
	}
	cli := newDockerCLI(validatedHost, customExec)
	if err := verifyRootlessDaemon(ctx, cli); err != nil {
		return nil, err
	}
	return cli, nil
}

func splitNonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if v := strings.TrimSpace(line); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// cleanupSession is the settled-create wrapper around cleanupSessionWithState.
func cleanupSession(cli *dockerCLI, sessionID, knownCID, knownVol, outerDir string) error {
	return cleanupSessionWithState(cli, sessionID, knownCID, knownVol, outerDir, true, true, nil)
}

// cleanupSessionWithState verifies session ownership labels before removing any
// container or volume (including resources whose create response was lost),
// removes outerDir, and fails if any cleanup command errors, any labeled
// resource remains afterward, or an unsettled timed-out container or volume
// create was not yet visible on the daemon (empty list alone does not prove
// create settled).
func cleanupSessionWithState(cli *dockerCLI, sessionID, knownCID, knownVol, outerDir string, containerCreateSettled, volumeCreateSettled bool, onPendingReconcile func(sessionID, reason string)) error {
	var errs []error
	bg := context.Background()
	filter := fmt.Sprintf("label=%s=%s", validationLabelKey, sessionID)

	// 1. Discover all containers belonging to this session (catches lost create responses).
	cids := []string{}
	if listed, err := cli.run(bg, dockerShortTimeout, "container", "ls", "-aq", "--no-trunc", "--filter", filter); err != nil {
		errs = append(errs, fmt.Errorf("list session containers: %w", err))
	} else {
		cids = append(cids, splitNonEmptyLines(listed)...)
	}
	if knownCID != "" && !slices.Contains(cids, knownCID) {
		cids = append(cids, knownCID)
	}

	foundOwnedContainer := false
	for _, id := range cids {
		lbl, err := cli.run(bg, dockerShortTimeout, "container", "inspect", "--format", fmt.Sprintf(`{{ index .Config.Labels %q }}`, validationLabelKey), id)
		if err != nil {
			errs = append(errs, fmt.Errorf("inspect container %s ownership label: %w", id, err))
			continue
		}
		if lbl != sessionID {
			errs = append(errs, fmt.Errorf("refusing to remove container %s: label %q != session %q", id, lbl, sessionID))
			continue
		}
		foundOwnedContainer = true
		running, rerr := cli.run(bg, dockerShortTimeout, "container", "inspect", "--format", "{{.State.Running}}", id)
		if rerr != nil {
			errs = append(errs, fmt.Errorf("inspect container %s running state: %w", id, rerr))
		} else if running == "true" {
			if _, serr := cli.run(bg, dockerOpTimeout, "container", "stop", "--time", "5", id); serr != nil {
				errs = append(errs, fmt.Errorf("stop container %s: %w", id, serr))
			}
		}
		if _, rmErr := cli.run(bg, dockerOpTimeout, "container", "rm", "--volumes", id); rmErr != nil {
			errs = append(errs, fmt.Errorf("remove container %s: %w", id, rmErr))
		}
	}

	// 2. Discover and label-verify all session volumes before removal.
	vols := []string{}
	if listed, err := cli.run(bg, dockerShortTimeout, "volume", "ls", "-q", "--filter", filter); err != nil {
		errs = append(errs, fmt.Errorf("list session volumes: %w", err))
	} else {
		vols = append(vols, splitNonEmptyLines(listed)...)
	}
	if knownVol != "" && !slices.Contains(vols, knownVol) {
		// Only inspect/remove knownVol if it still exists.
		if _, ierr := cli.run(bg, dockerShortTimeout, "volume", "inspect", knownVol); ierr == nil {
			vols = append(vols, knownVol)
		}
	}
	foundOwnedVolume := false
	for _, v := range vols {
		lbl, err := cli.run(bg, dockerShortTimeout, "volume", "inspect", "--format", fmt.Sprintf(`{{ index .Labels %q }}`, validationLabelKey), v)
		if err != nil {
			errs = append(errs, fmt.Errorf("inspect volume %s ownership label: %w", v, err))
			continue
		}
		if lbl != sessionID {
			errs = append(errs, fmt.Errorf("refusing to remove volume %s: label %q != session %q", v, lbl, sessionID))
			continue
		}
		foundOwnedVolume = true
		if _, rmErr := cli.run(bg, dockerOpTimeout, "volume", "rm", "-f", v); rmErr != nil {
			errs = append(errs, fmt.Errorf("remove volume %s: %w", v, rmErr))
		}
	}

	// 3. Remove temporary host socket directory and verify absence.
	if outerDir != "" {
		if err := os.RemoveAll(outerDir); err != nil {
			errs = append(errs, fmt.Errorf("remove temp dir %s: %w", outerDir, err))
		} else if _, err := os.Stat(outerDir); !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("temp dir %s still exists after cleanup (stat err=%v)", outerDir, err))
		}
	}

	// 4. Verify zero labeled containers or volumes remain on the daemon.
	if remC, err := cli.run(bg, dockerShortTimeout, "container", "ls", "-aq", "--no-trunc", "--filter", filter); err != nil {
		errs = append(errs, fmt.Errorf("post-cleanup verify containers: %w", err))
	} else if len(splitNonEmptyLines(remC)) > 0 {
		errs = append(errs, fmt.Errorf("leftover session containers remain after cleanup: %q", remC))
	}
	if remV, err := cli.run(bg, dockerShortTimeout, "volume", "ls", "-q", "--filter", filter); err != nil {
		errs = append(errs, fmt.Errorf("post-cleanup verify volumes: %w", err))
	} else if len(splitNonEmptyLines(remV)) > 0 {
		errs = append(errs, fmt.Errorf("leftover session volumes remain after cleanup: %q", remV))
	}

	// 5. An empty list does NOT prove a timed-out container or volume create
	// settled on the daemon; record sessionID for later reconciliation and fail closed.
	if !containerCreateSettled && !foundOwnedContainer {
		if onPendingReconcile != nil {
			onPendingReconcile(sessionID, "container_create_unsettled")
		}
		errs = append(errs, fmt.Errorf("%w: session %q container create did not settle before cleanup", errCleanupUnverified, sessionID))
	}
	if !volumeCreateSettled && !foundOwnedVolume {
		if onPendingReconcile != nil {
			onPendingReconcile(sessionID, "volume_create_unsettled")
		}
		errs = append(errs, fmt.Errorf("%w: session %q volume create did not settle before cleanup", errCleanupUnverified, sessionID))
	}

	return errors.Join(errs...)
}

func verifySocketPermissions(t *testing.T, outerDir, socketDir string, uid, gid int) {
	t.Helper()
	ofi, err := os.Lstat(outerDir)
	if err != nil {
		t.Fatalf("Lstat outerDir: %v", err)
	}
	ost, ok := ofi.Sys().(*syscall.Stat_t)
	if !ok || !ofi.IsDir() || ofi.Mode()&os.ModeSymlink != 0 || int(ost.Uid) != uid || int(ost.Gid) != gid || ofi.Mode().Perm() != 0o700 {
		t.Fatalf("outerDir = (dir=%v uid=%d gid=%d mode=%o), want dir %d:%d 0700", ofi.IsDir(), ost.Uid, ost.Gid, ofi.Mode().Perm(), uid, gid)
	}

	sdi, err := os.Lstat(socketDir)
	if err != nil {
		t.Fatalf("Lstat socketDir: %v", err)
	}
	sdst, ok := sdi.Sys().(*syscall.Stat_t)
	if !ok || !sdi.IsDir() || sdi.Mode()&os.ModeSymlink != 0 || int(sdst.Uid) != uid || int(sdst.Gid) != gid || sdi.Mode().Perm() != 0o770 {
		t.Fatalf("socketDir = (dir=%v uid=%d gid=%d mode=%o), want dir %d:%d 0770", sdi.IsDir(), sdst.Uid, sdst.Gid, sdi.Mode().Perm(), uid, gid)
	}

	sockFile := filepath.Join(socketDir, ".s.PGSQL.5432")
	sfi, err := os.Lstat(sockFile)
	if err != nil {
		t.Fatalf("Lstat socket file %s: %v", sockFile, err)
	}
	sfst, ok := sfi.Sys().(*syscall.Stat_t)
	if !ok || sfi.Mode()&os.ModeSocket == 0 || sfi.Mode()&os.ModeSymlink != 0 || int(sfst.Gid) != gid || sfi.Mode().Perm() != 0o770 {
		t.Fatalf("socket file = (socket=%v gid=%d mode=%o), want socket gid=%d mode=0770", sfi.Mode()&os.ModeSocket != 0, sfst.Gid, sfi.Mode().Perm(), gid)
	}
}

func verifyActiveHBAAndListener(t *testing.T, cli *dockerCLI, cid string) {
	t.Helper()
	out, err := cli.run(t.Context(), dockerShortTimeout, "container", "exec", cid,
		"psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-At", "-h", "/m8-peer", "-d", "postgres", "-U", "postgres",
		"-c", "SELECT current_setting('listen_addresses') = '', current_setting('unix_socket_permissions');",
		"-c", "SELECT type, auth_method, coalesce(error, '') FROM pg_hba_file_rules ORDER BY rule_number;",
	)
	if err != nil {
		t.Fatalf("verify active HBA/listener: %v", err)
	}
	lines := splitNonEmptyLines(out)
	if len(lines) != 2 || lines[0] != "t|0770" || lines[1] != "local|peer|" {
		t.Fatalf("active PostgreSQL settings/HBA = %q, want ['t|0770', 'local|peer|']", lines)
	}
}

func waitReady(t *testing.T, cli *dockerCLI, cid string) {
	t.Helper()
	for i := 0; i < 30; i++ {
		if _, err := cli.run(t.Context(), dockerProbeTimeout, "container", "exec", cid, "pg_isready", "-q", "-h", "/m8-peer", "-d", "postgres", "-U", "postgres"); err == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	logs, _ := cli.run(context.Background(), dockerShortTimeout, "logs", cid)
	t.Fatalf("postgres container %s did not become ready in time\nlogs:\n%s", cid, logs)
}

func openRolePool(t *testing.T, socketDir string, role persistence.Role) *pgxpool.Pool {
	t.Helper()
	pool, err := persistence.NewPool(t.Context(), socketDir, role, 4)
	if err != nil {
		t.Fatalf("NewPool(%s): %v", role, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// --- Offline unit tests (always run, zero daemon required) ---

// Finding 1 (High): invalid endpoints and non-rootless daemons are refused
// before any mutating Docker command can execute.
func TestDockerEndpointAndRootlessValidationZeroMutations(t *testing.T) {
	uid := os.Getuid()
	tmpRuntime := t.TempDir()
	if err := os.Chmod(tmpRuntime, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpRuntime, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(tmpRuntime, "link.sock")
	if err := os.Symlink(sockPath, symlinkPath); err != nil {
		t.Fatal(err)
	}

	mutating := func(args []string) bool {
		if len(args) == 0 {
			return false
		}
		return args[0] != "info"
	}

	invalidHosts := []struct {
		name string
		host string
	}{
		{"tcp endpoint", "tcp://127.0.0.1:2375"},
		{"http endpoint", "http://localhost:2375"},
		{"ssh endpoint", "ssh://root@127.0.0.1"},
		{"rootful system socket", "unix:///var/run/docker.sock"},
		{"unapproved tmp socket", "unix:///tmp/not-approved.sock"},
		{"symlink socket", "unix://" + symlinkPath},
		{"bare path without unix scheme", sockPath},
	}

	for _, tc := range invalidHosts {
		t.Run(tc.name, func(t *testing.T) {
			called := 0
			mutations := 0
			cli, err := prepareValidatedDockerClient(t.Context(), tc.host, uid, tmpRuntime, func(_ context.Context, _ io.Reader, args ...string) (string, error) {
				called++
				if mutating(args) {
					mutations++
				}
				return `["name=rootless"]`, nil
			})
			if err == nil || cli != nil {
				t.Fatalf("prepareValidatedDockerClient(%q) = (%v, %v), want error", tc.host, cli, err)
			}
			if called != 0 || mutations != 0 {
				t.Fatalf("invalid endpoint %q triggered docker calls=%d mutations=%d, want 0/0", tc.host, called, mutations)
			}
		})
	}

	t.Run("rootful daemon SecurityOptions refused with zero mutations", func(t *testing.T) {
		mutations := 0
		cli, err := prepareValidatedDockerClient(t.Context(), "unix://"+sockPath, uid, tmpRuntime, func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			if mutating(args) {
				mutations++
			}
			return `["name=apparmor","name=seccomp,profile=builtin"]`, nil
		})
		if err == nil || cli != nil {
			t.Fatalf("rootful daemon = (%v, %v), want error", cli, err)
		}
		if mutations != 0 {
			t.Fatalf("rootful daemon triggered %d mutations, want 0", mutations)
		}
	})

	t.Run("valid user socket with rootless daemon succeeds", func(t *testing.T) {
		cli, err := prepareValidatedDockerClient(t.Context(), "unix://"+sockPath, uid, tmpRuntime, func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			if len(args) > 0 && args[0] == "info" {
				return `["name=seccomp","name=rootless","name=cgroupns"]`, nil
			}
			return "", errors.New("unexpected command")
		})
		if err != nil || cli == nil {
			t.Fatalf("valid rootless socket = (%v, %v), want success", cli, err)
		}
	})
}

// Finding 2 (Medium): cleanup verifies ownership labels even when container
// create response was lost, refuses mismatched labels, and fails when cleanup
// leaves resources behind.
func TestVerifiedCleanupHandlesLostCreateAndFailsOnLeftovers(t *testing.T) {
	sessionID := "m8-d67b-unit-1"

	t.Run("lost create response discovers and removes labeled container and volume", func(t *testing.T) {
		containers := map[string]string{"ctr-orphan-1": sessionID}
		volumes := map[string]string{"vol-orphan-1": sessionID}
		tmpDir := filepath.Join(t.TempDir(), "outer")
		if err := os.Mkdir(tmpDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cli := newDockerCLI("unix:///run/user/1000/docker.sock", func(ctx context.Context, _ io.Reader, args ...string) (string, error) {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				return "", errors.New("missing timeout deadline on docker command")
			}
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "container ls -aq"):
				var ids []string
				for id := range containers {
					ids = append(ids, id)
				}
				return strings.Join(ids, "\n"), nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "Config.Labels"):
				return containers[args[len(args)-1]], nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "State.Running"):
				return "true", nil
			case strings.HasPrefix(cmd, "container stop"):
				return args[len(args)-1], nil
			case strings.HasPrefix(cmd, "container rm"):
				delete(containers, args[len(args)-1])
				return args[len(args)-1], nil
			case strings.HasPrefix(cmd, "volume ls -q"):
				var vs []string
				for v := range volumes {
					vs = append(vs, v)
				}
				return strings.Join(vs, "\n"), nil
			case strings.Contains(cmd, "volume inspect") && strings.Contains(cmd, ".Labels"):
				return volumes[args[len(args)-1]], nil
			case strings.HasPrefix(cmd, "volume rm"):
				delete(volumes, args[len(args)-1])
				return args[len(args)-1], nil
			default:
				return "", fmt.Errorf("unexpected cmd: %s", cmd)
			}
		})
		// knownCID == "" simulates lost response from `docker container create`.
		if err := cleanupSession(cli, sessionID, "", "vol-orphan-1", tmpDir); err != nil {
			t.Fatalf("cleanupSession = %v, want nil", err)
		}
		if len(containers) != 0 || len(volumes) != 0 {
			t.Fatalf("leftover resources: containers=%v volumes=%v", containers, volumes)
		}
	})

	t.Run("mismatched ownership label refuses removal and fails cleanup", func(t *testing.T) {
		removed := false
		cli := newDockerCLI("unix:///run/user/1000/docker.sock", func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "container ls -aq"):
				return "ctr-foreign", nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "Config.Labels"):
				return "different-session", nil
			case strings.HasPrefix(cmd, "container rm"):
				removed = true
				return "", nil
			case strings.HasPrefix(cmd, "volume ls -q"):
				return "", nil
			default:
				return "", nil
			}
		})
		if err := cleanupSession(cli, sessionID, "", "", ""); err == nil {
			t.Fatal("cleanupSession with foreign label = nil, want error")
		}
		if removed {
			t.Fatal("container with mismatched label was removed")
		}
	})

	t.Run("leftover session resource after cleanup fails verification", func(t *testing.T) {
		cli := newDockerCLI("unix:///run/user/1000/docker.sock", func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "container ls -aq"):
				return "ctr-stuck", nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "Config.Labels"):
				return sessionID, nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "State.Running"):
				return "false", nil
			case strings.HasPrefix(cmd, "container rm"):
				return "", errors.New("busy")
			case strings.HasPrefix(cmd, "volume ls -q"):
				return "", nil
			default:
				return "", nil
			}
		})
		if err := cleanupSession(cli, sessionID, "ctr-stuck", "", ""); err == nil {
			t.Fatal("cleanupSession with stuck container = nil, want error")
		}
	})

	t.Run("timed-out create invisible during cleanup then completes late marks unverified and records session", func(t *testing.T) {
		// Foreign container MUST never be touched.
		containers := map[string]string{"ctr-foreign": "other-session"}
		createCompletedLate := false
		cli := newDockerCLI("unix:///run/user/1000/docker.sock", func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "container ls -aq"):
				var ids []string
				for id, lbl := range containers {
					if lbl == sessionID {
						ids = append(ids, id)
					}
				}
				return strings.Join(ids, "\n"), nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "Config.Labels"):
				return containers[args[len(args)-1]], nil
			case strings.Contains(cmd, "container inspect") && strings.Contains(cmd, "State.Running"):
				return "false", nil
			case strings.HasPrefix(cmd, "container rm"):
				delete(containers, args[len(args)-1])
				return args[len(args)-1], nil
			case strings.HasPrefix(cmd, "volume ls -q"):
				return "", nil
			default:
				return "", nil
			}
		})
		var pending []string
		err := cleanupSessionWithState(cli, sessionID, "", "", "", false, true, func(sid, _ string) {
			pending = append(pending, sid)
		})
		if !errors.Is(err, errCleanupUnverified) {
			t.Fatalf("cleanupSessionWithState with unsettled create = %v, want errCleanupUnverified", err)
		}
		if len(pending) != 1 || pending[0] != sessionID {
			t.Fatalf("recorded reconciliation sessions = %v, want [%s]", pending, sessionID)
		}
		if _, ok := containers["ctr-foreign"]; !ok {
			t.Fatal("foreign container was removed during unsettled cleanup")
		}

		// Deterministic late completion on daemon after initial empty list.
		createCompletedLate = true
		if createCompletedLate {
			containers["ctr-late-1"] = sessionID
		}
		if err := cleanupSessionWithState(cli, pending[0], "", "", "", true, true, nil); err != nil {
			t.Fatalf("reconciliation cleanup after late create = %v, want nil", err)
		}
		if _, stillThere := containers["ctr-late-1"]; stillThere {
			t.Fatal("late-created session container still exists after reconciliation")
		}
		if _, ok := containers["ctr-foreign"]; !ok {
			t.Fatal("foreign container was removed during reconciliation")
		}
	})

	t.Run("timed-out volume create invisible during cleanup then completes late marks unverified and records session", func(t *testing.T) {
		// Foreign volume MUST never be touched.
		volumes := map[string]string{"vol-foreign": "other-session"}
		cli := newDockerCLI("unix:///run/user/1000/docker.sock", func(_ context.Context, _ io.Reader, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "container ls -aq"):
				return "", nil
			case strings.HasPrefix(cmd, "volume ls -q"):
				var vs []string
				for v, lbl := range volumes {
					if lbl == sessionID {
						vs = append(vs, v)
					}
				}
				return strings.Join(vs, "\n"), nil
			case strings.Contains(cmd, "volume inspect") && strings.Contains(cmd, ".Labels"):
				return volumes[args[len(args)-1]], nil
			case strings.HasPrefix(cmd, "volume inspect"):
				if _, ok := volumes[args[len(args)-1]]; !ok {
					return "", errors.New("no such volume")
				}
				return args[len(args)-1], nil
			case strings.HasPrefix(cmd, "volume rm"):
				delete(volumes, args[len(args)-1])
				return args[len(args)-1], nil
			default:
				return "", nil
			}
		})
		var pending []string
		var reasons []string
		// Simulate volume create timed out (unsettled) and invisible during final cleanup check.
		err := cleanupSessionWithState(cli, sessionID, "", sessionID+"-pgdata", "", true, false, func(sid, reason string) {
			pending = append(pending, sid)
			reasons = append(reasons, reason)
		})
		if !errors.Is(err, errCleanupUnverified) {
			t.Fatalf("cleanupSessionWithState with unsettled volume create = %v, want errCleanupUnverified", err)
		}
		if len(pending) != 1 || pending[0] != sessionID || len(reasons) != 1 || reasons[0] != "volume_create_unsettled" {
			t.Fatalf("recorded reconciliation = (%v, %v), want ([%s], [volume_create_unsettled])", pending, reasons, sessionID)
		}
		if _, ok := volumes["vol-foreign"]; !ok {
			t.Fatal("foreign volume was removed during unsettled volume cleanup")
		}

		// Deterministic late volume creation on daemon after final cleanup check.
		volumes[sessionID+"-pgdata"] = sessionID
		if err := cleanupSessionWithState(cli, pending[0], "", "", "", true, true, nil); err != nil {
			t.Fatalf("reconciliation cleanup after late volume create = %v, want nil", err)
		}
		if _, stillThere := volumes[sessionID+"-pgdata"]; stillThere {
			t.Fatal("late-created session volume still exists after reconciliation")
		}
		if _, ok := volumes["vol-foreign"]; !ok {
			t.Fatal("foreign volume was removed during reconciliation")
		}
	})
}

// --- Live opt-in D-67b Docker PostgreSQL 18.7 integration test ---

func TestPostgresDockerProfileRestartRolesAndRecoveryMarker(t *testing.T) {
	if os.Getenv("MORNINGSTAR_REQUIRE_DOCKER_PG_TESTS") != "1" {
		t.Skip("MORNINGSTAR_REQUIRE_DOCKER_PG_TESTS=1 not set; skipping opt-in D-67b Docker PostgreSQL 18.7 profile test")
	}

	uid := os.Getuid()
	gid := os.Getgid()
	cli, err := prepareValidatedDockerClient(t.Context(), os.Getenv("MORNINGSTAR_DOCKER_HOST"), uid, os.Getenv("XDG_RUNTIME_DIR"), nil)
	if err != nil {
		t.Fatalf("daemon pre-flight validation failed (zero mutations): %v", err)
	}

	sessionID := "m8-d67b-int-" + randomHex(t, 4)
	volName := sessionID + "-pgdata"

	outerDir, err := os.MkdirTemp("/tmp", "m8-pgdocker.")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(outerDir, "socket")
	if err := os.Mkdir(socketDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketDir, 0o770); err != nil {
		t.Fatal(err)
	}

	var (
		cid                     string
		volCreateDispatched     bool
		volCreateSettled        bool
		containerCreateDispatch bool
		containerCreateSettled  bool
	)
	t.Cleanup(func() {
		ctrSettled := !containerCreateDispatch || containerCreateSettled
		volSettled := !volCreateDispatched || volCreateSettled
		if cerr := cleanupSessionWithState(cli, sessionID, cid, volName, outerDir, ctrSettled, volSettled, func(sid, reason string) {
			t.Logf("RECONCILIATION REQUIRED: session=%s reason=%s label=%s=%s", sid, reason, validationLabelKey, sid)
		}); cerr != nil {
			t.Errorf("verified session cleanup failed: %v", cerr)
		}
	})

	volCreateDispatched = true
	if _, err := cli.run(t.Context(), dockerShortTimeout, "volume", "create", "--label", validationLabelKey+"="+sessionID, volName); err != nil {
		t.Fatalf("volume create: %v", err)
	}
	volCreateSettled = true

	// Entrypoint initializes PGDATA on first boot only; subsequent restarts
	// reuse the persisted volume without re-initializing.
	const bootScript = `
set -Eeuo pipefail
umask 077
if [ ! -f "$PGDATA/PG_VERSION" ]; then
  initdb -D "$PGDATA" --username=postgres --auth-local=peer --auth-host=reject --encoding=UTF8 --no-locale
  printf "local all all peer map=m8_probe\n" > "$PGDATA/pg_hba.conf"
  printf "m8_probe postgres postgres\nm8_probe root ms_migrator\nm8_probe root ms_api\nm8_probe root ms_worker\nm8_probe root ms_retention\n" > "$PGDATA/pg_ident.conf"
fi
exec postgres -D "$PGDATA" \
  -c "listen_addresses=" \
  -c "unix_socket_directories=/m8-peer" \
  -c unix_socket_permissions=0770 \
  -c shared_buffers=16MB \
  -c max_connections=16
`

	containerCreateDispatch = true
	cid, err = cli.run(t.Context(), dockerOpTimeout,
		"container", "create",
		"--pull", "never",
		"--platform", "linux/amd64",
		"--label", validationLabelKey+"="+sessionID,
		"--name", sessionID,
		"--network", "none",
		"--user", "999:0",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges=true",
		"--pids-limit", "64",
		"--memory", "256m",
		"--memory-swap", "256m",
		"--cpus", "0.75",
		"--ipc", "private",
		"--cgroupns", "private",
		"--shm-size", "16m",
		"--restart", "no",
		"--log-driver", "local",
		"--log-opt", "max-size=1m",
		"--log-opt", "max-file=1",
		"--log-opt", "compress=false",
		"--mount", "type=bind,src="+socketDir+",dst=/m8-peer,bind-propagation=rprivate",
		"--mount", "type=volume,src="+volName+",dst=/var/lib/postgresql",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
		"--entrypoint", "/bin/bash",
		pinnedPostgres18Image,
		"-euc", bootScript,
	)
	if err != nil {
		t.Fatalf("container create: %v", err)
	}
	containerCreateSettled = true
	if _, err := cli.run(t.Context(), dockerOpTimeout, "container", "start", cid); err != nil {
		t.Fatalf("container start: %v", err)
	}
	waitReady(t, cli, cid)

	// 1. Verify outer dir (0700), socket leaf dir (0770), socket file (0770),
	// zero TCP listener, and peer-only active pg_hba_file_rules.
	verifySocketPermissions(t, outerDir, socketDir, uid, gid)
	verifyActiveHBAAndListener(t, cli, cid)

	// 2. Bootstrap the four least-privilege login roles and morningstar DB.
	bootstrapSQL := `
CREATE ROLE ms_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE ms_api       LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE ms_worker    LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE ms_retention LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE morningstar OWNER ms_migrator ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE morningstar FROM PUBLIC;
GRANT CONNECT ON DATABASE morningstar TO ms_api, ms_worker, ms_retention;
`
	if _, err := cli.runWithStdin(t.Context(), dockerOpTimeout, strings.NewReader(bootstrapSQL),
		"container", "exec", "-i", cid,
		"psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-h", "/m8-peer", "-d", "postgres", "-U", "postgres",
	); err != nil {
		t.Fatalf("bootstrap roles/db: %v", err)
	}

	// 3. Verify host superuser login is rejected specifically by PostgreSQL peer
	// authentication (SQLSTATE 28000), distinct from any socket/connection error.
	suCfg, err := pgx.ParseConfig("host=" + socketDir + " user=postgres dbname=postgres sslmode=disable require_auth=none passfile=/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	suConn, suErr := pgx.ConnectConfig(t.Context(), suCfg)
	if suErr == nil {
		_ = suConn.Close(t.Context())
		t.Fatal("host connection as superuser postgres succeeded, want peer auth rejection (28000)")
	}
	var pgErr *pgconn.PgError
	if !errors.As(suErr, &pgErr) || pgErr.Code != "28000" || !strings.Contains(pgErr.Message, `Peer authentication failed for user "postgres"`) {
		t.Fatalf("host superuser rejection = %v (pgErr=%+v), want SQLSTATE 28000 Peer authentication failed", suErr, pgErr)
	}

	// 4. Apply forward migrations 00001-00023 via Goose over Unix socket as ms_migrator.
	migCfg, err := pgx.ParseConfig("host=" + socketDir + " user=ms_migrator dbname=morningstar sslmode=disable require_auth=none passfile=/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	migDB := stdlib.OpenDB(*migCfg)
	defer migDB.Close()
	migrationsDir := filepath.Join("..", "..", "..", "migrations")
	provider, err := goose.NewProvider(goose.DialectPostgres, migDB, os.DirFS(migrationsDir))
	if err != nil {
		t.Fatalf("goose.NewProvider: %v", err)
	}
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatalf("goose Up: %v", err)
	}

	// 5. Write a real persisted sentinel record via ms_worker BEFORE restart,
	// and initialize the external recovery marker (CC-15).
	sentinelID := "00000000-0000-4000-8000-" + randomHex(t, 6)
	sentinelDetail := fmt.Sprintf(`{"session":%q}`, sessionID)
	workerPool1 := openRolePool(t, socketDir, persistence.RoleWorker)
	if _, err := workerPool1.Exec(t.Context(), `
		INSERT INTO morningstar.audit_events (id, actor_kind, actor_ref, action, outcome, detail)
		VALUES ($1, 'worker', 'd67b-restart-probe', 'd67b.restart_sentinel', 'success', $2::jsonb)`,
		sentinelID, sentinelDetail,
	); err != nil {
		t.Fatalf("insert pre-restart sentinel audit_events row: %v", err)
	}
	workerPool1.Close()

	markerDir := filepath.Join(t.TempDir(), "state")
	mStore, err := recoverymarker.New(markerDir)
	if err != nil {
		t.Fatalf("recoverymarker.New: %v", err)
	}
	apiPool1 := openRolePool(t, socketDir, persistence.RoleAPI)
	svc1 := recovery.NewService(recovery.Deps{
		Markers: mStore,
		Repo:    persistence.NewRecovery(apiPool1),
		NewID:   func() string { return "00000000-0000-4000-8000-" + randomHex(t, 6) },
		Now:     time.Now,
	})
	st1, err := svc1.Check(t.Context())
	if err != nil || st1.Required {
		t.Fatalf("pre-restart recovery.Check = (%+v, %v), want Required=false", st1, err)
	}
	apiPool1.Close()
	migDB.Close()

	// 6. Restart the PostgreSQL container against the SAME disposable volume.
	if _, err := cli.run(t.Context(), dockerOpTimeout, "container", "stop", "--time", "5", cid); err != nil {
		t.Fatalf("container stop: %v", err)
	}
	if _, err := cli.run(t.Context(), dockerOpTimeout, "container", "start", cid); err != nil {
		t.Fatalf("container start: %v", err)
	}
	waitReady(t, cli, cid)

	// 7. Re-verify permissions, active peer-only HBA, migrations 00023, real
	// persisted sentinel record, and least-privilege role boundaries after restart.
	verifySocketPermissions(t, outerDir, socketDir, uid, gid)
	verifyActiveHBAAndListener(t, cli, cid)

	migPool2 := openRolePool(t, socketDir, persistence.RoleMigrator)
	var (
		maxVer     int64
		hasJournal bool
		hasEvMeta  bool
	)
	if err := migPool2.QueryRow(t.Context(), `
		SELECT (SELECT max(version_id) FROM public.goose_db_version WHERE is_applied),
		       to_regclass('morningstar.container_attempt_journals') IS NOT NULL,
		       to_regclass('morningstar.container_attempt_evidence') IS NOT NULL`).Scan(&maxVer, &hasJournal, &hasEvMeta); err != nil {
		t.Fatalf("post-restart schema check: %v", err)
	}
	if maxVer != 23 || !hasJournal || !hasEvMeta {
		t.Fatalf("post-restart state: maxVer=%d hasJournal=%v hasEvMeta=%v", maxVer, hasJournal, hasEvMeta)
	}

	// Read back the exact pre-restart sentinel row via ms_worker.
	workerPool2 := openRolePool(t, socketDir, persistence.RoleWorker)
	var gotActorKind, gotActorRef, gotAction, gotOutcome, gotSession string
	if err := workerPool2.QueryRow(t.Context(), `
		SELECT actor_kind, actor_ref, action, outcome, detail->>'session'
		  FROM morningstar.audit_events
		 WHERE id = $1`, sentinelID).Scan(&gotActorKind, &gotActorRef, &gotAction, &gotOutcome, &gotSession); err != nil {
		t.Fatalf("read back pre-restart sentinel row after restart: %v", err)
	}
	if gotActorKind != "worker" || gotActorRef != "d67b-restart-probe" || gotAction != "d67b.restart_sentinel" || gotOutcome != "success" || gotSession != sessionID {
		t.Fatalf("sentinel row after restart = (%q,%q,%q,%q,%q), want exact match for session %q", gotActorKind, gotActorRef, gotAction, gotOutcome, gotSession, sessionID)
	}

	// Verify all four roles connect via Unix socket and are non-superuser.
	for _, role := range []persistence.Role{persistence.RoleMigrator, persistence.RoleAPI, persistence.RoleWorker, persistence.RoleRetention} {
		p := openRolePool(t, socketDir, role)
		var unixOnly, nonSuper bool
		if err := p.QueryRow(t.Context(), `SELECT inet_client_addr() IS NULL, (SELECT NOT rolsuper FROM pg_roles WHERE rolname = current_user)`).Scan(&unixOnly, &nonSuper); err != nil {
			t.Fatalf("role %s query after restart: %v", role, err)
		}
		if !unixOnly || !nonSuper {
			t.Fatalf("role %s: unixOnly=%v nonSuper=%v, want true/true", role, unixOnly, nonSuper)
		}
	}

	// Verify inter-role least-privilege boundaries on 00021 tables after restart.
	var wIns, wUpd, wDel bool
	if err := workerPool2.QueryRow(t.Context(), `
		SELECT has_table_privilege(current_user, 'morningstar.container_attempt_journals', 'INSERT'),
		       has_table_privilege(current_user, 'morningstar.container_attempt_journals', 'UPDATE'),
		       has_table_privilege(current_user, 'morningstar.container_attempt_journals', 'DELETE')`).Scan(&wIns, &wUpd, &wDel); err != nil {
		t.Fatal(err)
	}
	if !wIns || !wUpd || wDel {
		t.Fatalf("ms_worker journal privileges = (ins=%v upd=%v del=%v), want (true, true, false)", wIns, wUpd, wDel)
	}

	apiPool2 := openRolePool(t, socketDir, persistence.RoleAPI)
	var apiInsJournal bool
	if err := apiPool2.QueryRow(t.Context(), `SELECT has_table_privilege(current_user, 'morningstar.container_attempt_journals', 'INSERT')`).Scan(&apiInsJournal); err != nil {
		t.Fatal(err)
	}
	if apiInsJournal {
		t.Fatal("ms_api must NOT have INSERT privilege on container_attempt_journals")
	}

	retPool := openRolePool(t, socketDir, persistence.RoleRetention)
	var retSelEv, retInsEv bool
	if err := retPool.QueryRow(t.Context(), `
		SELECT has_table_privilege(current_user, 'morningstar.container_attempt_evidence', 'SELECT'),
		       has_table_privilege(current_user, 'morningstar.container_attempt_evidence', 'INSERT')`).Scan(&retSelEv, &retInsEv); err != nil {
		t.Fatal(err)
	}
	if !retSelEv || retInsEv {
		t.Fatalf("ms_retention evidence privileges = (sel=%v ins=%v), want (true, false)", retSelEv, retInsEv)
	}

	// 8. External recovery marker check after normal restart, followed by
	// external marker generation mismatch detection test (CC-15). Note: this
	// tests mismatch detection by advancing the external marker generation; it
	// is NOT a full volume backup/restore test.
	mStore2, err := recoverymarker.New(markerDir)
	if err != nil {
		t.Fatal(err)
	}
	svc2 := recovery.NewService(recovery.Deps{
		Markers: mStore2,
		Repo:    persistence.NewRecovery(apiPool2),
		NewID:   func() string { return "00000000-0000-4000-8000-" + randomHex(t, 6) },
		Now:     time.Now,
	})
	st2, err := svc2.Check(t.Context())
	if err != nil || st2.Required {
		t.Fatalf("post-restart recovery.Check = (%+v, %v), want Required=false", st2, err)
	}

	marker, err := mStore2.Read(t.Context())
	if err != nil {
		t.Fatalf("Read marker: %v", err)
	}
	marker.Generation++
	if err := mStore2.Replace(t.Context(), outbound.RecoveryMarker{
		InstanceID:     marker.InstanceID,
		Generation:     marker.Generation,
		AuditWatermark: marker.AuditWatermark,
		WrittenAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Replace marker for generation mismatch detection test: %v", err)
	}
	svc3 := recovery.NewService(recovery.Deps{
		Markers: mStore2,
		Repo:    persistence.NewRecovery(apiPool2),
		NewID:   func() string { return "00000000-0000-4000-8000-" + randomHex(t, 6) },
		Now:     time.Now,
	})
	st3, err := svc3.Check(t.Context())
	if err != nil {
		t.Fatalf("mismatch recovery.Check error = %v", err)
	}
	if !st3.Required {
		t.Fatalf("recovery.Check after external marker generation bump = %+v, want Required=true", st3)
	}
	if err := svc3.ClaimsAllowed(); err == nil {
		t.Fatal("ClaimsAllowed() = nil during external marker generation mismatch, want refusal")
	}
}

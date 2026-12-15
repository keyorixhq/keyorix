//go:build e2e && unix

package harness

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Orphaned replicas (#5559 follow-up).
//
// A fuzz worker that is SIGKILLed or OOM-killed never reaches its TestMain teardown, so the
// servers it started keep running (ports, databases, RAM disk) and the replacement worker
// starts three more. Nothing in-process can fix that, so the harness works from the outside:
//
//   - every server is started in its OWN process group (Setpgid), so one kill(-pgid) reaches
//     the server and anything it forked, and a terminal Ctrl-C no longer reaches it behind our
//     back (the signal handler below takes over that job);
//   - every group is recorded in a per-process registry file, together with the owner's pid and
//     start time;
//   - the first server this process starts reaps the groups of registry files whose owner is
//     dead. A live owner (a sibling fuzz worker, another test binary) is never touched.
//
// Only what the harness itself registered is ever killed, never by name pattern, and a pid is
// only trusted together with its start time, so a recycled pid is skipped.
//
// Limit, stated on purpose: orphans live until the NEXT harness process starts a server on the
// same registry (the coordinator's replacement worker does that within seconds). There is no
// portable parent-death signal for macOS, and Linux Pdeathsig fires when the creating THREAD
// exits, which Go does not keep alive.

// registryEnv overrides the registry directory (tests use it; default: a per-user directory
// under os.TempDir).
const registryEnv = "KEYORIX_E2E_PROC_REGISTRY"

var (
	regMu     sync.Mutex
	regFile   *os.File           // this process's registry file, created on first use
	ownGroups = map[int]string{} // process groups this process started and has not stopped -> leader start time

	reapOnce   sync.Once
	signalOnce sync.Once
)

func registryDir() string {
	if d := os.Getenv(registryEnv); d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "keyorix-e2e-procs-"+strconv.Itoa(os.Getuid()))
}

// setNewProcessGroup makes cmd the leader of a new process group.
func setNewProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// prepareServerStart runs once-per-process work before the first server starts: reap the
// replicas of dead harness processes, and arrange for this process's own servers to die with a
// terminal signal.
func prepareServerStart() {
	reapOnce.Do(reapStaleProcessGroups)
	signalOnce.Do(installSignalCleanup)
}

// ReapOrphanedServers kills the servers of harness processes that have died, as a start of the
// next server would. TestMain calls it after m.Run: a `go test -fuzz` coordinator whose worker
// was SIGKILLed reports the failure and exits without ever starting a replacement worker, so
// nothing else would run the reaper until the next session.
func ReapOrphanedServers() { reapStaleProcessGroups() }

// trackProcessGroup records the freshly started cmd (a group leader) in the registry.
func trackProcessGroup(cmd *exec.Cmd) {
	pid := cmd.Process.Pid
	start, _ := processStart(pid)
	regMu.Lock()
	defer regMu.Unlock()
	ownGroups[pid] = start
	if err := openRegistryLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "harness: process registry unavailable, replica %d would be orphaned if this process is SIGKILLed: %v\n", pid, err)
		return
	}
	if _, err := fmt.Fprintf(regFile, "group\t%d\t%s\n", pid, start); err != nil {
		fmt.Fprintf(os.Stderr, "harness: cannot record replica %d in the process registry: %v\n", pid, err)
	}
}

// ownedBySelf reports whether fi is owned by the calling user. Where the owner cannot be read
// the answer is false: an unverifiable registry is not trusted.
func ownedBySelf(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// checkRegistryDir verifies that dir is a real directory (not a symlink) owned by the calling
// user and closed to group and others. The default registry lives under a shared, predictable
// /tmp path, so another local user could otherwise pre-create it and plant symlinks or records
// that make this harness overwrite files or kill process groups it never started.
func checkRegistryDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || !ownedBySelf(fi) {
		return fmt.Errorf("process registry %s is not a private directory owned by uid %d; registry and reaping disabled", dir, os.Getuid())
	}
	return nil
}

// openRegistryLocked creates this process's registry file on first use. regMu is held.
func openRegistryLocked() error {
	if regFile != nil {
		return nil
	}
	dir := registryDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkRegistryDir(dir); err != nil {
		return err
	}
	pid := os.Getpid()
	start, _ := processStart(pid)
	// O_TRUNC: any older file with this name belonged to a dead process with a recycled pid and
	// was already reaped by prepareServerStart. O_NOFOLLOW: never write through a planted symlink.
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(pid)+".tsv"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- registry dir is per-user under os.TempDir or a test-owned directory
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "owner\t%d\t%s\n", pid, start); err != nil {
		_ = f.Close()
		return err
	}
	regFile = f
	return nil
}

// stopProcessGroup kills cmd's whole process group (falling back to the leader alone) and drops
// it from the registry.
func stopProcessGroup(cmd *exec.Cmd) {
	pid := cmd.Process.Pid
	regMu.Lock()
	defer regMu.Unlock()
	if ownsGroup(pid, ownGroups[pid]) {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			_ = cmd.Process.Kill()
		}
	}
	delete(ownGroups, pid)
	if regFile != nil {
		_, _ = fmt.Fprintf(regFile, "gone\t%d\n", pid)
	}
}

// ownsGroup reports whether pgid still belongs to the server recorded with start. A server that
// died earlier can have its pid recycled as the leader of an unrelated group; that group must not
// be signalled. An unreadable start time on either side means "ours" (nothing better is known).
func ownsGroup(pgid int, start string) bool {
	if start == "" || !pidExists(pgid) {
		return true
	}
	cur, ok := processStart(pgid)
	return !ok || cur == start
}

// installSignalCleanup kills this process's own groups on SIGINT/SIGTERM/SIGHUP, then
// re-delivers the signal with the default action so the exit status is unchanged. Without it,
// Setpgid would make a Ctrl-C leave the servers running (before, they shared the foreground
// group and died with the test binary).
func installSignalCleanup() {
	ch := make(chan os.Signal, 1)
	// A signal that starts out ignored (SIGHUP under nohup) stays ignored: handling it would kill
	// the servers while the test binary, which signal.Reset would leave ignoring it, carries on.
	for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			signal.Notify(ch, s)
		}
	}
	go func() {
		sig := <-ch
		regMu.Lock()
		for pid, start := range ownGroups {
			if ownsGroup(pid, start) {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}
		regMu.Unlock()
		signal.Stop(ch)
		signal.Reset(sig)
		if s, ok := sig.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), s)
		}
	}()
}

// registryRecord is one parsed registry file.
type registryRecord struct {
	ownerPID   int
	ownerStart string
	groups     map[int]string // pgid -> start time of the leader when recorded
}

func readRegistryFile(path string) (registryRecord, error) {
	f, err := os.Open(path) // #nosec G304 -- entry of the registry directory
	if err != nil {
		return registryRecord{}, err
	}
	defer func() { _ = f.Close() }()
	rec := registryRecord{groups: map[int]string{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 2 {
			continue
		}
		pid, perr := strconv.Atoi(fields[1])
		if perr != nil || pid <= 1 {
			continue
		}
		start := ""
		if len(fields) > 2 {
			start = fields[2]
		}
		switch fields[0] {
		case "owner":
			rec.ownerPID, rec.ownerStart = pid, start
		case "group":
			rec.groups[pid] = start
		case "gone":
			delete(rec.groups, pid)
		}
	}
	if err := sc.Err(); err != nil {
		return registryRecord{}, err
	}
	if rec.ownerPID == 0 {
		return registryRecord{}, errors.New("no owner line")
	}
	return rec, nil
}

func pidExists(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// sameProcess reports whether pid is still the process recorded with start. When the start time
// cannot be read on either side the answer is "yes" (a stale entry is kept, never killed on a
// guess).
func sameProcess(pid int, recorded string) bool {
	if !pidExists(pid) {
		return false
	}
	cur, ok := processStart(pid)
	if !ok || recorded == "" {
		return true
	}
	return cur == recorded
}

// reapStaleProcessGroups kills the groups registered by harness processes that are gone, and
// removes their registry files. Every skip and kill is logged to stderr.
func reapStaleProcessGroups() {
	dir := registryDir()
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := checkRegistryDir(dir); err != nil {
		fmt.Fprintf(os.Stderr, "harness: %v\n", err)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness: cannot scan the process registry %s: %v\n", dir, err)
		return
	}
	self := os.Getpid()
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".tsv" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || !ownedBySelf(fi) {
			fmt.Fprintf(os.Stderr, "harness: ignoring registry entry %s: not a regular file owned by uid %d\n", path, os.Getuid())
			continue
		}
		rec, err := readRegistryFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "harness: ignoring unreadable registry file %s: %v\n", path, err)
			continue
		}
		if rec.ownerPID != self && sameProcess(rec.ownerPID, rec.ownerStart) {
			continue // a live sibling (another fuzz worker or test binary): not ours to touch
		}
		allDone := true
		for pgid, start := range rec.groups {
			if !reapGroup(rec.ownerPID, pgid, start) {
				allDone = false
			}
		}
		if !allDone {
			continue // keep the record: a later harness process retries, and the survivor stays traceable
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "harness: cannot remove stale registry file %s: %v\n", path, err)
		}
	}
}

// reapGroup kills process group pgid, recorded by the dead harness process owner. The leader's
// pid is trusted only if it is gone (a group keeps its id reserved while any member lives, so a
// surviving group is still ours) or its start time still matches the record. It reports whether
// the record can be dropped: the group is gone or was never ours; false means the kill failed.
func reapGroup(owner, pgid int, start string) bool {
	if pidExists(pgid) {
		cur, ok := processStart(pgid)
		if !ok || start == "" {
			fmt.Fprintf(os.Stderr, "harness: not killing group %d recorded by dead harness process %d: cannot tell whether its pid was recycled, keeping its record\n", pgid, owner)
			return false
		}
		if cur != start {
			fmt.Fprintf(os.Stderr, "harness: not killing group %d recorded by dead harness process %d: pid is in use by another process\n", pgid, owner)
			return true
		}
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "harness: killed orphaned server process group %d left by dead harness process %d\n", pgid, owner)
	case errors.Is(err, syscall.ESRCH):
		// already gone: the normal case for a clean exit
	default:
		fmt.Fprintf(os.Stderr, "harness: cannot kill orphaned process group %d (owner %d), keeping its record: %v\n", pgid, owner, err)
		return false
	}
	return true
}

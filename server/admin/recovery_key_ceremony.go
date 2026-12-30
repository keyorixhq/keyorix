// recovery_key_ceremony.go is the key ceremony of ADR-108 Amendment 1: on a
// terminal, `admin recovery-key rotate` generates the key in memory, shows it
// once with the storage rules, lets the operator save a recovery sheet or show
// a QR code, erases the screen, and asks for one randomly chosen group of the
// key typed back from the stored copy. Only after that check passes is the
// verifier written. Every other ending (a signal, end of input, 15 minutes
// without input, three wrong answers, a storage error) leaves the stored record
// as it was, so the old key, if any, keeps working, and deletes every sheet
// this run wrote. In a container or Kubernetes pod the key and QR code are
// never shown: the operator must save a sheet to a directory that outlives the
// container and type the check group from it.
package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/mountguard"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// outputIsTerminal reports whether w, the command's output, is a terminal.
// The ceremony runs only when stdinIsTerminal and this both hold. A writer
// that reports IsTerminal itself is a test's stand-in for a terminal.
func outputIsTerminal(w io.Writer) bool {
	switch v := w.(type) {
	case interface{ IsTerminal() bool }:
		return v.IsTerminal()
	case *os.File:
		return term.IsTerminal(int(v.Fd())) // #nosec G115 -- a file descriptor fits an int
	}
	return false
}

// Test seams: the idle limit, the key source and the group the check asks for.
var (
	recoveryCeremonyIdle       = 15 * time.Minute
	generateRecoveryKeySymbols = recoverykey.GenerateSymbols
	pickRecoveryCheckGroup     = func(groups int) (int, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(groups)))
		if err != nil {
			return 0, err
		}
		return int(n.Int64()) + 1, nil
	}
	// ceremonyInContainer reports a container or a Kubernetes pod, where what
	// the process prints goes to the container log even with a TTY and the
	// working directory is deleted with the container (ADR-108 Amendment 1).
	// runningInContainer leaves pods out for its compose hint; the kubelet sets
	// KUBERNETES_SERVICE_HOST in every pod, which counts them here.
	// A runtime without /.dockerenv (containerd, CRI-O, ECS) is recognised from
	// /proc, read through readProcFile.
	ceremonyInContainer = func() bool {
		return runningInContainer() || os.Getenv("KUBERNETES_SERVICE_HOST") != "" || containerFromProc(readProcFile)
	}
	readProcFile = os.ReadFile
	// sheetDirOutlivesContainer returns why a sheet in dir (symlinks resolved)
	// would not survive the container, or nil.
	sheetDirOutlivesContainer = containerSheetDirCheck
	// beforeCeremonyStore runs right before the ceremony stores the verifier.
	beforeCeremonyStore = func() {}
)

// containerSheetDirCheck refuses a directory on the container's own
// filesystem (the same device as "/", its writable layer) or in memory
// (tmpfs): both are gone with the container. So are a Kubernetes emptyDir and
// an anonymous Docker volume, which are other devices than "/" and not tmpfs:
// they are told apart by the mount's root in /proc/self/mountinfo. A persistent
// volume, a hostPath or a bind mount from the host passes. A directory it
// cannot inspect, or a mountinfo it cannot read, is refused.
func containerSheetDirCheck(dir string) error {
	if err := sheetDirDeviceCheck(dir); err != nil {
		return err
	}
	return sheetDirMountCheck(dir, readProcFile)
}

// sheetDirDeviceCheck is the device and filesystem-type half of
// containerSheetDirCheck; a var so a test can reach the mountinfo half on a
// machine whose temp directories sit on "/" or on tmpfs.
var sheetDirDeviceCheck = containerSheetDirDevices

func containerSheetDirDevices(dir string) error {
	var st, root syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return fmt.Errorf("directory %s: %w", dir, err)
	}
	if err := syscall.Stat("/", &root); err != nil {
		return fmt.Errorf("directory /: %w", err)
	}
	if st.Dev == root.Dev {
		return fmt.Errorf("%s is on the container's own filesystem, which is deleted with the container", dir)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return fmt.Errorf("directory %s: %w", dir, err)
	}
	if int64(fs.Type) == 0x01021994 { // TMPFS_MAGIC
		return fmt.Errorf("%s is in memory (tmpfs) and is gone with the container", dir)
	}
	return nil
}

// sheetDirMountCheck refuses dir when the mount that holds it is a Kubernetes
// emptyDir or an anonymous Docker volume (internal/mountguard). It fails
// closed: without a readable /proc/self/mountinfo it cannot tell, and the sheet
// is the only copy of the key.
func sheetDirMountCheck(dir string, read func(path string) ([]byte, error)) error {
	b, err := read("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("cannot tell whether %s outlives the container: %w", dir, err)
	}
	f := mountguard.Check(b, dir)
	if f == nil {
		return nil
	}
	return fmt.Errorf("%s is on the mount %s, %s that is deleted with the pod or container; "+
		"use a persistent volume (a PersistentVolumeClaim), a host bind mount, or stdout (--recipient with an age key, no --output)",
		dir, f.MountPoint, f.What())
}

// containerCgroupMarkers are path fragments in /proc/1/cgroup (cgroup v1, or v2
// without a private cgroup namespace) that only a container runtime's cgroup
// has: Docker, containerd under the kubelet, CRI-O, Podman, ECS. A host's PID 1
// sits in init.scope.
var containerCgroupMarkers = []string{"/docker/", "/docker-", "/kubepods", "cri-containerd-", "crio-", "/libpod-", "/ecs/"}

// containerMountRootMarkers are fragments of the ROOT field (4th) of a
// /proc/self/mountinfo line: the files a runtime bind-mounts into every
// container (resolv.conf, hostname, /etc/hosts, the termination log) come from
// these directories. Only the root field is read: a host that runs containers
// lists the same directories as mount POINTS, which must not count.
var containerMountRootMarkers = []string{
	"/docker/containers/", "/containers/storage/overlay-containers/", "/kubelet/pods/", "/io.containerd.grpc.v1.cri/sandboxes/",
}

// containerFromProc reports a container runtime from /proc, for the runtimes
// that leave no /.dockerenv. A file it cannot read counts as no marker: the
// other signals still apply.
func containerFromProc(read func(path string) ([]byte, error)) bool {
	if b, err := read("/proc/1/cgroup"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			// hierarchy-id:controllers:path; the path is the last field and may hold ':'.
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			for _, m := range containerCgroupMarkers {
				if strings.Contains(parts[2], m) {
					return true
				}
			}
		}
	}
	if b, err := read("/proc/self/mountinfo"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			for _, m := range containerMountRootMarkers {
				if strings.Contains(fields[3], m) {
					return true
				}
			}
		}
	}
	return false
}

// containerSheetHint says what to do instead, with the documented command.
const containerSheetHint = "mount a host directory, for example a USB stick, and save the sheet there: " +
	"docker compose run --rm -v /media/usb/keyorix:/recovery backend ./keyorix-server admin recovery-key rotate, " +
	"then save to /recovery/<file name>"

// containerSheetRefusal is the operator message for a sheet path that
// containerSheetPathAllowed refused, the same in the ceremony and in the
// unattended rotate.
func containerSheetRefusal(err error) string {
	return fmt.Sprintf("Not saved: %v. To save it, %s.", err, containerSheetHint)
}

// recoveryKeyStorageRules are the three storage rules under "Keep it:" on the
// key screen and the recovery sheet. docs/SELF_HOSTING.md, QUICK_START.md and
// docs/operator/j5-lost-admin.md carry the same lines.
var recoveryKeyStorageRules = []string{
	"offline and apart from this server: your organisation's password manager, or a sealed paper copy in a safe",
	"air-gapped site: removable media in a safe, two copies in different places",
	"never in the database backup, git, CI, environment variables, images, or inside this Keyorix",
}

const recoveryKeyLocalKEKLine = "This key does not protect your secrets from host root; it protects your admin account from anyone who is not you."

const recoveryCheckTries = 3

var (
	errCeremonySignal       = errors.New("interrupted")
	errCeremonyInput        = errors.New("the terminal closed (end of input)")
	errCeremonyTimeout      = errors.New("timed out")
	errCeremonyNotConfirmed = errors.New("not confirmed")
)

type ceremonyLine struct {
	text string
	err  error
}

type keyCeremony struct {
	ctx        context.Context
	out        io.Writer
	lines      <-chan ceremonyLine
	key        []byte // the normalised symbols; wiped by the caller
	keyID      string
	generation int
	dataDirs   []sheetDataDir
	sheet      recoverySheetMeta
	localKEK   bool
	container  bool     // key and QR never on screen; a saved sheet is required
	sheets     []string // written in this run, deleted unless the key is stored
}

// usesLocalKEKFile reports an install whose KEK comes from a file or the
// passphrase on this host, where host root can reach the secrets anyway.
func usesLocalKEKFile(cfg *config.Config) bool {
	t := cfg.Storage.Encryption.KeyProvider.Type
	return t == "" || t == "file"
}

// recoveryKeyID is "RK-" and the first 8 hex characters of the verifier, upper
// case: it names a key without revealing anything usable about it. One
// definition (core.RecoveryKeyID), so diagnose, /system/info, the audit event
// and the sheet name a key alike.
func recoveryKeyID(verifier string) string { return core.RecoveryKeyID(verifier) }

// runRecoveryKeyCeremony runs the ceremony and, after a passed check, stores
// the verifier, notifies the admins and writes the audit event. The caller
// holds the exclusive admin lock for the whole call.
func runRecoveryKeyCeremony(ctx context.Context, cfg *config.Config, in io.Reader, out io.Writer) error {
	var found bool
	var oldVersion int
	var oldHash string
	err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		existing, f, err := store.GetRecoveryKeyRecord(ctx)
		if err != nil {
			return err
		}
		found = f
		if f {
			oldVersion, oldHash = existing.KeyVersion, existing.KeyHash
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read existing recovery-key record: %w", err)
	}

	key, err := generateRecoveryKeySymbols()
	if err != nil {
		return err
	}
	defer clear(key)
	verifier := recoverykey.HashNormalized(key)

	done := make(chan struct{})
	defer close(done)
	c := &keyCeremony{
		ctx: ctx, out: out, lines: readCeremonyLines(in, done),
		key: key, keyID: recoveryKeyID(verifier), generation: oldVersion + 1,
		dataDirs: recoverySheetDataDirs(cfg), sheet: newRecoverySheetMeta(cfg),
		localKEK: usesLocalKEKFile(cfg), container: ceremonyInContainer(),
	}

	if err := c.run(); err != nil {
		return c.abort(err)
	}

	// The check passed and the sheet is saved: from here a signal must not leave
	// a stored record without its sheet or the reverse, so the write no longer
	// listens to ctx.
	storeCtx := context.WithoutCancel(ctx)
	beforeCeremonyStore()
	action, description, err := storeRecoveryKeyRecord(storeCtx, cfg, found, oldVersion, oldHash, verifier,
		errors.New("the stored recovery key changed while the ceremony ran"))
	if err != nil {
		// Re-read before deleting the sheets: a lost commit acknowledgement must
		// not delete the only copy of the key now stored (REVIEW-5378-DEEP-1 LOW-2).
		stored, readErr := recoveryKeyStoredAfterError(cfg, verifier)
		switch {
		case readErr != nil:
			kept := "the key you saved"
			if len(c.sheets) > 0 {
				kept = strings.Join(c.sheets, ", ")
			}
			return newExitCodeError(1, recoveryKeyOutcomeUnknown(err, readErr, kept))
		case !stored:
			_, _ = fmt.Fprintln(out, "NOT stored: the key you saved is not valid. Destroy it.")
			c.deleteSheets()
			return newExitCodeError(1, fmt.Errorf("store recovery key: %w; the previous key, if any, still works", err))
		}
		_, _ = fmt.Fprintf(out, "note: storing the recovery key reported an error (%v), but the stored record holds the new key: it is stored.\n", err)
	}

	_, _ = fmt.Fprintf(out, "Recovery key stored (key id %s, generation %d). recover-admin can now be used on this host.\n", c.keyID, c.generation)
	if c.localKEK {
		_, _ = fmt.Fprintln(out, recoveryKeyLocalKEKLine)
	}
	announceRecoveryKey(cfg, action, description, c.generation)
	return nil
}

// readCeremonyLines delivers the input line by line until end of input or
// until done is closed.
func readCeremonyLines(in io.Reader, done <-chan struct{}) <-chan ceremonyLine {
	ch := make(chan ceremonyLine)
	go func() {
		defer close(ch)
		br := bufio.NewReader(in)
		for {
			s, err := br.ReadString('\n')
			if s != "" {
				select {
				case ch <- ceremonyLine{text: s}:
				case <-done:
					return
				}
			}
			if err != nil {
				select {
				case ch <- ceremonyLine{err: err}:
				case <-done:
				}
				return
			}
		}
	}()
	return ch
}

// prompt prints p and waits for one line, a signal or the idle limit.
func (c *keyCeremony) prompt(p string) (string, error) {
	_, _ = fmt.Fprint(c.out, p)
	timer := time.NewTimer(recoveryCeremonyIdle)
	defer timer.Stop()
	select {
	case <-c.ctx.Done():
		return "", errCeremonySignal
	case <-timer.C:
		return "", errCeremonyTimeout
	case l, ok := <-c.lines:
		if !ok || l.err != nil {
			return "", errCeremonyInput
		}
		return strings.TrimRight(l.text, "\r\n"), nil
	}
}

// writeKey writes the key in groups of five, six groups to a line, through a
// buffer that is wiped afterwards.
func writeKey(w io.Writer, key []byte, indent string) {
	buf := make([]byte, 0, 2*len(key))
	for i, ch := range key {
		switch {
		case i == 0:
			buf = append(buf, indent...)
		case i%(6*recoverykey.GroupSize) == 0:
			buf = append(buf, '\n')
			buf = append(buf, indent...)
		case i%recoverykey.GroupSize == 0:
			buf = append(buf, '-')
		}
		buf = append(buf, ch)
	}
	buf = append(buf, '\n')
	_, _ = w.Write(buf)
	clear(buf)
}

func writeStorageRules(w io.Writer, indent string) {
	_, _ = fmt.Fprintln(w, "Keep it:")
	for _, r := range recoveryKeyStorageRules {
		_, _ = fmt.Fprintf(w, "%s- %s\n", indent, r)
	}
}

func (c *keyCeremony) menu() {
	if c.container {
		_, _ = fmt.Fprint(c.out, "\n  s  save the recovery sheet to a file in a directory mounted from the host\n"+
			"  c  continue: I have saved the sheet\n")
		return
	}
	_, _ = fmt.Fprint(c.out, "\n  s  save a printable recovery sheet to a file (for example a USB stick)\n"+
		"  q  show a QR code (scan it with your password manager, not a phone camera app)\n"+
		"  c  continue: I have stored the key\n")
}

func (c *keyCeremony) run() error {
	_, _ = fmt.Fprintf(c.out, "Admin recovery key   key id %s, generation %d\n\n", c.keyID, c.generation)
	if c.container {
		_, _ = fmt.Fprint(c.out, "This runs in a container or Kubernetes pod: what it prints goes to the\n"+
			"container log, so the key and its QR code are not shown. The recovery sheet\n"+
			"you save is the only copy of the key, and the working directory is deleted\n"+
			"with the container: save it to a directory mounted from the host.\n\n"+
			"If every admin is locked out, this key and access to this host restore one\n"+
			"(keyorix-server admin recover-admin). Keyorix keeps only a fingerprint of it.\n\n")
	} else {
		writeKey(c.out, c.key, "  ")
		_, _ = fmt.Fprint(c.out, "\nIf every admin is locked out, this key and access to this host restore one\n"+
			"(keyorix-server admin recover-admin). It is shown once and cannot be shown\n"+
			"again: Keyorix keeps only a fingerprint of it.\n\n")
	}
	writeStorageRules(c.out, "  ")
	c.menu()
	for {
		choice, err := c.prompt("> ")
		if err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(choice)) {
		case "s":
			if err := c.save(); err != nil {
				return err
			}
		case "q":
			if c.container {
				_, _ = fmt.Fprintln(c.out, "No QR code in a container: it would go to the container log. Save the sheet (s).")
				break
			}
			qrText, err := renderRecoveryQR(c.key, false)
			if err != nil {
				_, _ = fmt.Fprintf(c.out, "Cannot show the QR code: %v\n", err)
			} else {
				_, _ = fmt.Fprint(c.out, "\n", qrText)
			}
		case "c":
			if c.container && len(c.sheets) == 0 {
				_, _ = fmt.Fprintf(c.out, "Save the sheet first (s): it is the only copy of the key. To save it, %s.\n", containerSheetHint)
				break
			}
			return c.check()
		default:
			if c.container {
				_, _ = fmt.Fprintln(c.out, "Type s or c.")
				break
			}
			_, _ = fmt.Fprintln(c.out, "Type s, q or c.")
		}
		c.menu()
	}
}

// save asks for a path and writes the sheet; a refused or failed write is
// reported and the menu returns. Only a prompt error ends the ceremony.
func (c *keyCeremony) save() error {
	suggested := "keyorix-recovery-" + c.keyID + ".txt"
	p := fmt.Sprintf("Save the recovery sheet to (not inside %s) [%s]: ", c.dataDirs[0].name, suggested)
	if c.container {
		// No default: the working directory dies with the container.
		p = fmt.Sprintf("Save the recovery sheet to (absolute path in a mounted directory, for example /recovery/%s): ", suggested)
	}
	path, err := c.prompt(p)
	if err != nil {
		return err
	}
	if path = strings.TrimSpace(path); path == "" && !c.container {
		path = suggested
	}
	if c.container {
		if err := containerSheetPathAllowed(path); err != nil {
			_, _ = fmt.Fprintln(c.out, containerSheetRefusal(err))
			return nil
		}
	}
	content, err := recoverySheetContent(c.sheet, c.key, c.keyID, c.generation, c.localKEK)
	if err != nil {
		_, _ = fmt.Fprintf(c.out, "Not saved: %v\n", err)
		return nil
	}
	written, err := writeRecoverySheet(path, c.dataDirs, content)
	clear(content)
	if err != nil {
		_, _ = fmt.Fprintf(c.out, "Not saved: %v\n", err)
		return nil
	}
	c.sheets = append(c.sheets, written)
	_, _ = fmt.Fprintf(c.out, "Saved %s (0600). Read it back: matches.\n", written)
	return nil
}

// containerSheetPathAllowed refuses, in a container, a sheet path that would
// not outlive it: none, relative (the working directory is the container's),
// or in a directory on the container's own filesystem or in memory.
func containerSheetPathAllowed(path string) error {
	if path == "" {
		return errors.New("no path given")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is relative, so it is inside the container and deleted with it", path)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("directory %s: %w", filepath.Dir(path), err)
	}
	return sheetDirOutlivesContainer(dir)
}

// check erases the screen and asks for one group of the key, up to three tries.
// In a container the key was never shown: the group is read from the sheet.
func (c *keyCeremony) check() error {
	from := "your stored copy"
	if c.container {
		from = "the sheet you saved"
	} else {
		// Clear the screen, the scrollback (xterm's ED 3, where supported) and home.
		_, _ = fmt.Fprint(c.out, "\x1b[H\x1b[2J\x1b[3J")
		_, _ = fmt.Fprintln(c.out, "The key was cleared from the screen, and from the scrollback where this terminal supports it.")
	}
	group, err := pickRecoveryCheckGroup(len(c.key) / recoverykey.GroupSize)
	if err != nil {
		return err
	}
	want := c.key[(group-1)*recoverykey.GroupSize : group*recoverykey.GroupSize]
	for left := recoveryCheckTries - 1; left >= 0; left-- {
		typed, err := c.prompt(fmt.Sprintf("Check: type group %d of the key from %s (5 characters): ", group, from))
		if err != nil {
			return err
		}
		got := []byte(recoverykey.Normalize(typed))
		ok := subtle.ConstantTimeCompare(got, want) == 1
		clear(got)
		if ok {
			return nil
		}
		switch left {
		case 0:
		case 1:
			_, _ = fmt.Fprintf(c.out, "That is not group %d. 1 try left.\n", group)
		default:
			_, _ = fmt.Fprintf(c.out, "That is not group %d. %d tries left.\n", group, left)
		}
	}
	return errCeremonyNotConfirmed
}

// abort reports why the ceremony ended without a stored key, deletes this
// run's sheets and returns the command's error with its exit code.
func (c *keyCeremony) abort(cause error) error {
	_, _ = fmt.Fprintln(c.out)
	code := 1
	switch {
	case errors.Is(cause, errCeremonyNotConfirmed):
		_, _ = fmt.Fprintln(c.out, "Not confirmed. Nothing was changed: no recovery key was stored, and the previous key, if any, still works. Run keyorix-server admin recovery-key rotate to start again.")
	case errors.Is(cause, errCeremonyTimeout):
		_, _ = fmt.Fprintf(c.out, "Timed out after %s; nothing was changed.\n", recoveryCeremonyIdle)
	default:
		if errors.Is(cause, errCeremonySignal) {
			code = 130
		}
		_, _ = fmt.Fprintln(c.out, "Stopped: nothing was changed. No recovery key was stored, and the previous key, if any, still works.")
	}
	c.deleteSheets()
	return newExitCodeError(code, fmt.Errorf("recovery key ceremony: %w; nothing was changed", cause))
}

func (c *keyCeremony) deleteSheets() {
	for _, p := range c.sheets {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			_, _ = fmt.Fprintf(c.out, "Destroy %s: it holds a key that was never activated.\n", p)
			continue
		}
		_, _ = fmt.Fprintf(c.out, "Deleted %s: it held a key that was never activated.\n", p)
	}
	c.sheets = nil
}

// recoverySheetMeta is the header of a recovery sheet.
type recoverySheetMeta struct {
	instance, host, configPath, user, uid string
}

func newRecoverySheetMeta(cfg *config.Config) recoverySheetMeta {
	m := recoverySheetMeta{configPath: config.ResolvedPath(configPathFlag), uid: fmt.Sprint(os.Getuid())}
	if abs, err := filepath.Abs(m.configPath); err == nil {
		m.configPath = abs
	}
	m.host, _ = os.Hostname()
	m.instance = cfg.WebAuthn.RPID
	if m.instance == "" && len(cfg.Server.HTTP.TLS.Domains) > 0 {
		m.instance = cfg.Server.HTTP.TLS.Domains[0]
	}
	if m.instance == "" {
		m.instance = m.host
	}
	m.user = os.Getenv("USER")
	if m.user == "" {
		m.user = "unknown"
	}
	return m
}

// recoverySheetContent is the plain-text sheet (ADR-108 Amendment 1, "The
// recovery sheet"). The caller wipes the returned bytes.
func recoverySheetContent(m recoverySheetMeta, key []byte, keyID string, generation int, localKEK bool) ([]byte, error) {
	qrText, err := renderRecoveryQR(key, true)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Grow(8192) // one allocation, so no copy of the key is left in a discarded buffer
	b.WriteString("KEYORIX ADMIN RECOVERY SHEET\n============================\n")
	fmt.Fprintf(&b, "Instance:   %s (host %s, config %s)\n", m.instance, m.host, m.configPath)
	fmt.Fprintf(&b, "Key id:     %s (generation %d)\n", keyID, generation)
	fmt.Fprintf(&b, "Created:    %s, by host user %q (uid %s)\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), m.user, m.uid)
	b.WriteString("Recovery key:\n")
	writeKey(&b, key, "  ")
	b.WriteString("\n")
	b.WriteString(qrText)
	b.WriteString("\nUse: keyorix-server admin recover-admin --user <admin> --recovery-key -\n" +
		"     (the key is read from stdin; never pass it as an argument)\n" +
		"A key with a higher generation replaces this one: destroy this sheet then.\n")
	if localKEK {
		b.WriteString(recoveryKeyLocalKEKLine + "\n")
	}
	b.WriteString("\n")
	writeStorageRules(&b, "  ")
	b.WriteString("\nStored by: ________________________  Date: ____________  Signature: ________________________\n")
	return b.Bytes(), nil
}

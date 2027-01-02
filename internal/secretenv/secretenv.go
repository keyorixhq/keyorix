// Package secretenv resolves a secret that may be supplied either directly in
// an environment variable (X) or as the path of a file holding it (X_FILE) --
// the Docker-secrets / Kubernetes-Secret-volume convention.
//
// Why: a value in the environment is visible in `docker inspect`, in
// /proc/<pid>/environ and in every child process. A file mounted from a
// secrets store is not.
//
// Rules (Andrei, DEPLOY-2 decision 1):
//   - X_FILE set  -> read the file, strip ONE trailing line terminator.
//   - X and X_FILE both set -> error. No silent precedence: an operator who
//     set both has a deployment in an unknown state.
//   - X_FILE set but unreadable / empty / not a regular file -> error. Never
//     fall back to X or to a config-file value.
//   - Neither the value nor the file contents appear in any error or log line;
//     errors name the variable and the path only, through DescribeFile, which
//     never shows a relative path (it may be the secret itself, F4).
//   - Permissions: Lookup leaves the policy to the caller (CheckPermissions plus
//     the warn-or-refuse matrix); LookupChecked -- used for key material -- judges
//     the mode and owner on the opened descriptor and always refuses a file that
//     is too open or owned by anyone but the running user or root (#3393).
//
// An empty variable counts as unset (`X=${X:-}` passthrough in compose files
// is common, and the pre-existing resolvers already treated "" as unset).
package secretenv

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FileSuffix is appended to a variable name to form its file-variant.
const FileSuffix = "_FILE"

// MaxSecretFileSize bounds what Lookup (and ReadCapped's other callers, e.g.
// --passphrase-file) will read. No legitimate secret in this product is larger;
// the cap stops a mis-pointed X_FILE (a log, a device) from being slurped into
// memory.
const MaxSecretFileSize = 1 << 20

// Lookup resolves the secret called name.
//
//   - found=false, err=nil: neither name nor name_FILE is set; the caller may
//     use its own fallback (e.g. a config-file value).
//   - err != nil: the configuration is wrong; the caller must refuse to start
//     (or return an empty secret, never a fallback).
func Lookup(name string) (value string, found bool, err error) {
	return lookup(name, false)
}

// LookupChecked is Lookup for key material (master password, KEK, Shamir share,
// admin credentials): when the secret comes from a file, the file's permissions
// are judged by the same rule as CheckPermissions -- on the very descriptor that
// is then read, so the file cannot be swapped between the check and the read --
// and a file that is too open is an error, never a warning. There is no override:
// callers that need the warn-or-refuse matrix of security.enable_file_permission_check
// use Lookup and run CheckPermissions themselves.
func LookupChecked(name string) (value string, found bool, err error) {
	return lookup(name, true)
}

func lookup(name string, checkPerms bool) (value string, found bool, err error) {
	direct := os.Getenv(name)
	fileVar := name + FileSuffix
	path := os.Getenv(fileVar)

	switch {
	case direct != "" && path != "":
		return "", false, fmt.Errorf("both %s and %s are set; set exactly one (the secret may come from the environment or from a file, never both)", name, fileVar)
	case path != "":
		v, err := readSecretFile(path, checkPerms)
		if err != nil {
			return "", false, NewFileError(fileVar, path, err)
		}
		return v, true, nil
	case direct != "":
		return direct, true, nil
	}
	return "", false, nil
}

// FilePaths returns the paths named by the <name>_FILE variables that are set
// (non-empty), in argument order. Startup uses it to run the file-permission
// check over the secret files.
func FilePaths(names ...string) []string {
	var out []string
	for _, fv := range FileVars(names...) {
		out = append(out, fv.Path)
	}
	return out
}

// FileVar is a set <Name>_FILE variable and the path it holds. Path is the raw
// operator value: name it in a message only through DescribeFile(fv.Var(), fv.Path)
// (or CheckPermissionsNamed), never with %s/%q.
type FileVar struct {
	Name, Path string
}

// Var is the variable's full name, <Name>_FILE.
func (fv FileVar) Var() string { return fv.Name + FileSuffix }

// FileVars returns the <name>_FILE variables that are set (non-empty), in
// argument order.
func FileVars(names ...string) []FileVar {
	var out []FileVar
	for _, n := range names {
		if p := os.Getenv(n + FileSuffix); p != "" {
			out = append(out, FileVar{Name: n, Path: p})
		}
	}
	return out
}

// ReadFile reads a secret file named by a config key (e.g.
// server.http.metrics_token_file) under the same rules as an X_FILE variable:
// regular file, size-capped, one trailing line terminator stripped, empty is an
// error, and errors never carry the contents. Like Lookup, it does not judge
// permissions itself: the file is listed in the config's SecretFilePaths and the
// startup check (security.enable_file_permission_check) covers it.
func ReadFile(path string) (string, error) {
	return readSecretFile(path, false)
}

// ErrNotRegular is returned (wrapped) by OpenRegular for a FIFO, device, socket
// or directory.
var ErrNotRegular = errors.New("secret file is not a regular file")

// OpenRegular is the one way to open a secret or key file for reading. It opens
// read-only with O_NONBLOCK, fstats the SAME descriptor and refuses anything that
// is not a regular file, returning the open file and its fstat info so the caller
// can judge the mode on the descriptor it then reads (no swap window).
//
// O_NONBLOCK: a plain open(2) of a FIFO (or of some devices) blocks until a
// writer appears, before any regular-file check could refuse it -- a mis-pointed
// path would hang the boot silently, and a 0600 FIFO passes a mode check. A
// non-blocking open returns at once; on a regular file the flag changes nothing.
//
// extraFlags is OR-ed into the open flags (e.g. syscall.O_NOFOLLOW for callers
// that refuse a symlink). Symlinks are followed by default: a Kubernetes Secret
// volume exposes each key as a symlink into the kubelet's ..data/ directory.
//
// Guard: internal/secretenv's TestSecretFileReadsGoThroughOpenRegular fails when
// a secret/key read in the scanned packages bypasses this function.
func OpenRegular(path string, extraFlags int) (*os.File, os.FileInfo, error) {
	// #nosec G304 G703 -- path is operator configuration (environment, config file or
	// flag), not network input; the file must be a regular file, checked below.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|extraFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, ErrNotRegular
	}
	return f, info, nil
}

// NotRegularError is returned by OpenRegularNamed and ReadRegularFile for a path
// that is a FIFO, device, socket or directory. It reads "<what> <path>: not a
// regular file" and matches ErrNotRegular under errors.Is.
type NotRegularError struct {
	What, Path string
}

func (e *NotRegularError) Error() string {
	return e.What + " " + e.Path + ": not a regular file"
}

func (e *NotRegularError) Is(target error) bool { return target == ErrNotRegular }

// OpenRegularNamed is OpenRegular for operator-supplied non-secret input (a CA
// bundle, a license, a backup archive): it returns only the file, and names the
// input and its path in the refusal. Any other open error is returned unchanged
// (an *os.PathError already carries the path). what is the noun the operator
// knows the input by, e.g. "CA bundle".
func OpenRegularNamed(what, path string) (*os.File, error) {
	f, _, err := OpenRegular(path, 0)
	if err != nil {
		if errors.Is(err, ErrNotRegular) {
			return nil, &NotRegularError{What: what, Path: path}
		}
		return nil, err
	}
	return f, nil
}

// ReadRegularFile reads a whole operator-supplied file through OpenRegularNamed:
// a FIFO or device is refused at once instead of blocking in open(2). Symlinks to
// a regular file are followed.
func ReadRegularFile(what, path string) ([]byte, error) {
	f, err := OpenRegularNamed(what, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

func readSecretFile(path string, checkPerms bool) (string, error) {
	v, _, _, err := readSecretFileJudged(path, checkPerms)
	return v, err
}

// readSecretFileJudged reads a secret file and judges the descriptor it read:
// permErr is checkInfo's verdict on the fstat of that descriptor, and judged says
// whether the file got far enough to be judged (it was opened and is regular).
// With refuse set, a failed judgment is returned as err before anything is read
// (LookupChecked); without it, it is only reported in permErr (the caller applies
// the warn-or-refuse matrix).
func readSecretFileJudged(path string, refuse bool) (v string, permErr error, judged bool, err error) {
	f, info, err := OpenRegular(path, 0)
	if err != nil {
		if errors.Is(err, ErrNotRegular) {
			return "", nil, false, err
		}
		return "", nil, false, fmt.Errorf("cannot open secret file: %w", unwrapPathError(err))
	}
	defer func() { _ = f.Close() }()

	permErr = CheckInfoAt(info, path)
	if refuse && permErr != nil {
		return "", permErr, true, permErr
	}
	data, err := ReadCapped(f, info)
	if err != nil {
		return "", permErr, true, err
	}
	v = trimOneTerminator(string(data))
	if v == "" {
		return "", permErr, true, fmt.Errorf("secret file is empty")
	}
	return v, permErr, true, nil
}

// ReadCapped reads a secret file opened by OpenRegular (f, with its fstat info)
// up to MaxSecretFileSize bytes, and refuses a larger one -- by its fstat size
// before reading, and by what was read for a file that reports size 0 (/proc) or
// grows. The error names the cap; it never carries the contents. It is the one
// size rule for X_FILE secrets and --passphrase-file (SECRETENV-TAILS-2 F11).
func ReadCapped(f *os.File, info os.FileInfo) ([]byte, error) {
	if info.Size() > MaxSecretFileSize {
		return nil, fmt.Errorf("secret file is too large (%d bytes, limit %d)", info.Size(), MaxSecretFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSecretFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read secret file: %w", unwrapPathError(err))
	}
	if len(data) > MaxSecretFileSize {
		return nil, fmt.Errorf("secret file is too large (limit %d bytes)", MaxSecretFileSize)
	}
	return data, nil
}

// trimOneTerminator strips one trailing "\n", then one trailing "\r": a "\n",
// "\r\n" or lone "\r" terminator. That is exactly what --passphrase-file strips
// (internal/crypto/passphrase.go), so KEYORIX_MASTER_PASSWORD_FILE and
// --passphrase-file derive the same KEK from the same file.
func trimOneTerminator(s string) string {
	return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
}

// unwrapPathError drops the path prefix os errors carry (the caller already
// names the path) so the message reads "...: permission denied".
func unwrapPathError(err error) error {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err
	}
	return err
}

// Test seams for the process identity the owner and group rules compare
// against, and for the owner a file reports (a test cannot chown to root).
var (
	processUID    = os.Geteuid
	processGroups = func() []int {
		gs, _ := os.Getgroups()
		return append(gs, os.Getegid())
	}
	fileOwner = func(info os.FileInfo) (uid, gid int, ok bool) {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0, false
		}
		return int(st.Uid), int(st.Gid), true
	}
)

// CheckPermissions applies the key-material permission policy to a secret
// file. The rule is the one the KEK file and --passphrase-file already follow
// (nothing for group or other: 0600 / 0400), with exactly one exception for
// orchestrator-mounted secrets: a file that is NOT owned by the running user
// may be group-readable (0440 / 0640 minus the write bit) when its group is one
// the process belongs to. That is what a Kubernetes Secret volume looks like
// with fsGroup set (the kubelet makes the files root-owned, group = fsGroup, and
// ORs in group-read even when defaultMode is 0400) and what a Docker secret
// looks like with group_add. A file owned by the running user must be exactly
// 0600 / 0400: nothing but the owner has a reason to read it.
//
// Owner (#3393): the file must be owned by the running user or by root. Whoever
// owns a file can chmod and rewrite it, so a file owned by any other account
// lets that account substitute the secret (the KEK or master password of a
// server running as root, for instance) whatever its mode. There is no
// allowlist of further trusted owners.
//
// Always refused: any access for "other", group write, setuid/setgid/sticky,
// an owner other than the running user or root.
// The path is stat'd through symlinks (the Kubernetes layout), so the target's
// mode is what is judged.
func CheckPermissions(path string) error {
	return CheckPermissionsNamed("secret file", path)
}

// CheckPermissionsNamed is CheckPermissions with the file named by label (the
// X_FILE variable or config key it came from) in the error, via DescribeFile.
func CheckPermissionsNamed(label, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return NewFileError(label, path, unwrapPathError(err))
	}
	if !info.Mode().IsRegular() {
		return NewFileError(label, path, ErrNotRegular)
	}
	if err := CheckInfoAt(info, path); err != nil {
		return NewFileError(label, path, err)
	}
	return nil
}

// ForeignOwnerError is CheckOwner's refusal: the file is owned by UID, which is
// neither ProcessUID (the running user) nor root.
type ForeignOwnerError struct {
	UID, ProcessUID int
}

func (e *ForeignOwnerError) Error() string {
	return fmt.Sprintf("owned by uid %d, which is neither the running user (uid %d) nor root -- refusing to trust it (that account can replace the file)", e.UID, e.ProcessUID)
}

// CheckOwner is the owner half of the key-material rule (#3393), for callers
// that judge the mode themselves (--passphrase-file, the DEK/salt/TLS key files,
// #3410): the file must be owned by the running user (effective uid) or by
// root. Whoever owns a file can chmod and rewrite it, so a file owned by any
// other account lets that account replace the key material whatever its mode.
// A foreign owner is a *ForeignOwnerError; an owner the platform cannot report
// is refused too (fail closed). info should come from an fstat of the
// descriptor that is then read, or a stat that follows symlinks (a Kubernetes
// Secret volume), so the target's owner is what is judged.
func CheckOwner(info os.FileInfo) error {
	uid, _, ok := fileOwner(info)
	if !ok {
		return errors.New("owner cannot be determined -- refusing to trust it")
	}
	if euid := processUID(); uid != euid && uid != 0 {
		return &ForeignOwnerError{UID: uid, ProcessUID: euid}
	}
	return nil
}

// OverrideOwnershipForTest makes every file report owner fileUID and the
// process run as processUID, until restore is called. It exists for tests in
// other packages, which cannot chown a file to a third account; production code
// never calls it.
func OverrideOwnershipForTest(fileUID, processUIDValue int) (restore func()) {
	oldUID, oldOwner := processUID, fileOwner
	processUID = func() int { return processUIDValue }
	fileOwner = func(info os.FileInfo) (int, int, bool) {
		_, gid, ok := oldOwner(info)
		return fileUID, gid, ok
	}
	return func() { processUID, fileOwner = oldUID, oldOwner }
}

// CheckInfo applies CheckPermissions' rule (mode and owner) to info, which must
// come from OpenRegular: the fstat of the descriptor the caller then reads, so
// the verdict is about the bytes used, not about a path that may have been
// swapped since a separate stat. The policy on a failure (refuse or warn) is the
// caller's; the error names the problem, never the contents.
func CheckInfo(info os.FileInfo) error { return checkInfo(info) }

func checkInfo(info os.FileInfo) error {
	mode := info.Mode()
	perm := mode.Perm()
	bad := func(why string) error {
		return fmt.Errorf("mode %04o is too open (%s) -- refusing to trust it; chmod 0600/0400, or mount it from the orchestrator owned by root with a group the process belongs to (fsGroup / group_add) and mode 0440", perm, why)
	}
	if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return bad("setuid/setgid/sticky bit")
	}
	if perm&0o007 != 0 {
		return bad("accessible to other users")
	}
	if perm&0o020 != 0 {
		return bad("writable by its group")
	}
	if err := CheckOwner(info); err != nil {
		if foe, ok := errors.AsType[*ForeignOwnerError](err); ok {
			return fmt.Errorf("%w; chown it to root, keeping the group the process reads it through, or to uid %d", err, foe.ProcessUID)
		}
		return err
	}
	uid, gid, _ := fileOwner(info)
	euid := processUID()
	if perm&0o050 == 0 {
		return nil
	}
	// Group-readable: only a root-owned (orchestrator) file with a group we hold.
	if uid == euid {
		return bad("group-readable but owned by the running user")
	}
	if slices.Contains(processGroups(), gid) {
		return nil
	}
	return bad("group-readable by a group the process does not belong to")
}

// CredentialsDirEnv is the variable systemd sets, for a unit with LoadCredential=
// or SetCredential=, to the directory that holds the unit's credentials.
const CredentialsDirEnv = "CREDENTIALS_DIRECTORY"

// CheckInfoAt is CheckInfo for info read from path: it accepts what CheckInfo
// accepts, and a systemd credential (IsSystemdCredential) besides.
func CheckInfoAt(info os.FileInfo, path string) error {
	err := checkInfo(info)
	if err != nil && IsSystemdCredential(info, path) {
		return nil
	}
	return err
}

// IsSystemdCredential reports whether info, the fstat of the descriptor opened
// from path, is a credential systemd handed to this service. systemd gives a
// non-root service (User=) its LoadCredential= file as root-owned, mode 0440,
// group root: the service user reads it through an ACL entry, and the group bits
// stat shows are the ACL mask. The owner-only rule of --passphrase-file and the
// held-group rule of CheckInfo both refuse that file, so it is accepted here, and
// only when all of this holds:
//
//   - the file is owned by root, has no setuid/setgid/sticky bit, no group write
//     or execute bit and no bit for others (the group bits are the ACL mask, which
//     bounds every named ACL entry, so no entry grants more than read);
//   - path, cleaned, names an entry directly inside $CREDENTIALS_DIRECTORY, and
//     both are absolute;
//   - that directory, judged on its own descriptor, is owned by root and has no
//     group or other write bit, so only root can have put the entry there or can
//     replace it;
//   - that entry, not followed if it is a symlink, is the file info describes
//     (same device and inode), so the verdict is about the descriptor read.
//
// Anything else returns false and the caller's own rule decides.
func IsSystemdCredential(info os.FileInfo, path string) bool {
	mode := info.Mode()
	if !mode.IsRegular() || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || mode.Perm()&0o037 != 0 {
		return false
	}
	if uid, _, ok := fileOwner(info); !ok || uid != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	dir := os.Getenv(CredentialsDirEnv)
	if dir == "" || !filepath.IsAbs(dir) || !filepath.IsAbs(path) {
		return false
	}
	dir, path = filepath.Clean(dir), filepath.Clean(path)
	if filepath.Dir(path) != dir {
		return false
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	d := os.NewFile(uintptr(dfd), dir)
	defer func() { _ = d.Close() }()
	dinfo, err := d.Stat()
	if err != nil || !dinfo.IsDir() || dinfo.Mode().Perm()&0o022 != 0 {
		return false
	}
	if uid, _, ok := fileOwner(dinfo); !ok || uid != 0 {
		return false
	}
	var entry unix.Stat_t
	if err := unix.Fstatat(dfd, filepath.Base(path), &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	return entry.Mode&unix.S_IFMT == unix.S_IFREG &&
		uint64(entry.Dev) == uint64(st.Dev) && uint64(entry.Ino) == uint64(st.Ino) //nolint:unconvert // Dev is int32 on darwin, uint64 on linux
}

// OverrideProcessGroupsForTest makes the process report exactly gids as the
// groups it holds, until restore is called. Like OverrideOwnershipForTest it
// exists for tests in other packages; production code never calls it.
func OverrideProcessGroupsForTest(gids ...int) (restore func()) {
	old := processGroups
	processGroups = func() []int { return gids }
	return func() { processGroups = old }
}

package crypto

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// PassphraseSource selects where the master passphrase is read from. Exactly
// one of FD/FilePath/Stdin is normally set (callers that expose these as CLI
// flags should mark them mutually exclusive); if more than one is set, FD
// wins, then FilePath, then Stdin. If none are set, ResolvePassphrase falls
// back to the environment variable named by its envVarName argument.
//
// All three byte-based sources exist because a value handed to a process as
// an environment variable is structurally different from one read as bytes:
// an env var is a Go string from the moment os.Getenv returns it — strings
// are immutable in Go and cannot be wiped — and it persists in the process's
// own environment block for the process's whole lifetime, visible to
// anything that can read /proc/PID/environ. A value read from a file
// descriptor, file, or stdin arrives as a []byte that the caller can wipe
// once it has been consumed, and never touches the process environment at
// all.
type PassphraseSource struct {
	// FD is an already-open file descriptor to read the passphrase from
	// until EOF, honored only when FDSet is true. The strongest option: the
	// value never appears in argv, an env var, or a file on disk that this
	// process has to open by path. The usual answer for systemd's
	// LoadCredential= (the unit's ExecStart redirects the credential file to
	// an inherited fd; see docs/adr-099-master-passphrase-sourcing.md for a
	// worked example).
	FD int
	// FDSet reports whether FD was actually provided (e.g. --passphrase-fd
	// explicitly passed), as opposed to FD merely holding its zero value.
	// This distinction matters because 0 (stdin) is itself a legitimate,
	// deliberate fd choice — an earlier version of this check used `FD > 0`,
	// which silently treated an explicit `--passphrase-fd=0` identically to
	// "the flag was never passed" and fell through to the weakest source
	// (the environment variable) with no error or warning.
	FDSet bool
	// FilePath, if non-empty, is a file to read the passphrase from. Refused
	// if the file is group- or world-readable (mode & 0o077 != 0) — a
	// passphrase file readable by anyone but its owner defeats the point of
	// keeping the passphrase out of the environment — or owned by anyone but
	// the running user or root (#3410: its owner can replace it). The one
	// exception is a systemd credential, root-owned 0440 directly inside
	// $CREDENTIALS_DIRECTORY (secretenv.IsSystemdCredential).
	FilePath string
	// Stdin, if true, reads the passphrase from stdin: with no echo via
	// golang.org/x/term when stdin is an interactive terminal (matching
	// every other secret-value prompt in this CLI — see
	// internal/cli/secret/create.go and siblings), or a raw read until EOF
	// when stdin is piped/redirected.
	Stdin bool
	// FlagPrefix is the prefix RegisterPassphraseFlags gave the flags that fill this source
	// ("" for --passphrase-file, "new-" for --new-passphrase-file), so a refusal names the
	// flag the operator actually typed (#4217).
	FlagPrefix string
	// Prompt is the label printed before a terminal read ("" means
	// DefaultPassphrasePrompt). It only matters on an interactive stdin.
	Prompt string
	// ConfirmPrompt, if non-empty, makes an interactive stdin read ask a second
	// time with this label and refuse when the two entries differ: a new passphrase
	// typed once can lock the installation out with one typo. Piped stdin, files,
	// fds and the environment are unaffected, so scripts keep working.
	ConfirmPrompt string
}

// Terminal prompt labels. The server boot prompt keeps DefaultPassphrasePrompt.
const (
	DefaultPassphrasePrompt = "Master passphrase: "
	CurrentPassphrasePrompt = "Current master passphrase: "
	NewPassphrasePrompt     = "New master passphrase: "
	ConfirmNewPrompt        = "Confirm new master passphrase: "
)

// AsCurrent returns src labelled as the CURRENT master passphrase, for commands
// that also read a new one.
func (src PassphraseSource) AsCurrent() PassphraseSource {
	src.Prompt = CurrentPassphrasePrompt
	return src
}

// AsNew returns src labelled as the NEW master passphrase and confirmed when read
// from a terminal.
func (src PassphraseSource) AsNew() PassphraseSource {
	src.Prompt = NewPassphrasePrompt
	src.ConfirmPrompt = ConfirmNewPrompt
	return src
}

// flagName is the command-line name of this source's flag (kind: "fd", "file" or
// "stdin"), e.g. "--new-passphrase-file".
func (src PassphraseSource) flagName(kind string) string {
	return "--" + src.FlagPrefix + "passphrase-" + kind
}

// ResolvePassphrase returns the master passphrase as a byte slice the caller
// must wipe (WipeBytes) once it has been consumed, sourced per src's
// precedence (FD, then FilePath, then Stdin), or from the envVarName
// environment variable as the last-resort fallback -- the weakest option,
// documented on PassphraseSource, kept working for backward compatibility.
// A trailing newline is trimmed from file/fd/stdin sources and from
// <envVarName>_FILE (the common case of a passphrase file created with `echo` or
// `printf ... > file`); the environment variable itself is whitespace-trimmed,
// matching this codebase's pre-existing behavior.
func ResolvePassphrase(src PassphraseSource, envVarName string) ([]byte, error) {
	switch {
	case src.FDSet:
		return readPassphraseFDNamed(src.flagName("fd"), src.FD)
	case src.FilePath != "":
		return readPassphraseFileNamed(src.flagName("file"), src.FilePath)
	case src.Stdin:
		return readPassphraseStdin(src)
	}
	// The environment fallback also accepts <envVarName>_FILE (a mounted secret
	// file); setting both, or an unreadable file, is an error, not a precedence.
	// The master passphrase is key material, so the file is held to the same rule
	// as --passphrase-file (secretenv.CheckPermissions: 0600/0400, with the one
	// orchestrator-mount exception) on every path that resolves it -- server, CLI
	// and admin commands alike -- and a file that is too open is refused outright.
	raw, found, err := secretenv.LookupChecked(envVarName)
	if err != nil {
		return nil, err
	}
	v := raw
	if os.Getenv(envVarName+secretenv.FileSuffix) == "" {
		// Environment value: whitespace-trimmed, as before. A file value is NOT
		// whitespace-trimmed -- exactly one trailing newline is stripped, the same
		// bytes --passphrase-file yields -- so both sources derive the same KEK.
		v = strings.TrimSpace(raw)
	}
	if !found || v == "" {
		return nil, fmt.Errorf("%s is not set (and no %s/%s/%s was given; %s%s works too)", envVarName, src.flagName("fd"), src.flagName("file"), src.flagName("stdin"), envVarName, secretenv.FileSuffix)
	}
	return []byte(v), nil
}

// Describe names the source ResolvePassphrase reads for src, with the same
// precedence, for error messages ("which passphrase did the server use?"). It
// names flags, variables and paths only, never the value.
func (src PassphraseSource) Describe(envVarName string) string {
	switch {
	case src.FDSet:
		return fmt.Sprintf("%s %d", src.flagName("fd"), src.FD)
	case src.FilePath != "":
		return fmt.Sprintf("%s %q", src.flagName("file"), src.FilePath)
	case src.Stdin:
		return src.flagName("stdin")
	}
	if fvs := secretenv.FileVars(envVarName); len(fvs) > 0 {
		return secretenv.DescribeFile(fvs[0].Var(), fvs[0].Path) // a relative path is not shown (F4)
	}
	return envVarName
}

func readPassphraseFDNamed(flag string, fd int) ([]byte, error) {
	f := os.NewFile(uintptr(fd), "passphrase-fd")
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("reading %s %d: %w", flag, fd, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s %d produced no data", flag, fd)
	}
	return trimTrailingNewline(data), nil
}

// readPassphraseFile mirrors internal/securefiles' TOCTOU-safe pattern: open
// with O_NOFOLLOW (refuse a symlink rather than follow it to an arbitrary
// target) and check permissions via fstat on the SAME fd used to read, so
// there is no window between the permission check and the read for the file
// to be swapped out from under it.
func readPassphraseFile(path string) ([]byte, error) {
	return readPassphraseFileNamed("--passphrase-file", path)
}

// readPassphraseFileNamed is readPassphraseFile for the flag the operator gave (flag is
// the full "--...-file" name, used in every refusal).
func readPassphraseFileNamed(flag, path string) ([]byte, error) {
	// OpenRegular adds O_NONBLOCK and refuses a non-regular file on the same fd: a
	// 0600 FIFO would otherwise pass the mode check below and hang in open(2)/read.
	f, info, err := secretenv.OpenRegular(path, syscall.O_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("opening %s %q: %w", flag, path, err)
	}
	defer func() { _ = f.Close() }()

	// The one exception is a systemd credential (LoadCredential=): systemd makes it
	// root-owned 0440 for a non-root service, readable through an ACL entry.
	// secretenv.IsSystemdCredential accepts it only directly inside a root-owned
	// $CREDENTIALS_DIRECTORY nobody else can write, judged on this descriptor.
	if info.Mode().Perm()&0o077 != 0 && !secretenv.IsSystemdCredential(info, path) {
		return nil, fmt.Errorf("%s %q is group- or world-readable (mode %04o) -- refusing to read it; chmod 600 the file", flag, path, info.Mode().Perm())
	}
	// #3410: the owner can chmod and rewrite the file, so it must be the running
	// user or root (the #3393 rule KEYORIX_MASTER_PASSWORD_FILE follows), judged on
	// the same descriptor. No override, like the mode check above.
	if err := secretenv.CheckOwner(info); err != nil {
		if foe, ok := errors.AsType[*secretenv.ForeignOwnerError](err); ok {
			return nil, fmt.Errorf("%s %q is %w; chown it to uid %d (the user the server runs as) or to root", flag, path, err, foe.ProcessUID)
		}
		return nil, fmt.Errorf("%s %q: %w", flag, path, err)
	}

	// The X_FILE size rule (1 MiB, SECRETENV-TAILS-2 F11): a mis-pointed path to a
	// large regular file (a log, a disk image) is refused, not read into memory.
	data, err := secretenv.ReadCapped(f, info)
	if err != nil {
		return nil, fmt.Errorf("reading %s %q: %w", flag, path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s %q is empty", flag, path)
	}
	return trimTrailingNewline(data), nil
}

// stdinWaitNotice is how long a non-terminal stdin read runs before it says on stderr
// that it waits for EOF.
const stdinWaitNotice = 2 * time.Second

// Seams for the terminal branch: tests replace them instead of opening a pty.
var (
	stdinIsTerminal      = term.IsTerminal
	readTerminalPassword = term.ReadPassword
)

// promptTerminal prints label, reads one hidden entry from fd and refuses an
// empty one.
func promptTerminal(fd int, label string) ([]byte, error) {
	fmt.Fprint(os.Stderr, label)
	b, err := readTerminalPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		WipeBytes(b)
		return nil, fmt.Errorf("reading passphrase from terminal: %w", err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("no passphrase entered")
	}
	return b, nil
}

func readPassphraseStdin(src PassphraseSource) ([]byte, error) {
	// os.Stdin.Fd(), not the hardcoded syscall.Stdin constant, so a caller
	// (or a test) that reassigns the os.Stdin package var gets consistent
	// behavior between the terminal check and the actual read below.
	fd := int(os.Stdin.Fd())
	if stdinIsTerminal(fd) {
		label := src.Prompt
		if label == "" {
			label = DefaultPassphrasePrompt
		}
		first, err := promptTerminal(fd, label)
		if err != nil {
			return nil, err
		}
		if src.ConfirmPrompt == "" {
			return first, nil
		}
		second, err := promptTerminal(fd, src.ConfirmPrompt)
		defer WipeBytes(second)
		if err != nil {
			WipeBytes(first)
			return nil, err
		}
		if subtle.ConstantTimeCompare(first, second) != 1 {
			WipeBytes(first)
			return nil, fmt.Errorf("the two passphrases do not match; nothing was changed, run the command again")
		}
		return first, nil
	}
	// The read ends at EOF only. A stdin that stays open without data (docker exec -i/-T
	// or ssh without a redirect, a CI step) used to block here without a word, so the
	// command looked hung (ROTATE-KEK-HANG-INVESTIGATE-1). A piped passphrase arrives at
	// once; a read still running after stdinWaitNotice says what it is waiting for.
	stderr := os.Stderr
	notice := time.AfterFunc(stdinWaitNotice, func() {
		_, _ = fmt.Fprintf(stderr, "Waiting for the passphrase on stdin (%s): send it, then close stdin (Ctrl-D on a terminal).\n", src.flagName("stdin"))
	})
	data, err := io.ReadAll(os.Stdin)
	notice.Stop()
	if err != nil {
		return nil, fmt.Errorf("reading passphrase from stdin: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("stdin produced no data")
	}
	return trimTrailingNewline(data), nil
}

func trimTrailingNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	return b
}

// WipeBytes overwrites b with zeros in place. Exported for callers outside
// this package that resolve a passphrase via ResolvePassphrase and must wipe
// it once consumed (key derivation only reads a passphrase once; the byte
// slice itself has no reason to outlive that read).
func WipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

package crypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// execKeyTimeout bounds how long the resolver command may run before the KEK
// fetch is abandoned. Generous enough for a network round-trip to a secret store,
// short enough that a hung helper fails startup loudly rather than wedging it.
const execKeyTimeout = 30 * time.Second

// execAllowedEnv is the minimal environment passed through to the resolver
// process. Go's os/exec inherits the ENTIRE parent environment whenever
// cmd.Env is left nil, but the resolver is an operator-configured binary
// (op, sops, vault, or a custom helper) — if it's later compromised via a
// supply-chain/PATH hijack, or is simply overly permissive or logs its
// environment, an inherited full environment would hand it every secret the
// server process holds (KEYORIX_MASTER_PASSWORD, DB credentials, ...), not
// just what it needs to resolve the KEK. PATH lets the binary and any
// subprocess it spawns resolve other executables normally; HOME is what most
// CLI credential helpers (op, sops, vault, aws, gcloud, ...) use to locate
// their own config/cache/credential files. Extend this list — or make it
// configurable — if a real resolver genuinely needs more.
var execAllowedEnv = []string{"PATH", "HOME"} // NOSONAR -- intentional minimal-env pass-through; PATH is deployment-controlled

// execEnv builds the minimal Env slice for the resolver command from
// execAllowedEnv, passing through only variables that are actually set.
func execEnv() []string {
	env := make([]string, 0, len(execAllowedEnv))
	for _, k := range execAllowedEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v) // NOSONAR -- intentional minimal-env pass-through; PATH is deployment-controlled
		}
	}
	return env
}

// execMaxStdoutBytes caps how much of the resolver's stdout the exec provider
// will buffer. Legitimate resolvers here only ever emit a few dozen bytes (raw,
// hex, or base64 KEK material), so this stays far above any real need while
// still protecting against a misbehaving or compromised resolver that writes
// gigabytes to stdout and would otherwise OOM the server process.
const execMaxStdoutBytes = 1 << 20 // 1 MiB

// limitedBuffer collects the resolver's stdout, capped at max bytes. Writes
// beyond the cap are discarded rather than silently truncated into what becomes
// the returned key material — exceeded is set so the caller can fail closed
// with a clear error instead of attempting to decode a truncated/garbage buffer.
//
// The output is key material, so the buffer leaves no copy behind
// (KEY-HYGIENE-1 F11): growing it wipes the old backing array, and ReadFrom
// (which os/exec's copy from the pipe uses) reads straight into it, so no
// io.Copy scratch buffer ever holds the key. wipe clears all of it.
type limitedBuffer struct {
	buf      []byte
	max      int
	exceeded bool
}

// limitedBufferMinGrow is the first allocation: a KEK in any accepted encoding
// fits, so a legitimate resolver's output never makes the buffer move.
const limitedBufferMinGrow = 512

// limitedBufferTiers are the capacities the buffer grows through (the last
// step is the cap itself). Constants, so no allocation size is computed from
// a length.
var limitedBufferTiers = [...]int{limitedBufferMinGrow, 4 << 10, 32 << 10, 256 << 10}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.exceeded {
		return n, nil // already over cap; discard further output
	}
	if room := b.max - len(b.buf); len(p) > room {
		p = p[:room]
		b.exceeded = true
	}
	b.grow(len(p))
	b.buf = append(b.buf, p...)
	return n, nil
}

// ReadFrom reads r to EOF into the buffer itself; output past the cap is read
// into a local array that is wiped, and discarded.
func (b *limitedBuffer) ReadFrom(r io.Reader) (int64, error) {
	var discard [limitedBufferMinGrow]byte
	defer WipeBytes(discard[:])
	var total int64
	for {
		// A full buffer still reads, into discard: a byte arriving there is what
		// tells output of exactly max bytes from an overflow.
		full := b.exceeded || len(b.buf) >= b.max
		dst := discard[:]
		if !full {
			b.grow(1)
			dst = b.buf[len(b.buf):cap(b.buf)]
		}
		n, err := r.Read(dst)
		total += int64(n)
		switch {
		case full && n > 0:
			b.exceeded = true
		case !full:
			b.buf = b.buf[:len(b.buf)+n]
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// grow makes room for n more bytes, wiping the backing array it leaves. The
// callers keep len(b.buf)+n <= b.max, so the cap always has room for them.
func (b *limitedBuffer) grow(n int) {
	if n <= cap(b.buf)-len(b.buf) {
		return
	}
	// The new capacity is the first tier with room, else the cap itself: a
	// constant or b.max, never a sum of lengths (CodeQL go/allocation-size-overflow
	// flagged that arithmetic).
	newCap := b.max
	for _, t := range limitedBufferTiers {
		if t < b.max && n <= t-len(b.buf) {
			newCap = t
			break
		}
	}
	nb := make([]byte, len(b.buf), newCap)
	copy(nb, b.buf)
	b.wipe()
	b.buf = nb
}

// Bytes returns the collected output (aliasing the buffer).
func (b *limitedBuffer) Bytes() []byte { return b.buf }

// wipe zeroes the whole backing array, past the length too.
func (b *limitedBuffer) wipe() { WipeBytes(b.buf[:cap(b.buf)]) }

// execStdoutDone, when set (tests only), sees the stdout buffer once KEK is
// done with it, on every path.
var execStdoutDone func(*limitedBuffer)

// ExecKeyProvider sources the KEK by running an operator-configured command and
// reading the key material (raw 32 bytes, or hex/base64 thereof) from its stdout.
// It is the universal escape hatch for any secret store Keyorix has no built-in
// client for — e.g. `op read op://vault/kek/value` (1Password), `sops -d kek.enc`,
// `vault read -field=kek secret/keyorix`, or a CSI/sidecar helper.
//
// The command is an explicit argv (argv[0] is the binary, the rest are args); it
// is executed directly WITHOUT a shell, so there is no shell-injection surface.
// The argv comes from the deployment's encryption config and is trusted on the
// same footing as the file path / env var the other raw providers read.
type ExecKeyProvider struct {
	command []string
}

// NewExecKeyProvider builds an exec provider from an argv (argv[0] = binary).
func NewExecKeyProvider(command []string) *ExecKeyProvider {
	return &ExecKeyProvider{command: command}
}

func (p *ExecKeyProvider) Name() string { return "exec" }

func (p *ExecKeyProvider) KEK() ([]byte, error) {
	if len(p.command) == 0 || p.command[0] == "" {
		return nil, fmt.Errorf("exec key provider: exec_command is required (argv, e.g. [\"op\", \"read\", \"op://vault/kek/value\"])")
	}
	ctx, cancel := context.WithTimeout(context.Background(), execKeyTimeout)
	defer cancel()

	// #nosec G204 -- the argv is operator-configured deployment config (trusted on
	// the same footing as a file path or env var), run without a shell.
	cmd := exec.CommandContext(ctx, p.command[0], p.command[1:]...)
	// Explicit minimal environment — do NOT inherit the full parent (server)
	// environment; see execAllowedEnv.
	cmd.Env = execEnv()
	stdout := &limitedBuffer{max: execMaxStdoutBytes}
	if execStdoutDone != nil {
		defer execStdoutDone(stdout)
	}
	cmd.Stdout = stdout
	// cmd.Stderr stays nil (the null device): a helper can echo the key or its
	// own credentials to stderr, and whatever is captured ends up in the start
	// error and the logs (KEY-HYGIENE-1 F11). The error names the exit status.
	if err := cmd.Run(); err != nil {
		stdout.wipe()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// Wrapped so a caller can tell a timeout (a helper waiting on a
			// network that is down may come back) from a refusal.
			return nil, fmt.Errorf("exec key provider: command %q timed out after %s: %w", p.command[0], execKeyTimeout, ctx.Err())
		}
		return nil, fmt.Errorf("exec key provider: command %q failed (%w); its stderr is not shown, as it can echo key material: run the command by hand to see its message", p.command[0], err)
	}
	if stdout.exceeded {
		stdout.wipe()
		return nil, fmt.Errorf("exec key provider: command %q produced more than %d bytes of output (limit exceeded)", p.command[0], execMaxStdoutBytes)
	}
	// Trim a single trailing newline for the encoded forms (helpers usually print
	// one), but never mangle exactly-32 raw bytes.
	out := stdout.Bytes()
	if len(out) != KEKSize {
		out = bytes.TrimRight(out, "\r\n")
	}
	if len(out) == 0 {
		stdout.wipe()
		return nil, fmt.Errorf("exec key provider: command %q produced no output", p.command[0])
	}
	return decodeOwnedKeyMaterial(stdout.Bytes(), out, "exec")
}

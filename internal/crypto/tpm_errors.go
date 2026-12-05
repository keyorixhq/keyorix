// tpm_errors.go — classified refusals of the TPM KEK provider (ADR-117 D5, D21).
//
// Every way KEK() can fail without returning a key carries exactly one class,
// so an operator (and a caller using errors.Is) can tell "the device is not
// there" from "this blob was not sealed here" from "the blob file is damaged".
// The error text names the class, the path involved and a hint; it never holds
// key material or blob bytes. The only causes kept in the chain are OS errors
// (open, read, write) and TPM response codes, neither of which carries secret
// data. Decode failures deliberately drop their cause: a JSON syntax error
// quotes the offending input byte.
package crypto

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// TPMFailureClass names why the TPM provider refused to return a KEK. It is
// itself an error, so errors.Is(err, TPMClassNotThisTPM) matches any refusal
// of that class.
type TPMFailureClass string

const (
	// TPMClassUnavailable: the TPM device could not be opened or stopped
	// answering (missing node, permission denied, busy, transport failure).
	TPMClassUnavailable TPMFailureClass = "tpm-unavailable"
	// TPMClassBlobMissing: the sealed blob is absent while key material
	// wrapped under its KEK exists (or could not be ruled out). No new KEK is
	// generated in this case.
	TPMClassBlobMissing TPMFailureClass = "blob-missing"
	// TPMClassBlobUnreadable: the sealed blob exists but cannot be read or
	// decoded (truncated, edited, not a sealed blob).
	TPMClassBlobUnreadable TPMFailureClass = "blob-unreadable"
	// TPMClassNotThisTPM: the TPM rejected the sealed object's integrity
	// (TPM_RC_INTEGRITY): another TPM sealed it, this TPM was cleared or reset,
	// or the sealed object was altered. The three are not distinguishable.
	TPMClassNotThisTPM TPMFailureClass = "not-this-tpm"
	// TPMClassCommandFailed: the TPM answered a command with any other
	// response code.
	TPMClassCommandFailed TPMFailureClass = "tpm-command-failed"
	// TPMClassBlobWriteFailed: a newly sealed blob could not be committed to
	// disk. The new KEK was not returned, so nothing is wrapped under it. A
	// failure before the rename leaves no file at the final path.
	TPMClassBlobWriteFailed TPMFailureClass = "blob-write-failed"
)

func (c TPMFailureClass) Error() string { return "tpm " + string(c) }

// tpmClassHints is the operator-readable next step per class.
var tpmClassHints = map[TPMFailureClass]string{
	TPMClassUnavailable: "check that the host has a TPM 2.0 and the device node exists (a VM without a vTPM, or a container without the device, has none) " +
		"and that the service user may open it (tss group or a udev rule); nothing was generated or written",
	TPMClassBlobMissing: "a new KEK would make the existing key material undecryptable, so none was generated; " +
		"restore the sealed blob from this host's backup or mount the key volume that holds it",
	TPMClassBlobUnreadable: "the file is not a sealed blob this version can read (truncated, edited or written by another tool); " +
		"restore it from this host's backup; it is never regenerated in place",
	TPMClassNotThisTPM: "the blob was sealed by another TPM, or this TPM was cleared or reset (a firmware update can reset an fTPM), " +
		"or the blob was altered; this TPM cannot unseal it: restore this host's own blob, or migrate the provider on the host that sealed it",
	TPMClassCommandFailed:   "the TPM refused a command; the response code above names the reason",
	TPMClassBlobWriteFailed: "no key was returned and nothing is wrapped under the new KEK; free space or fix permissions in the key directory, then start again",
}

// TPMError is a classified refusal from the TPM provider.
type TPMError struct {
	Class TPMFailureClass
	// What is a short, secret-free description of the failure.
	What string
	// Path is the blob or device path involved, never its contents.
	Path string
	// cause is an OS error or a TPM response code, or nil.
	cause error
}

func (e *TPMError) Error() string {
	msg := fmt.Sprintf("tpm key provider: %s [%s]", e.What, e.Class)
	if e.Path != "" {
		msg += " (" + e.Path + ")"
	}
	if e.cause != nil {
		msg += ": " + e.cause.Error()
	}
	if h := tpmClassHints[e.Class]; h != "" {
		msg += "; " + h
	}
	return msg
}

func (e *TPMError) Unwrap() error { return e.cause }

// Is matches the error's class, so callers can test errors.Is(err, TPMClassX).
func (e *TPMError) Is(target error) bool {
	c, ok := target.(TPMFailureClass)
	return ok && c == e.Class
}

// TPMClass returns the class name (also matchable without importing this
// package's types, via an interface assertion).
func (e *TPMError) TPMClass() string { return string(e.Class) }

func tpmErr(class TPMFailureClass, what, path string, cause error) *TPMError {
	return &TPMError{Class: class, What: what, Path: path, cause: cause}
}

// classifyTPMCommandErr classifies an error returned by a TPM command. A TPM
// response code is a command failure (TPM_RC_INTEGRITY specifically means the
// sealed object does not belong to this TPM's storage hierarchy). A warning
// code (retry, testing, lockout and the like) and anything that came from the
// transport rather than the TPM mean the device is not usable right now.
func classifyTPMCommandErr(what, device, blob string, err error) *TPMError {
	var rc tpm2.TPMRC
	switch {
	case errors.Is(err, tpm2.TPMRCIntegrity):
		return tpmErr(TPMClassNotThisTPM, what, blob, err)
	case errors.As(err, &rc) && rc.IsWarning():
		return tpmErr(TPMClassUnavailable, what, device, err)
	case errors.As(err, &rc):
		return tpmErr(TPMClassCommandFailed, what, device, err)
	default:
		return tpmErr(TPMClassUnavailable, what, device, err)
	}
}

package cmd

import (
	"crypto/subtle"
	"errors"
	"fmt"
)

// errPromptMismatch is returned when the two entries of a confirmed prompt differ.
var errPromptMismatch = errors.New("the two entries do not match: nothing was saved, run the command again")

// promptConfirmed reads a NEW value that cannot be re-read once typed (a password being
// set, a secret value being stored) from a hidden prompt, and on an interactive terminal
// asks for it a second time under confirmPrompt. The entries are compared in constant time;
// a mismatch is an error (errPromptMismatch) at once, with no retry loop, so a script or a
// wrapper sees a non-zero exit instead of a hidden second chance.
//
// emptyErr is returned when the first entry is empty and the field is required; it is
// checked before the confirmation is asked, so an empty answer costs one prompt. Pass nil
// where an empty value is acceptable (the caller then decides).
//
// The confirmation applies only when stdin is a terminal. A piped or redirected stdin has
// one line per answer by construction and no typo to catch, so it is read once: the value
// is never prompted twice for a flag, an environment variable, a _FILE or piped input
// (those never reach this function at all). A secret value never reaches it from a pipe
// either: it may be multi-line, so readHiddenValue reads piped stdin whole instead.
//
// Rule for which prompts use it (CLI-CONFIRM-PROMPTS-1): a value that is SET by the prompt
// is confirmed (first-admin password, a new user's initial password, a secret value on
// create, update and rotate). A prompt that only PROVES something already known is not:
// login Password, mfa "Account password", TOTP and recovery codes are one entry by nature,
// and a second entry would only teach users to paste. The dynamic-secret admin DSN prompts
// are also left single: a connection string is long, hidden and pasted, a typo in it
// fails on first use, and confirming it would mean pasting it twice.
func promptConfirmed(prompt, confirmPrompt string, emptyErr error) (string, error) {
	first, err := promptPassword(prompt)
	if err != nil {
		return "", err
	}
	if first == "" && emptyErr != nil {
		return "", emptyErr
	}
	if !stdinIsTerminal() {
		return first, nil
	}
	second, err := promptPassword(confirmPrompt)
	if err != nil {
		return "", fmt.Errorf("read confirmation: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(first), []byte(second)) != 1 {
		return "", errPromptMismatch
	}
	return first, nil
}

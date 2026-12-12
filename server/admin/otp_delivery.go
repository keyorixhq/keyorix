// otp_delivery.go is how `admin recover-admin` and `admin reset-mfa` hand a
// freshly generated one-time password to the operator (ADMIN-OTP-DELIVERY-1):
// delivered first, stored after, the order `admin recovery-key rotate` keeps for
// the recovery key (recovery_key_unattended.go). Storing first and printing
// after lost the password whenever the output did not take it (a closed stdout,
// a pipe whose reader had gone, a full disk), and the account stayed locked
// behind a password nobody had seen until the next recovery.
package admin

import (
	"fmt"
	"io"
	"time"
)

// otpDelivery shows the one-time password and its expiry to the operator and
// reports whether every write succeeded. It runs before the password's hash is
// stored.
type otpDelivery func(otp string, expiresAt time.Time) error

// refuseOTPOutputThatDiscards refuses, before the recovery key is read or
// anything is changed, an output the one-time password would vanish into: the
// null device, which is also what a closed stdout becomes (the Go runtime
// reopens it there), or an output that cannot be examined. A terminal, a
// pipe and a regular file are accepted; their writes are checked.
func refuseOTPOutputThatDiscards(command string, out io.Writer) error {
	if !outputDiscards(out) {
		return nil
	}
	return fmt.Errorf("%s: stdout is closed or a device that discards what is written, so the one-time password "+
		"would be lost and the account left locked. Nothing was changed. Run it on a terminal, or send stdout to a file or a pipe", command)
}

// oneTimePasswordWriter is the otpDelivery of a command: the header the drills
// and journeys parse ("One-time password ..." with the password on the next
// line), the password, then the expiry line with expiresNote after it.
func oneTimePasswordWriter(out io.Writer, expiresNote string) otpDelivery {
	return func(otp string, expiresAt time.Time) error {
		if _, err := fmt.Fprintln(out, "One-time password (shown once — copy it now, it cannot be retrieved again):"); err != nil {
			return err
		}
		if err := printOneTimePassword(out, otp); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "Expires: %s (UTC). %s\n", expiresAt.UTC().Format(time.RFC3339), expiresNote)
		return err
	}
}

// deliverBeforeStore runs deliver (when set); an error means the password did
// not reach the operator, so the caller stores nothing.
func deliverBeforeStore(deliver otpDelivery, otp string, expiresAt time.Time) error {
	if deliver == nil {
		return nil
	}
	if err := deliver(otp, expiresAt); err != nil {
		return fmt.Errorf("could not write the one-time password to the output (%w), so it was not set: nothing was changed", err)
	}
	return nil
}

// notStoredAfterDelivery is the error of a store that failed after the password
// was delivered: the operator must know the password on the screen is void.
func notStoredAfterDelivery(deliver otpDelivery, err error) error {
	if deliver == nil {
		return err
	}
	return fmt.Errorf("%w; the one-time password shown above was NOT set and does not work", err)
}

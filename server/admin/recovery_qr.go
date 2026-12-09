// recovery_qr.go renders the recovery key as a QR code in text (ADR-108
// Amendment 1, "QR code"): the 52 normalised symbols in alphanumeric mode,
// error correction M, which is version 3 (29x29 modules). With a 4-module quiet
// zone it prints in 37 columns by 19 lines of half-block characters, two module
// rows per line. No new dependency: github.com/boombuler/barcode is already
// linked into keyorix-server through github.com/pquerna/otp.
package admin

import (
	"fmt"
	"image/color"
	"strings"

	"github.com/boombuler/barcode/qr"
)

const (
	recoveryQRModules   = 29 // version 3
	recoveryQRQuietZone = 4
)

// renderRecoveryQR returns the QR code of normalized as lines of text. With
// inkIsDark the block characters are the dark modules (for paper, dark ink on
// white); without it they are the light modules, which reads correctly on a
// terminal that draws light text on a dark background.
//
// The encoder takes a string, so it holds a copy of the key this process
// cannot wipe; that copy lives only until the garbage collector reuses it.
func renderRecoveryQR(normalized []byte, inkIsDark bool) (string, error) {
	bc, err := qr.Encode(string(normalized), qr.M, qr.AlphaNumeric)
	if err != nil {
		return "", fmt.Errorf("QR code: %w", err)
	}
	if b := bc.Bounds(); b.Dx() != recoveryQRModules || b.Dy() != recoveryQRModules {
		return "", fmt.Errorf("QR code: got %dx%d modules, want version 3 (%dx%d)", b.Dx(), b.Dy(), recoveryQRModules, recoveryQRModules)
	}
	size := recoveryQRModules + 2*recoveryQRQuietZone
	drawn := func(x, y int) bool {
		mx, my := x-recoveryQRQuietZone, y-recoveryQRQuietZone
		dark := false
		if mx >= 0 && my >= 0 && mx < recoveryQRModules && my < recoveryQRModules {
			g := color.GrayModel.Convert(bc.At(mx, my)).(color.Gray)
			dark = g.Y < 128
		}
		if y >= size { // the half line under the last module row
			return !inkIsDark
		}
		return dark == inkIsDark
	}
	var sb strings.Builder
	for y := 0; y < size; y += 2 {
		for x := range size {
			top, bottom := drawn(x, y), drawn(x, y+1)
			switch {
			case top && bottom:
				sb.WriteRune('█')
			case top:
				sb.WriteRune('▀')
			case bottom:
				sb.WriteRune('▄')
			default:
				sb.WriteByte(' ')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

package admin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// decodeRecoveryQR reads text printed by renderRecoveryQR back into the
// string it encodes. It handles only what the recovery key uses: version 3,
// error correction M (one block of 44 data codewords), one alphanumeric
// segment. It does no error correction: the text is read exactly as printed.
func decodeRecoveryQR(text string, inkIsDark bool) (string, error) {
	const n, quiet = recoveryQRModules, recoveryQRQuietZone
	size := n + 2*quiet
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != (size+1)/2 {
		return "", fmt.Errorf("%d lines, want %d", len(lines), (size+1)/2)
	}
	dark := make([][]bool, size+1)
	for i := range dark {
		dark[i] = make([]bool, size)
	}
	for li, line := range lines {
		runes := []rune(line)
		if len(runes) != size {
			return "", fmt.Errorf("line %d has %d columns, want %d", li, len(runes), size)
		}
		for x, r := range runes {
			top, bottom := r == '█' || r == '▀', r == '█' || r == '▄'
			if !top && !bottom && r != ' ' {
				return "", fmt.Errorf("line %d: unexpected %q", li, r)
			}
			dark[2*li][x], dark[2*li+1][x] = top == inkIsDark, bottom == inkIsDark
		}
	}
	for y := range size {
		for x := range size {
			inside := x >= quiet && y >= quiet && x < quiet+n && y < quiet+n
			if !inside && dark[y][x] {
				return "", fmt.Errorf("quiet zone module (%d,%d) is dark", x, y)
			}
		}
	}
	m := func(x, y int) bool { return dark[y+quiet][x+quiet] }

	function := func(x, y int) bool {
		return (x < 9 && y < 9) || (x >= n-8 && y < 9) || (x < 9 && y >= n-8) ||
			x == 6 || y == 6 || (x >= 20 && x <= 24 && y >= 20 && y <= 24)
	}
	masks := [8]func(i, j int) bool{
		func(i, j int) bool { return (i+j)%2 == 0 },
		func(i, _ int) bool { return i%2 == 0 },
		func(_, j int) bool { return j%3 == 0 },
		func(i, j int) bool { return (i+j)%3 == 0 },
		func(i, j int) bool { return (i/2+j/3)%2 == 0 },
		func(i, j int) bool { return (i*j)%2+(i*j)%3 == 0 },
		func(i, j int) bool { return ((i*j)%2+(i*j)%3)%2 == 0 },
		func(i, j int) bool { return ((i+j)%2+(i*j)%3)%2 == 0 },
	}

	// Format information next to the top-left finder, most significant bit first.
	var format int
	for _, p := range [][2]int{{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8}, {8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0}} {
		format <<= 1
		if m(p[0], p[1]) {
			format |= 1
		}
	}
	mask := -1
	for k := range 8 {
		if format == qrFormatWord(0b00, k) { // 00 is level M
			mask = k
		}
	}
	if mask < 0 {
		return "", fmt.Errorf("format information %015b is not level M with any mask", format)
	}

	var bits []bool
	up := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for v := range n {
			y := v
			if up {
				y = n - 1 - v
			}
			for j := range 2 {
				x := right - j
				if !function(x, y) {
					bits = append(bits, m(x, y) != masks[mask](y, x))
				}
			}
		}
		up = !up
	}
	if len(bits) != 70*8+7 {
		return "", fmt.Errorf("%d data bits, want 567", len(bits))
	}
	bits = bits[:44*8] // the data codewords; the 26 error correction codewords follow
	read := func(k int) int {
		v := 0
		for _, b := range bits[:k] {
			v <<= 1
			if b {
				v |= 1
			}
		}
		bits = bits[k:]
		return v
	}
	if mode := read(4); mode != 0b0010 {
		return "", fmt.Errorf("mode %04b, want alphanumeric", mode)
	}
	count := read(9)
	const charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
	var sb strings.Builder
	for ; count >= 2; count -= 2 {
		v := read(11)
		sb.WriteByte(charset[v/45])
		sb.WriteByte(charset[v%45])
	}
	if count == 1 {
		sb.WriteByte(charset[read(6)])
	}
	if term := read(4); term != 0 {
		return "", fmt.Errorf("terminator %04b", term)
	}
	return sb.String(), nil
}

// qrFormatWord is the 15-bit format information for an error correction level
// and mask: 5 data bits, 10 BCH bits, XOR 101010000010010.
func qrFormatWord(level, mask int) int {
	data := level<<3 | mask
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if rem&(1<<i) != 0 {
			rem ^= 0b10100110111 << (i - 10)
		}
	}
	return (data<<10 | rem) ^ 0b101010000010010
}

func TestRenderRecoveryQR_DecodesToTheKey(t *testing.T) {
	for range 20 {
		key, err := recoverykey.GenerateSymbols()
		require.NoError(t, err)
		for _, ink := range []bool{true, false} {
			text, err := renderRecoveryQR(key, ink)
			require.NoError(t, err)
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			assert.Len(t, lines, 19)
			assert.Equal(t, 37, len([]rune(lines[0])))
			got, err := decodeRecoveryQR(text, ink)
			require.NoError(t, err, "ink dark=%v", ink)
			assert.Equal(t, string(key), got, "ink dark=%v", ink)
		}
	}
}

// The decoder is not vacuous: one flipped data module changes what it reads.
func TestDecodeRecoveryQR_SeesAFlippedModule(t *testing.T) {
	key, err := recoverykey.GenerateSymbols()
	require.NoError(t, err)
	text, err := renderRecoveryQR(key, true)
	require.NoError(t, err)
	lines := strings.Split(text, "\n")
	// Module (28,28) is the first data bit; it is the top half of line 16, column 32.
	row := []rune(lines[16])
	row[32] = map[rune]rune{'█': '▄', '▄': '█', '▀': ' ', ' ': '▀'}[row[32]]
	lines[16] = string(row)
	got, err := decodeRecoveryQR(strings.Join(lines, "\n"), true)
	if err == nil {
		assert.NotEqual(t, string(key), got)
	}
}

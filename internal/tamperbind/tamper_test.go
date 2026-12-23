package tamperbind

// Test-only damage helper: reads a stored cell in its exact SQLite storage
// class, applies one damage operation, and restores the original afterwards.

import (
	"encoding/hex"
	"fmt"
	"strconv"
)

// cell is one stored value in its exact SQLite storage class. raw is the byte
// content (for integer/real, the decimal text).
type cell struct {
	typ string // integer | real | text | blob
	raw []byte
}

func (c cell) literal() string { return literalOf(c.typ, c.raw) }

func literalOf(typ string, raw []byte) string {
	switch typ {
	case "integer", "real":
		return string(raw)
	case "blob":
		return "X'" + hex.EncodeToString(raw) + "'"
	default: // text: CAST keeps the text class for arbitrary bytes
		return "CAST(X'" + hex.EncodeToString(raw) + "' AS TEXT)"
	}
}

func (w *world) readCell(table, col string, id uint) (cell, bool) {
	w.t.Helper()
	var typ, hx string
	row := w.db.Raw(fmt.Sprintf("SELECT typeof(%s), hex(%s) FROM %s WHERE id = ?", col, col, table), id).Row()
	if err := row.Scan(&typ, &hx); err != nil || typ == "null" {
		return cell{}, false // NULL cells have no bytes to damage
	}
	raw, err := hex.DecodeString(hx)
	if err != nil {
		w.t.Fatalf("hex of %s.%s id %d: %v", table, col, id, err)
	}
	return cell{typ: typ, raw: raw}, true
}

func (w *world) writeCell(table, col string, id uint, c cell) {
	w.t.Helper()
	// Identifiers come from the closed registry in this package, never input.
	if err := w.db.Exec(fmt.Sprintf("UPDATE %s SET %s = %s WHERE id = ?", table, col, c.literal()), id).Error; err != nil {
		w.t.Fatalf("write %s.%s id %d: %v", table, col, id, err)
	}
}

func (w *world) ids(table string) []uint {
	w.t.Helper()
	var ids []uint
	if err := w.db.Raw(fmt.Sprintf("SELECT id FROM %s ORDER BY id", table)).Scan(&ids).Error; err != nil {
		w.t.Fatal(err)
	}
	return ids
}

// damage is one named way to change a cell.
type damage struct {
	op  string
	val cell
}

// byteDamages returns the in-place damage set for one cell: single-bit flips at
// the first, last and middle byte (plus a high-bit flip for blobs), truncation
// to len-1, len/2 and 0 bytes, and extension by 1 byte and by 16 bytes.
// Integer cells get an equivalent numeric set (low-bit flip, high-bit flip,
// zero, +1).
func byteDamages(c cell) []damage {
	var out []damage
	if c.typ == "integer" {
		n, err := strconv.ParseInt(string(c.raw), 10, 64)
		if err != nil {
			return nil
		}
		for _, d := range []struct {
			op string
			v  int64
		}{{"int-flip-bit0", n ^ 1}, {"int-flip-bit20", n ^ (1 << 20)}, {"int-zero", 0}, {"int-plus1", n + 1}} {
			if d.v != n {
				out = append(out, damage{d.op, cell{"integer", []byte(strconv.FormatInt(d.v, 10))}})
			}
		}
		return out
	}
	if c.typ == "real" || len(c.raw) == 0 {
		return nil
	}
	n := len(c.raw)
	flip := func(op string, pos int, mask byte) {
		b := append([]byte(nil), c.raw...)
		b[pos] ^= mask
		out = append(out, damage{op, cell{c.typ, b}})
	}
	flip("flip-first", 0, 0x01)
	flip("flip-last", n-1, 0x01)
	flip("flip-mid", n/2, 0x01)
	if c.typ == "blob" {
		flip("flip-first-hibit", 0, 0x80)
		flip("flip-last-hibit", n-1, 0x80)
	}
	for _, k := range []struct {
		op string
		n  int
	}{{"truncate-1", n - 1}, {"truncate-half", n / 2}, {"truncate-0", 0}} {
		if k.n < n {
			out = append(out, damage{k.op, cell{c.typ, append([]byte(nil), c.raw[:k.n]...)}})
		}
	}
	out = append(out,
		damage{"extend-1", cell{c.typ, append(append([]byte(nil), c.raw...), 'A')}},
		damage{"extend-16", cell{c.typ, append(append([]byte(nil), c.raw...), make([]byte, 16)...)}})
	return out
}

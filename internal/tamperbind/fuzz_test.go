package tamperbind

// FuzzTamper picks the column, row, operation and position from the input bytes
// and applies the same oracle as the exhaustive tests. The seed corpus is
// generated from the exhaustive run's shape: every protected column crossed with
// every operation class, so a fresh fuzz run starts from the full matrix.
//
// Input layout: [0] column, [1] row, [2] operation, [3..4] position (big endian),
// [5] mask/fill byte.
//
// Does NOT verify (same limits as the exhaustive tests): the error returned, the
// undamaged-read direction, multi-cell damage, concurrency, PostgreSQL columns.
//
// A crashing input is written by the toolchain to testdata/fuzz/FuzzTamper/. Do not
// commit it: record the path and its sha256 only (registry rule).

import (
	"encoding/binary"
	"strconv"
	"testing"
)

const (
	opFlip = iota
	opTruncate
	opExtend
	opSwap
	opSetInt
	numOps
)

var fuzzW *world

// fuzzDamage derives one damage for cell c from the input bytes, or false when
// the operation does not apply to the cell's storage class.
func fuzzDamage(w *world, col column, id uint, orig cell, in []byte) (damage, bool) {
	op := int(in[2]) % numOps
	pos := int(binary.BigEndian.Uint16(in[3:5]))
	mask := in[5]
	if mask == 0 {
		mask = 1
	}
	switch op {
	case opSwap:
		sw := w.swapDamages(col, id, orig)
		if len(sw) == 0 {
			return damage{}, false
		}
		return sw[pos%len(sw)], true
	case opSetInt:
		if orig.typ != "integer" {
			return damage{}, false
		}
		v := int64(int32(binary.BigEndian.Uint32([]byte{in[3], in[4], in[5], in[2]})))
		return damage{"set-int", cell{"integer", []byte(strconv.FormatInt(v, 10))}}, true
	}
	if orig.typ == "integer" || len(orig.raw) == 0 {
		return damage{}, false
	}
	b := append([]byte(nil), orig.raw...)
	switch op {
	case opFlip:
		b[pos%len(b)] ^= mask
		return damage{"fuzz-flip", cell{orig.typ, b}}, true
	case opTruncate:
		return damage{"fuzz-truncate", cell{orig.typ, b[:pos%(len(b)+1)]}}, true
	default:
		for i := 0; i <= pos%33; i++ {
			b = append(b, mask)
		}
		return damage{"fuzz-extend", cell{orig.typ, b}}, true
	}
}

func fuzzSeeds(f *testing.F) {
	for c := range protected {
		for op := range numOps {
			f.Add([]byte{byte(c), 0, byte(op), 0, 0, 1})
			f.Add([]byte{byte(c), 3, byte(op), 0, 7, 0x80})
		}
	}
}

func FuzzTamper(f *testing.F) {
	fuzzSeeds(f)
	fuzzW = newWorld(f) // once per FuzzTamper invocation (its TempDir dies with it); every case restores its cell
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) < 6 {
			t.Skip()
		}
		w := fuzzW
		w.t = t // helpers must report on the per-input T inside the fuzz target
		col := protected[int(in[0])%len(protected)]
		rows := w.ids(col.table)
		id := rows[int(in[1])%len(rows)]
		if col.kind == kindCheckpoint {
			id = rows[len(rows)-1] // only the latest checkpoint row is verified, by design
		}
		orig, ok := w.readCell(col.table, col.col, id)
		if !ok {
			t.Skip()
		}
		d, ok := fuzzDamage(w, col, id, orig, in)
		if !ok {
			t.Skip()
		}
		if string(d.val.raw) == string(orig.raw) && d.val.typ == orig.typ {
			t.Skip()
		}
		vs := w.runCase(col, id, d, orig, realVerifiers)
		if u := unexplained(vs); len(u) > 0 {
			t.Fatalf("%d violation(s): %s", len(u), u[0])
		}
	})
}

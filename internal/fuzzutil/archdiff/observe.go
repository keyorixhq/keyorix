// Package archdiff digests the observable result of a function over a committed seed, so
// that two runs on different CPU architectures can be compared without keeping any seed or
// result bytes. See docs/fuzzing/arch-diff.md.
//
// The encoding is the same idea as the determinism oracle's Observe helper: a canonical,
// length-prefixed, type-tagged byte stream hashed with SHA-256. It never depends on the
// host byte order, the host word size or map iteration order, so a digest differs between
// two machines only when the observed value differs.
package archdiff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"
)

// MaskErrText removes wording the Go standard library randomizes on purpose: the
// encoding/json/v2 errors pick "cannot" or "unable to" at random (src/encoding/json/v2/
// errors.go, errorModalVerb), so two runs of the same input on one machine can differ.
func MaskErrText(s string) string { return strings.ReplaceAll(s, "unable to ", "cannot ") }

// Type tags of the canonical stream. Changing one changes every digest.
const (
	tagNil byte = iota + 1
	tagBool
	tagInt
	tagUint
	tagFloat
	tagString
	tagBytes
	tagList
	tagMap
	tagStruct
	tagErr
	tagPanic
	tagTime
	tagLabel
)

// canonicalNaN is the one NaN every NaN is folded to. The sign and payload of a NaN that
// came out of an arithmetic operation are chosen by the CPU (x86 produces the negative
// quiet NaN, arm64 the positive one) and the Go spec leaves them unspecified, so they are
// masked by default. FloatBits keeps them.
var canonicalNaN = math.Float64bits(math.NaN())

// Observer accumulates one canonical digest.
type Observer struct {
	h hash.Hash
}

// NewObserver returns an empty observer.
func NewObserver() *Observer { return &Observer{h: sha256.New()} }

func (o *Observer) tag(t byte) { o.h.Write([]byte{t}) }

func (o *Observer) uvarint(n uint64) {
	var b [binary.MaxVarintLen64]byte
	o.h.Write(b[:binary.PutUvarint(b[:], n)])
}

func (o *Observer) raw(t byte, b []byte) {
	o.tag(t)
	o.uvarint(uint64(len(b)))
	// codeql[go/weak-sensitive-data-hashing] -- the observer digests probe outputs, including KDF
	// results the probes compute from fuzz seeds, to compare them across architectures; no
	// credential is stored or verified with this hash.
	o.h.Write(b)
}

// Label separates logical steps of one probe, so that moving a value from one step to the
// next changes the digest.
func (o *Observer) Label(s string) { o.raw(tagLabel, []byte(s)) }

// Nil records an absent value.
func (o *Observer) Nil() { o.tag(tagNil) }

// Bool records a boolean.
func (o *Observer) Bool(v bool) {
	o.tag(tagBool)
	if v {
		o.h.Write([]byte{1})
	} else {
		o.h.Write([]byte{0})
	}
}

// Int records a signed integer of any width as 64 bits, so int, int32 and int64 agree.
func (o *Observer) Int(v int64) {
	o.tag(tagInt)
	o.uvarint(uint64(v)) // #nosec G115 -- a bit-for-bit encoding of the signed value
}

// Uint records an unsigned integer of any width (uintptr included) as 64 bits.
func (o *Observer) Uint(v uint64) {
	o.tag(tagUint)
	o.uvarint(v)
}

// Float records a float with the NaN payload masked.
func (o *Observer) Float(v float64) {
	if math.IsNaN(v) {
		o.FloatBits(math.Float64frombits(canonicalNaN))
		return
	}
	o.FloatBits(v)
}

// FloatBits records the exact bit pattern of a float, NaN sign and payload included.
func (o *Observer) FloatBits(v float64) {
	o.tag(tagFloat)
	o.uvarint(math.Float64bits(v))
}

// Str records a string.
func (o *Observer) Str(s string) { o.raw(tagString, []byte(s)) }

// Bytes records a byte slice; nil and empty are the same observation.
func (o *Observer) Bytes(b []byte) { o.raw(tagBytes, b) }

// Err records an error's text, or Nil for no error. Use ErrClass when the text carries
// operating-system wording or host paths.
func (o *Observer) Err(err error) {
	if err == nil {
		o.Nil()
		return
	}
	o.raw(tagErr, []byte(MaskErrText(err.Error())))
}

// ErrClass records only which of the given sentinel errors err matches (by errors.Is), as
// a bitmask, plus whether there was an error at all. It masks operating-system error text.
func (o *Observer) ErrClass(err error, classes ...error) {
	if err == nil {
		o.Nil()
		return
	}
	var mask uint64
	for i, c := range classes {
		if errors.Is(err, c) {
			mask |= 1 << uint(i)
		}
	}
	o.tag(tagErr)
	o.uvarint(mask)
}

// Panic records that the probe panicked. Only the dynamic type is kept: a panic message
// may quote the input.
func (o *Observer) Panic(v any) { o.raw(tagPanic, []byte(fmt.Sprintf("%T", v))) }

// Time records an instant as UTC nanoseconds plus the zone offset in seconds.
func (o *Observer) Time(t time.Time) {
	o.tag(tagTime)
	_, off := t.Zone()
	o.uvarint(uint64(t.UnixNano()))
	o.uvarint(uint64(int64(off))) // #nosec G115 -- a bit-for-bit encoding of the signed offset
}

// Any records an arbitrary value structurally: exported struct fields in declaration
// order, slices in order, maps sorted by the digest of their encoded key (never by
// iteration order), pointers by their target. Unexported fields, channels and funcs are
// skipped, and recorded as a Nil.
func (o *Observer) Any(v any) { o.value(reflect.ValueOf(v)) }

var timeType = reflect.TypeFor[time.Time]()

func (o *Observer) value(v reflect.Value) {
	if !v.IsValid() {
		o.Nil()
		return
	}
	if v.Type() == timeType && v.CanInterface() {
		o.Time(v.Interface().(time.Time))
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		o.Bool(v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		o.Int(v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		o.Uint(v.Uint())
	case reflect.Float32, reflect.Float64:
		o.Float(v.Float())
	case reflect.String:
		o.Str(v.String())
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			o.Nil()
			return
		}
		o.value(v.Elem())
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			o.Bytes(v.Bytes())
			return
		}
		o.tag(tagList)
		o.uvarint(uint64(v.Len())) // #nosec G115 -- Len is never negative
		for i := range v.Len() {
			o.value(v.Index(i))
		}
	case reflect.Map:
		o.tag(tagMap)
		o.uvarint(uint64(v.Len())) // #nosec G115 -- Len is never negative
		type kv struct {
			key string
			k   reflect.Value
		}
		keys := make([]kv, 0, v.Len())
		for it := v.MapRange(); it.Next(); {
			sub := NewObserver()
			sub.value(it.Key())
			keys = append(keys, kv{key: sub.Sum(), k: it.Key()})
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].key < keys[j].key })
		for _, e := range keys {
			o.value(e.k)
			o.value(v.MapIndex(e.k))
		}
	case reflect.Struct:
		o.tag(tagStruct)
		t := v.Type()
		for i := range v.NumField() {
			if !t.Field(i).IsExported() {
				continue
			}
			o.Str(t.Field(i).Name)
			o.value(v.Field(i))
		}
	default:
		o.Nil()
	}
}

// Sum returns the hex SHA-256 of everything recorded so far.
func (o *Observer) Sum() string { return hex.EncodeToString(o.h.Sum(nil)) }

// Observe returns the digest of the given values, recorded in order with the matching
// typed method for the common kinds and Any for the rest.
func Observe(parts ...any) string {
	o := NewObserver()
	for _, p := range parts {
		switch x := p.(type) {
		case nil:
			o.Nil()
		case string:
			o.Str(x)
		case []byte:
			o.Bytes(x)
		case bool:
			o.Bool(x)
		case error:
			o.Err(x)
		default:
			o.Any(p)
		}
	}
	return o.Sum()
}

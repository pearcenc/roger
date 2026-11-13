// Package wire implements the bounded SSH primitives used by Roger signatures.
package wire

import (
	"encoding/binary"
	"errors"
)

// ErrInvalid identifies malformed or noncanonical protocol values. Error messages
// deliberately contain no supplied data.
var ErrInvalid = errors.New("invalid wire value")

// Encoder accumulates SSH primitives. Its zero value is ready to use.
type Encoder struct{ data []byte }

// Uint32 appends an unsigned integer in network byte order.
func (e *Encoder) Uint32(v uint32) { e.data = binary.BigEndian.AppendUint32(e.data, v) }

// Uint64 appends an unsigned integer in network byte order.
func (e *Encoder) Uint64(v uint64) { e.data = binary.BigEndian.AppendUint64(e.data, v) }

// String appends a bounded SSH string; it never truncates its length.
func (e *Encoder) String(v []byte) error {
	if uint64(len(v)) > uint64(^uint32(0)) {
		return ErrInvalid
	}
	e.Uint32(uint32(len(v)))
	e.data = append(e.data, v...)
	return nil
}

// MPInt appends a validated positive, minimal mpint body as an SSH string.
func (e *Encoder) MPInt(v []byte) error {
	if err := PositiveMPInt(v); err != nil {
		return err
	}
	return e.String(v)
}

// Bytes returns a copy so callers cannot change an encoded message.
func (e *Encoder) Bytes() []byte { return append([]byte(nil), e.data...) }

// Decoder reads a caller-bounded buffer without allocating from untrusted lengths.
// NewDecoder copies the buffer to prevent mutation during validation.
type Decoder struct {
	data   []byte
	offset int
}

// NewDecoder rejects a buffer larger than the context's maximum.
func NewDecoder(data []byte, maximum int) (*Decoder, error) {
	if maximum < 0 || len(data) > maximum {
		return nil, ErrInvalid
	}
	return &Decoder{data: append([]byte(nil), data...)}, nil
}
func (d *Decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.data)-d.offset {
		return nil, ErrInvalid
	}
	v := d.data[d.offset : d.offset+n]
	d.offset += n
	return v, nil
}

// Uint32 reads an unsigned integer in network byte order.
func (d *Decoder) Uint32() (uint32, error) {
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

// Uint64 reads an unsigned integer in network byte order.
func (d *Decoder) Uint64() (uint64, error) {
	b, err := d.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// String reads a string only after checking its length against both bounds.
func (d *Decoder) String(maximum int) ([]byte, error) {
	n, err := d.Uint32()
	if err != nil || maximum < 0 || uint64(n) > uint64(maximum) || uint64(n) > uint64(len(d.data)-d.offset) {
		return nil, ErrInvalid
	}
	b, err := d.take(int(n))
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), b...), nil
}

// MPInt reads a bounded positive mpint, rejecting zero and nonminimal encodings.
func (d *Decoder) MPInt(maximum int) ([]byte, error) {
	body, err := d.String(maximum)
	if err != nil {
		return nil, err
	}
	if err := PositiveMPInt(body); err != nil {
		return nil, err
	}
	return body, nil
}

// End rejects bytes after the final expected field.
func (d *Decoder) End() error {
	if d.offset != len(d.data) {
		return ErrInvalid
	}
	return nil
}

// PositiveMPInt validates a nonzero, positive, minimally encoded SSH mpint body.
func PositiveMPInt(v []byte) error {
	if len(v) == 0 || v[0]&0x80 != 0 || (v[0] == 0 && (len(v) == 1 || v[1]&0x80 == 0)) {
		return ErrInvalid
	}
	return nil
}

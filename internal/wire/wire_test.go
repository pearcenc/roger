package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// SWT-001 and GOT-001: SSH primitives and strict bounds.
func TestPrimitives(t *testing.T) {
	var e Encoder
	e.Uint32(0x01020304)
	e.Uint64(0xfedcba9876543210)
	if err := e.String([]byte{0, 255}); err != nil {
		t.Fatal(err)
	}
	expected, _ := hex.DecodeString("01020304fedcba98765432100000000200ff")
	if !bytes.Equal(e.Bytes(), expected) {
		t.Fatal("wrong byte order")
	}
	for n := 0; n <= len(expected); n++ {
		d, err := NewDecoder(expected[:n], len(expected))
		if err != nil {
			t.Fatal(err)
		}
		a, errA := d.Uint32()
		b, errB := d.Uint64()
		c, errC := d.String(2)
		valid := errA == nil && errB == nil && errC == nil && d.End() == nil
		if valid != (n == len(expected)) {
			t.Fatalf("prefix %d accepted = %v", n, valid)
		}
		if valid && (a != 0x01020304 || b != 0xfedcba9876543210 || !bytes.Equal(c, []byte{0, 255})) {
			t.Fatal("round trip differs")
		}
	}
	for _, data := range [][]byte{{255, 255, 255, 255}, {0, 0, 0, 3, 1, 2}, {0, 0, 0, 2, 1, 2}} {
		d, err := NewDecoder(data, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.String(1); err == nil {
			t.Fatal("overrun or limit accepted")
		}
	}
	d, err := NewDecoder([]byte{0, 0, 0, 0, 42}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.String(0); err != nil {
		t.Fatal(err)
	}
	if d.End() == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := NewDecoder(expected, len(expected)-1); err == nil {
		t.Fatal("oversize buffer accepted")
	}
	for _, value := range [][]byte{nil, {}, {0}, {128}, {255}, {0, 1}, {0, 0, 128}} {
		var e Encoder
		if err := e.MPInt(value); err == nil {
			t.Fatal("invalid mpint encoded")
		}
		if err := e.String(value); err != nil {
			t.Fatal(err)
		}
		d, err := NewDecoder(e.Bytes(), 100)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.MPInt(100); err == nil {
			t.Fatal("invalid mpint decoded")
		}
	}
	for _, value := range [][]byte{{1}, {127}, {0, 128}, {1, 0}} {
		var e Encoder
		if err := e.MPInt(value); err != nil {
			t.Fatal(err)
		}
		d, err := NewDecoder(e.Bytes(), 100)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := d.MPInt(100)
		if err != nil || !bytes.Equal(actual, value) || d.End() != nil {
			t.Fatal("mpint round trip differs")
		}
	}
}

func FuzzDecoder(f *testing.F) {
	for _, value := range [][]byte{{}, {0, 0, 0, 0}, {255, 255, 255, 255}, {0, 0, 0, 1, 128}, {0, 0, 0, 2, 0, 128}} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := NewDecoder(data, 65536)
		if err != nil {
			return
		}
		body, err := d.MPInt(4096)
		if err != nil {
			return
		}
		if d.End() == nil {
			var e Encoder
			if err := e.MPInt(body); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(e.Bytes(), data) {
				t.Fatal("round trip differs")
			}
		}
	})
}

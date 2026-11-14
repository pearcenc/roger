// Package api defines the typed certificate API and strict JSON boundary.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid input")
var ErrUnknownField = errors.New("unknown field")
var ErrUnsupportedVersion = errors.New("unsupported version")

// DecodeV1 preserves strict schema errors and distinguishes a future protocol
// version from malformed or missing version data without reflecting input.
func DecodeV1(data []byte, dst any) error {
	if err := Decode(data, dst); err != nil {
		return err
	}
	var header struct {
		V *int `json:"v"`
	}
	if json.Unmarshal(data, &header) != nil || header.V == nil {
		return ErrInvalid
	}
	if *header.V != 1 {
		return ErrUnsupportedVersion
	}
	return nil
}

// Decode rejects duplicate members (even escaped aliases), unknown fields and trailing data.
func Decode(data []byte, dst any) error {
	if len(data) > 65536 || !utf8.Valid(data) || !json.Valid(data) || len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := walk(d, 0); err != nil {
		return err
	}
	if err := exactFields(data, reflect.TypeOf(dst)); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return ErrInvalid
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func walk(d *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return ErrInvalid
			}
			s, ok := key.(string)
			if !ok || seen[s] {
				return ErrInvalid
			}
			seen[s] = true
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return ErrInvalid
	}
	_, err = d.Token()
	return err
}

// encoding/json accepts case-insensitive aliases by default. Protocol member names are exact.
func exactFields(data []byte, kind reflect.Type) error {
	for kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	switch kind.Kind() {
	case reflect.Struct:
		var members map[string]json.RawMessage
		if json.Unmarshal(data, &members) != nil {
			return ErrInvalid
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < kind.NumField(); i++ {
			field := kind.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				fields[name] = field.Type
			}
		}
		for name, value := range members {
			field, ok := fields[name]
			if !ok {
				return ErrUnknownField
			}
			if err := exactFields(value, field); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if kind.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var values []json.RawMessage
		if json.Unmarshal(data, &values) != nil {
			return ErrInvalid
		}
		for _, value := range values {
			if err := exactFields(value, kind.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		var values map[string]json.RawMessage
		if json.Unmarshal(data, &values) != nil {
			return ErrInvalid
		}
		for _, value := range values {
			if err := exactFields(value, kind.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

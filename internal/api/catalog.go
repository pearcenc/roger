package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"regexp"
)

const MaxCatalogBytes = 32768

type CatalogItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}
type CatalogPublication struct {
	V     int           `json:"v"`
	Items []CatalogItem `json:"items"`
}
type PublishedCatalog struct {
	V           int           `json:"v"`
	HostID      string        `json:"hostId"`
	PublishedAt uint64        `json:"publishedAt"`
	Digest      string        `json:"digest"`
	Items       []CatalogItem `json:"items"`
}
type CatalogStatus struct {
	V           int     `json:"v"`
	HostID      string  `json:"hostId"`
	Enabled     bool    `json:"enabled"`
	PublishedAt *uint64 `json:"publishedAt,omitempty"`
	Digest      string  `json:"digest,omitempty"`
}

func (item *CatalogItem) UnmarshalJSON(data []byte) error {
	if !present(data, "id", "name", "category") {
		return ErrInvalid
	}
	type plain CatalogItem
	return json.Unmarshal(data, (*plain)(item))
}

func (catalog *PublishedCatalog) UnmarshalJSON(data []byte) error {
	if !present(data, "v", "hostId", "publishedAt", "digest", "items") {
		return ErrInvalid
	}
	type plain PublishedCatalog
	return json.Unmarshal(data, (*plain)(catalog))
}

var catalogItemID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Require presence and non-null values as well as exact keys/types. Decode
// already rejects duplicate members, case aliases and unknown provider fields.
func present(data []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}

func DecodeCatalog(data []byte) (CatalogPublication, error) {
	var p CatalogPublication
	if len(data) > MaxCatalogBytes {
		return p, ErrInvalid
	}
	if err := DecodeV1(data, &p); err != nil {
		return p, err
	}
	if !present(data, "v", "items") || p.Items == nil {
		return p, ErrInvalid
	}
	var raw struct {
		Items []json.RawMessage `json:"items"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return p, ErrInvalid
	}
	seen := map[string]bool{}
	for i, item := range p.Items {
		if !present(raw.Items[i], "id", "name", "category") || !catalogItemID.MatchString(item.ID) || item.Category == "" || seen[item.ID] {
			return CatalogPublication{}, ErrInvalid
		}
		seen[item.ID] = true
	}
	return p, nil
}

func (p CatalogPublication) String() string       { return "[catalog metadata redacted]" }
func (p CatalogPublication) LogValue() slog.Value { return slog.StringValue(p.String()) }
func (p PublishedCatalog) String() string         { return "[published catalog redacted]" }
func (p PublishedCatalog) LogValue() slog.Value   { return slog.StringValue(p.String()) }

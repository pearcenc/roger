package rogercli

import "github.com/pearcenc/roger/internal/api"

var errInvalid = api.ErrInvalid

func decode(data []byte, dst any) error { return api.Decode(data, dst) }

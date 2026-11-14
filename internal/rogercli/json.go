package rogercli

import "github.com/joshpearce/roger/internal/api"

var errInvalid = api.ErrInvalid

func decode(data []byte, dst any) error { return api.Decode(data, dst) }

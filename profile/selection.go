package profile

import "github.com/fxamacker/cbor/v2"

// ValidateSelection prevents an ignored/competing selector from changing the
// upstream query after admission has authorized a single immutable CoRIM ID.
func ValidateSelection(data []byte, coserv bool) error {
	if coserv {
		envelope, err := fields(data, 0, 1)
		if err != nil {
			return ErrInvalid
		}
		data = envelope[1]
	}
	query, err := fields(data, 3)
	if err != nil {
		return ErrInvalid
	}
	var selectors [][]cbor.RawMessage
	if decode(query[3], &selectors) != nil || len(selectors) != 1 || len(selectors[0]) != 2 {
		return ErrInvalid
	}
	var kind uint64
	var id string
	if decode(selectors[0][0], &kind) != nil || kind != 2 || decode(selectors[0][1], &id) != nil || id == "" {
		return ErrInvalid
	}
	return nil
}

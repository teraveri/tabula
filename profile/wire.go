package profile

import "github.com/fxamacker/cbor/v2"

// ValidateWire rejects ambiguous CBOR before the upstream semantic decoder.
// This profile supports only a protected algorithm/type/key-id/meta header set.
func ValidateWire(data []byte) error {
	var outer cbor.RawTag
	if decode(data, &outer) != nil || outer.Number != 18 {
		return ErrInvalid
	}
	var parts []cbor.RawMessage
	if decode(outer.Content, &parts) != nil || len(parts) != 4 {
		return ErrInvalid
	}
	var unprotected map[uint64]any
	if decode(parts[1], &unprotected) != nil || len(unprotected) != 0 {
		return ErrInvalid
	}
	var protected []byte
	if decode(parts[0], &protected) != nil {
		return ErrInvalid
	}
	h, e := fields(protected, 1, 3, 4, 8)
	if e != nil {
		return e
	}
	var ignored any
	if decode(protected, &ignored) != nil {
		return ErrInvalid
	}
	var meta []byte
	if decode(h[8], &meta) != nil || decode(meta, &ignored) != nil {
		return ErrInvalid
	}
	m, err := fields(meta, 0)
	if err != nil {
		return ErrInvalid
	}
	if _, err = fields(m[0], 0); err != nil {
		return ErrInvalid
	}
	var payload []byte
	if decode(parts[2], &payload) != nil || decode(payload, &ignored) != nil {
		return ErrInvalid
	}
	var rim cbor.RawTag
	if decode(payload, &rim) != nil || rim.Number != 501 {
		return ErrInvalid
	}
	body, err := fields(rim.Content, 0, 1, 3, 4)
	if err != nil {
		return ErrInvalid
	}
	if _, err = fields(body[4], 0, 1); err != nil {
		return ErrInvalid
	}
	return nil
}

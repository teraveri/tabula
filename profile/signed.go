package profile

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/veraison/corim/corim"
)

const MaxArtifact = 8 * 1024 * 1024

var ErrScope = errors.New("publisher authority does not cover reference scope")

// Authority comes from consumer/operator policy, never from a fetched artifact.
type Authority struct {
	Publisher    string
	PublicKey    ed25519.PublicKey
	Namespaces   []string
	Environments []string
}

// VerifySigned authenticates the original bytes and enforces the profile and
// caller-owned publisher scope. It does not establish current store activation
// or appraise hardware evidence. Returned platform data cannot add trust roots.
func VerifySigned(data []byte, authority Authority) (*corim.SignedCorim, *Material, error) {
	if len(data) == 0 || len(data) > MaxArtifact || len(authority.PublicKey) != 32 || ValidateWire(data) != nil {
		return nil, nil, ErrInvalid
	}
	var signed corim.SignedCorim
	if signed.FromCOSE(data) != nil {
		return nil, nil, ErrInvalid
	}
	kid := sha256.Sum256(authority.PublicKey)
	if string(signed.KeyID) != hex.EncodeToString(kid[:]) || signed.Verify(authority.PublicKey) != nil {
		return nil, nil, ErrInvalid
	}
	material, err := Validate(&signed.UnsignedCorim)
	if err != nil {
		return nil, nil, err
	}
	p := material.Provenance
	if signed.Meta.Signer.Name != authority.Publisher || p.Publisher != authority.Publisher || !slices.Contains(authority.Namespaces, p.Namespace) || !slices.Contains(authority.Environments, p.Environment) {
		return nil, nil, ErrScope
	}
	return &signed, material, nil
}

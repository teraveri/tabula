package profile

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/corim/corim"
)

// This optional boundary check consumes a freshly generated synthetic fixture,
// never live evidence. The reproducible check script invokes both toolchains.
func TestRustSignedCoRIM(t *testing.T) {
	directory := os.Getenv("SANCTIO_FIXTURE")
	if directory == "" {
		t.Skip("run check.py for fresh Rust/Go interoperability fixture")
	}
	raw, e := os.ReadFile(filepath.Join(directory, "fixture.cose"))
	if e != nil {
		t.Fatal(e)
	}
	var trust struct {
		PublicKey string `json:"public_key"`
	}
	b, e := os.ReadFile(filepath.Join(directory, "trust.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &trust); e != nil {
		t.Fatal(e)
	}
	pub, e := base64.StdEncoding.DecodeString(trust.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	if ValidateWire(raw) != nil {
		t.Fatal("invalid Rust wire shape")
	}
	var signed corim.SignedCorim
	if e = signed.FromCOSE(raw); e != nil {
		t.Fatalf("Go decode of Rust COSE: %v", e)
	}
	if e = signed.Verify(ed25519.PublicKey(pub)); e != nil {
		t.Fatalf("Go verification of Rust signature: %v", e)
	}
	_, m, e := VerifySigned(raw, Authority{Publisher: "TEST", PublicKey: ed25519.PublicKey(pub), Namespaces: []string{"test"}, Environments: []string{"genoa"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, err := VerifySigned(raw, Authority{Publisher: "TEST", PublicKey: ed25519.PublicKey(pub), Namespaces: []string{"test"}, Environments: []string{"other"}}); err != ErrScope {
		t.Fatal("consumer scope not enforced")
	}
	if m.ID != "test/fixture-v1" || m.Provenance.Environment != "genoa" {
		t.Fatal("wrong material")
	}
}
func TestStrictJSON(t *testing.T) {
	for _, input := range []string{`{"x":1,"x":2}`, `{"x":{"a":1,"a":2}}`, `{"unknown":1}`, `{} {}`} {
		var target struct {
			X any `json:"x"`
		}
		if StrictJSON([]byte(input), &target) == nil {
			t.Fatal("accepted malformed JSON")
		}
	}
}

package tabula

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/gin-gonic/gin"
	"github.com/jandigitrust/tabula/profile"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/veraison/corim/corim"
	"github.com/veraison/corim/coserv"
	"github.com/veraison/go-cose"
	"github.com/veraison/services/provisioning/lifecycle"
	"github.com/veraison/swid"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func publication(t *testing.T, id string) ([]byte, Publisher) { return alteredPublication(t, id, nil) }
func alteredPublication(t *testing.T, id string, change func(*corim.SignedCorim)) ([]byte, Publisher) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	raw := func(v any) map[uint64]any { return map[uint64]any{4: cbor.Tag{Number: 560, Content: mustJSON(t, v)}} }
	modelName := "synthetic-test-model/1"
	prov := profile.Provenance{MeasurementModel: &modelName, Schema: "sanctio.provenance/v1", Publisher: "TEST", Namespace: "test", Environment: "genoa", Acquisition: "build-manifest", MeasurementProfile: profile.MeasurementProfile, SourceSHA256: hex.EncodeToString(make([]byte, 32)), BuildSHA256: hex.EncodeToString(make([]byte, 32)), DeploymentProfile: "synthetic", Coverage: []string{"boot_aggregate", "kernel_modules"}, ReviewStatus: "approved", ApprovedAt: uint64(time.Now().Unix())}
	reference := map[string]any{"ima_measurements": []any{map[string]any{"PCR": 10}}, "pcr10_sha256": hex.EncodeToString(make([]byte, 32))}
	platform := map[string]any{"product": "Genoa", "ark_sha256": hex.EncodeToString(make([]byte, 32)), "minimum_tcb": []uint8{1, 2, 3, 4}, "launch_measurement": hex.EncodeToString(make([]byte, 48))}
	// JSON []uint8 is base64; use explicit integer array in platform policy.
	platform["minimum_tcb"] = []int{1, 2, 3, 4}
	measurements := []any{map[uint64]any{0: 0, 1: map[uint64]any{2: []any{[]any{1, make([]byte, 32)}}}}, map[uint64]any{0: 1, 1: raw(reference)}, map[uint64]any{0: 2, 1: raw(platform)}, map[uint64]any{0: 3, 1: raw(prov)}}
	mid, e := cbor.Marshal(map[uint64]any{1: map[uint64]any{0: id}, 4: map[uint64]any{0: []any{[]any{map[uint64]any{0: map[uint64]any{1: "test", 2: "genoa"}}, measurements}}}})
	if e != nil {
		t.Fatal(e)
	}
	unsigned, e := cbor.Marshal(cbor.Tag{Number: 501, Content: map[uint64]any{0: id, 1: []any{cbor.Tag{Number: 506, Content: mid}}, 3: cbor.Tag{Number: 32, Content: profile.ID}, 4: map[uint64]any{0: cbor.Tag{Number: 1, Content: time.Now().Unix() - 1}, 1: cbor.Tag{Number: 1, Content: time.Now().Unix() + 3600}}}})
	if e != nil {
		t.Fatal(e)
	}
	var rim corim.UnsignedCorim
	if e = rim.FromCBOR(unsigned); e != nil {
		t.Fatal(e)
	}
	var signed corim.SignedCorim
	signed.UnsignedCorim = rim
	signed.Meta = *corim.NewMeta().SetSigner("TEST", nil)
	h := sha256.Sum256(pub)
	signed.KeyID = []byte(hex.EncodeToString(h[:]))
	signer, e := cose.NewSigner(cose.AlgorithmEdDSA, key)
	if e != nil {
		t.Fatal(e)
	}
	if change != nil {
		change(&signed)
	}
	data, e := signed.Sign(signer)
	if e != nil {
		t.Fatal(e)
	}
	return data, Publisher{Name: "TEST", PublicKey: base64.StdEncoding.EncodeToString(pub), Namespaces: []string{"test"}, Environments: []string{"genoa"}}
}
func testEngine(t *testing.T, publisher Publisher) (*Engine, Config, ed25519.PrivateKey) {
	t.Helper()
	root := t.TempDir()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := jwk.FromRaw(key.Public())
	if e != nil {
		t.Fatal(e)
	}
	pub.Set(jwk.KeyIDKey, "identity-test")
	pub.Set(jwk.AlgorithmKey, jwa.EdDSA)
	set := jwk.NewSet()
	set.AddKey(pub)
	jwks := filepath.Join(root, "jwks.json")
	os.WriteFile(jwks, mustJSON(t, set), 0600)
	cfg := Config{Listen: "127.0.0.1:0", Database: filepath.Join(root, "store.db"), Issuer: "https://issuer.example", Audience: "tabula", JWKS: jwks,
		Principals: []Principal{{Subject: "alice", Namespaces: []string{"test"}, Publishers: []string{"TEST"}, Actions: []string{"submit", "activate", "deactivate", "read"}}}, Publishers: []Publisher{publisher}}
	e1, e := Open(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	return e1, cfg, key
}
func query(t *testing.T, id string) string {
	t.Helper()
	q, e := coserv.NewRimQuery(coserv.RimSelectorTypeCorim, *swid.NewTagID(id))
	if e != nil {
		t.Fatal(e)
	}
	request, e := coserv.NewCoserv(profile.ID, *q)
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := request.ToBase64Url()
	if e != nil {
		t.Fatal(e)
	}
	return encoded
}
func hasArtifact(t *testing.T, e *Engine, id string) bool {
	t.Helper()
	b, err := e.Query(query(t, id))
	if err != nil {
		t.Fatal(err)
	}
	var response coserv.Coserv
	if err = response.FromCBOR(b); err != nil {
		t.Fatal(err)
	}
	return response.Results != nil && response.Results.RIMs != nil
}
func lifecycleBytes(t *testing.T, id string) []byte {
	t.Helper()
	q, e := lifecycle.NewRimQuery(coserv.RimSelectorTypeCorim, *swid.NewTagID(id))
	if e != nil {
		t.Fatal(e)
	}
	b, e := q.ToCBOR()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestPublicationLifecycleAndRestart(t *testing.T) {
	data, pub := publication(t, "test/item")
	e, cfg, _ := testEngine(t, pub)
	p := cfg.Principals[0]
	if err := e.Submit(p, data); err != nil {
		t.Fatal(err)
	}
	if hasArtifact(t, e, "test/item") {
		t.Fatal("inactive publication leaked")
	}
	if err := e.Submit(p, data); err != nil {
		t.Fatal("idempotent submit", err)
	}
	if err := e.SetActive(p, lifecycleBytes(t, "test/item"), true); err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(t, e, "test/item") {
		t.Fatal("active artifact missing")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !hasArtifact(t, e, "test/item") {
		t.Fatal("activation lost on restart")
	}
	if err = e.SetActive(p, lifecycleBytes(t, "test/item"), false); err != nil {
		t.Fatal(err)
	}
	if hasArtifact(t, e, "test/item") {
		t.Fatal("deactivated publication leaked")
	}
}
func TestDeniedOperationsHaveNoEffects(t *testing.T) {
	data, pub := publication(t, "test/item")
	e, cfg, _ := testEngine(t, pub)
	defer e.Close()
	p := cfg.Principals[0]
	changed := append([]byte(nil), data...)
	changed[len(changed)-1] ^= 1
	if e.Submit(p, changed) == nil {
		t.Fatal("tampered signature accepted")
	}
	wrong := p
	wrong.Namespaces = []string{"other"}
	if e.Submit(wrong, data) == nil {
		t.Fatal("wrong namespace accepted")
	}
	if e.Submit(p, data) != nil {
		t.Fatal("valid publication denied")
	}
	wrong.Actions = []string{"submit"}
	if e.SetActive(wrong, lifecycleBytes(t, "test/item"), true) == nil {
		t.Fatal("unauthorized activation accepted")
	}
	if hasArtifact(t, e, "test/item") {
		t.Fatal("denied operation changed activation")
	}
	other, _ := publication(t, "test/item")
	if e.Submit(p, other) == nil {
		t.Fatal("different signer accepted")
	}
}
func TestBearerAuthentication(t *testing.T) {
	_, pub := publication(t, "test/item")
	e, cfg, key := testEngine(t, pub)
	defer e.Close()
	gin.SetMode(gin.TestMode)
	gin.DefaultWriter = io.Discard
	gin.DefaultErrorWriter = io.Discard
	server := httptest.NewServer(e.Handler())
	defer server.Close()
	for _, tc := range []struct {
		subject, issuer, audience string
		expires                   time.Time
		want                      int
	}{{"alice", cfg.Issuer, cfg.Audience, time.Now().Add(time.Hour), 200}, {"alice", cfg.Issuer, cfg.Audience, time.Now().Add(-time.Minute), 401}, {"alice", "wrong", cfg.Audience, time.Now().Add(time.Hour), 401}, {"alice", cfg.Issuer, "wrong", time.Now().Add(time.Hour), 401}, {"mallory", cfg.Issuer, cfg.Audience, time.Now().Add(time.Hour), 403}} {
		token := jwt.New()
		token.Set(jwt.SubjectKey, tc.subject)
		token.Set(jwt.IssuerKey, tc.issuer)
		token.Set(jwt.AudienceKey, []string{tc.audience})
		token.Set(jwt.ExpirationKey, tc.expires)
		signer, _ := jwk.FromRaw(key)
		signer.Set(jwk.KeyIDKey, "identity-test")
		signed, err := jwt.Sign(token, jwt.WithKey(jwa.EdDSA, signer))
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", server.URL+"/identity", nil)
		req.Header.Set("Authorization", "Bearer "+string(signed))
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != tc.want {
			t.Fatalf("auth status %d wanted %d", response.StatusCode, tc.want)
		}
	}
}

func TestConflictingExpiredAndWrongScopeHaveNoEffects(t *testing.T) {
	data, pub := publication(t, "test/item")
	e, cfg, _ := testEngine(t, pub)
	defer e.Close()
	p := cfg.Principals[0]
	if err := e.Submit(p, data); err != nil {
		t.Fatal(err)
	}
	other, otherPub := publication(t, "test/item")
	e.cfg.Publishers = append(e.cfg.Publishers, otherPub)
	if err := e.Submit(p, other); err != ErrConflict {
		t.Fatalf("expected immutable conflict, got %v", err)
	}
	expired, expiredPub := alteredPublication(t, "test/expired", func(s *corim.SignedCorim) {
		before := time.Now().Add(-2 * time.Hour)
		s.UnsignedCorim.RimValidity = &corim.Validity{NotBefore: &before, NotAfter: time.Now().Add(-time.Hour)}
	})
	e.cfg.Publishers = append(e.cfg.Publishers, expiredPub)
	if e.Submit(p, expired) == nil {
		t.Fatal("expired material accepted")
	}
	wrong, wrongPub := publication(t, "test/wrong-environment")
	wrongPub.Environments = []string{"other"}
	e.cfg.Publishers = append(e.cfg.Publishers, wrongPub)
	if e.Submit(p, wrong) == nil {
		t.Fatal("unauthorized environment accepted")
	}
	var publications, events int
	e.st.DB.NewRaw(`SELECT COUNT(*) FROM reference_service_publications`).Scan(e.st.Ctx, &publications)
	e.st.DB.NewRaw(`SELECT COUNT(*) FROM reference_service_events`).Scan(e.st.Ctx, &events)
	if publications != 1 || events != 1 {
		t.Fatal("rejected publication changed persistent state")
	}
	// Removing the publisher key also gates retrieval of already activated data.
	if err := e.SetActive(p, lifecycleBytes(t, "test/item"), true); err != nil {
		t.Fatal(err)
	}
	e.cfg.Publishers = nil
	if hasArtifact(t, e, "test/item") {
		t.Fatal("revoked publisher still distributed")
	}
}

func TestIdentityVerificationKeysMustBePublicAndAsymmetric(t *testing.T) {
	_, pub := publication(t, "test/item")
	engine, cfg, private := testEngine(t, pub)
	engine.Close()
	for _, raw := range []any{[]byte("synthetic-hmac-test-secret"), private} {
		key, err := jwk.FromRaw(raw)
		if err != nil {
			t.Fatal(err)
		}
		key.Set(jwk.KeyIDKey, "test")
		if key.KeyType() == jwa.OctetSeq {
			key.Set(jwk.AlgorithmKey, jwa.HS256)
		} else {
			key.Set(jwk.AlgorithmKey, jwa.EdDSA)
		}
		set := jwk.NewSet()
		set.AddKey(key)
		if err = os.WriteFile(cfg.JWKS, mustJSON(t, set), 0600); err != nil {
			t.Fatal(err)
		}
		opened, err := Open(context.Background(), cfg)
		if err == nil {
			opened.Close()
			t.Fatal("non-public identity verification key accepted")
		}
	}
}

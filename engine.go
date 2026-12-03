package tabula

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/jandigitrust/tabula/profile"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/uptrace/bun"
	"github.com/veraison/corim-store/pkg/model"
	"github.com/veraison/corim-store/pkg/store"
	"github.com/veraison/corim/corim"
	"github.com/veraison/corim/coserv"
	"github.com/veraison/services/provisioning/lifecycle"
)

const MaxArtifact = profile.MaxArtifact

var ErrDenied = errors.New("operation not authorized")
var ErrMaterial = errors.New("reference material rejected")
var ErrConflict = errors.New("publication identity already has different bytes")

type Receipt struct {
	ID          string `json:"id"`
	Digest      string `json:"sha256"`
	Namespace   string `json:"namespace"`
	Publisher   string `json:"publisher"`
	Environment string `json:"environment"`
	Profile     string `json:"profile"`
	Active      bool   `json:"active"`
	NotAfter    int64  `json:"not_after"`
}

// Engine serializes publication transactions and admission policy. The file
// lock prevents a second process from writing the same SQLite service state.
type Engine struct {
	cfg  Config
	st   *store.Store
	jwks jwk.Set
	mu   sync.Mutex
	lock *os.File
}

func boundedFile(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("cannot open configured file")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("configured file exceeds bounds")
	}
	return b, nil
}
func Open(ctx context.Context, cfg Config) (*Engine, error) {
	lock, e := os.OpenFile(cfg.Database+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, errors.New("service database is already open")
	}
	failed := true
	defer func() {
		if failed {
			lock.Close()
		}
	}()
	keys, e := boundedFile(cfg.JWKS, 1024*1024)
	if e != nil {
		return nil, e
	}
	var jwksJSON map[string]any
	if profile.StrictJSON(keys, &jwksJSON) != nil {
		return nil, errors.New("invalid identity-provider JWKS")
	}
	set, e := jwk.Parse(keys)
	if e != nil || !publicSigningKeys(set) {
		return nil, errors.New("invalid identity-provider JWKS")
	}
	st, e := store.Open(ctx, store.NewConfig("sqlite", "file:"+cfg.Database+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"))
	if e != nil {
		return nil, errors.New("cannot open reference store")
	}
	st.DB.(*bun.DB).SetMaxOpenConns(1)
	if e = st.Init(); e != nil {
		st.Close()
		return nil, errors.New("cannot initialize reference store")
	}
	_, e = st.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS reference_service_publications (id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, namespace TEXT NOT NULL, publisher TEXT NOT NULL, environment TEXT NOT NULL, profile TEXT NOT NULL, active BOOLEAN NOT NULL, not_after INTEGER NOT NULL)`)
	if e != nil {
		st.Close()
		return nil, e
	}
	_, e = st.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS reference_service_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL, action TEXT NOT NULL, digest TEXT NOT NULL, occurred_at INTEGER NOT NULL)`)
	if e != nil {
		st.Close()
		return nil, e
	}
	failed = false
	return &Engine{cfg: cfg, st: st, jwks: set, lock: lock}, nil
}
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.st.Close()
	e.lock.Close()
	return err
}
func authorized(p Principal, action string, r Receipt) bool {
	return slices.Contains(p.Actions, action) && slices.Contains(p.Namespaces, r.Namespace) && slices.Contains(p.Publishers, r.Publisher)
}
func (e *Engine) admit(data []byte) (*corim.SignedCorim, *profile.Material, error) {
	if len(data) == 0 || len(data) > MaxArtifact || profile.ValidateWire(data) != nil {
		return nil, nil, ErrMaterial
	}
	var signed corim.SignedCorim
	if signed.FromCOSE(data) != nil {
		return nil, nil, ErrMaterial
	}
	for _, p := range e.cfg.Publishers {
		pub, _ := base64.StdEncoding.DecodeString(p.PublicKey)
		hash := sha256.Sum256(pub)
		if string(signed.KeyID) != hex.EncodeToString(hash[:]) {
			continue
		}
		parsed, material, err := profile.VerifySigned(data, profile.Authority{Publisher: p.Name, PublicKey: ed25519.PublicKey(pub), Namespaces: p.Namespaces, Environments: p.Environments})
		if errors.Is(err, profile.ErrScope) {
			return nil, nil, ErrDenied
		}
		if err != nil {
			return nil, nil, ErrMaterial
		}
		return parsed, material, nil
	}
	return nil, nil, ErrDenied
}
func (e *Engine) receipt(st *store.Store, id string) (Receipt, error) {
	var r Receipt
	err := st.DB.NewRaw(`SELECT * FROM reference_service_publications WHERE id = ?`, id).Scan(st.Ctx, &r)
	return r, err
}
func (e *Engine) Submit(p Principal, data []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	signed, material, err := e.admit(data)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(data)
	r := Receipt{ID: material.ID, Digest: hex.EncodeToString(hash[:]), Namespace: material.Provenance.Namespace, Publisher: material.Provenance.Publisher, Environment: material.Provenance.Environment, Profile: profile.ID, NotAfter: material.NotAfter.Unix()}
	if !authorized(p, "submit", r) {
		return ErrDenied
	}
	old, err := e.receipt(e.st, r.ID)
	if err == nil {
		if old.Digest == r.Digest {
			return nil
		}
		return ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return errors.New("publication lookup failed")
	}
	tx, err := e.st.BeginTx(nil)
	if err != nil {
		return errors.New("publication transaction failed")
	}
	defer tx.Tx().Rollback()
	if err = tx.AddToken(&model.Token{Data: data, IsSigned: true, ManifestID: r.ID}); err == nil {
		err = tx.AddCoRIM(&signed.UnsignedCorim, hash[:], r.Namespace, false)
	}
	if err == nil {
		_, err = tx.DB.ExecContext(tx.Ctx, `INSERT INTO reference_service_publications VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, r.ID, r.Digest, r.Namespace, r.Publisher, r.Environment, r.Profile, false, r.NotAfter)
	}
	if err != nil {
		return errors.New("publication storage failed")
	}
	if err = recordEvent(tx, p.Subject, "submit", r.Digest); err != nil {
		return err
	}
	if tx.Tx().Commit() != nil {
		return errors.New("publication commit failed; reconcile by digest")
	}
	return nil
}
func (e *Engine) SetActive(p Principal, data []byte, active bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var query lifecycle.Query
	if len(data) > 65536 || profile.ValidateSelection(data, false) != nil || query.FromCBOR(data) != nil || query.RimSelector == nil || len(*query.RimSelector) != 1 {
		return ErrMaterial
	}
	selector := (*query.RimSelector)[0]
	if selector.Type != coserv.RimSelectorTypeCorim {
		return ErrMaterial
	}
	id := selector.TagID.String()
	r, err := e.receipt(e.st, id)
	if err != nil {
		return store.ErrNoMatch
	}
	action := "deactivate"
	if active {
		action = "activate"
	}
	if !authorized(p, action, r) {
		return ErrDenied
	}
	if active {
		raw, err := e.st.GetTokenBytes(id)
		if err != nil {
			return errors.New("publication missing")
		}
		if _, _, err = e.admit(raw); err != nil {
			return err
		}
	}
	tx, err := e.st.BeginTx(nil)
	if err != nil {
		return errors.New("activation transaction failed")
	}
	defer tx.Tx().Rollback()
	q := store.NewValueTripleQuery()
	q.ManifestID(model.StringTagID, id)
	q.Label(r.Namespace)
	if _, err = tx.SetValueTriplesActive(q, active); err != nil {
		return errors.New("triple state update failed")
	}
	if _, err = tx.DB.ExecContext(tx.Ctx, `UPDATE reference_service_publications SET active = ? WHERE id = ?`, active, id); err != nil {
		return errors.New("publication state update failed")
	}
	if err = recordEvent(tx, p.Subject, action, r.Digest); err != nil {
		return err
	}
	if tx.Tx().Commit() != nil {
		return errors.New("activation commit failed; reconcile by digest")
	}
	return nil
}
func (e *Engine) Query(encoded string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var request coserv.Coserv
	if len(encoded) > 65536 {
		return nil, ErrMaterial
	}
	raw, decodeErr := base64.RawURLEncoding.DecodeString(encoded)
	if decodeErr != nil || profile.ValidateSelection(raw, true) != nil {
		return nil, ErrMaterial
	}
	if len(encoded) > 65536 || request.FromBase64Url(encoded) != nil || request.Results != nil || request.Query.RimSelector == nil || len(*request.Query.RimSelector) != 1 {
		return nil, ErrMaterial
	}
	sel := (*request.Query.RimSelector)[0]
	if sel.Type != coserv.RimSelectorTypeCorim {
		return nil, ErrMaterial
	}
	profileValue, err := request.Profile.Get()
	if err != nil || fmt.Sprint(profileValue) != profile.ID {
		return nil, ErrMaterial
	}
	r, err := e.receipt(e.st, sel.TagID.String())
	empty := func() ([]byte, error) {
		request.AddResults(*coserv.NewResultSet().SetExpiry(time.Now().Add(30 * time.Second)))
		return request.ToCBOR()
	}
	if errors.Is(err, sql.ErrNoRows) {
		return empty()
	}
	if err != nil {
		return nil, errors.New("publication lookup failed")
	}
	if !r.Active || r.NotAfter <= time.Now().Unix() {
		return empty()
	}
	data, err := e.st.GetTokenBytes(r.ID)
	if err != nil {
		return nil, errors.New("stored artifact unavailable")
	}
	if _, _, err = e.admit(data); err != nil {
		return empty()
	}
	query := store.NewCoSERVService(e.st, nil, 30*time.Second)
	if err = query.UpdateCoSERV(&request); err != nil {
		return nil, errors.New("CoSERV query failed")
	}
	return request.ToCBOR()
}
func (e *Engine) Receipt(p Principal, digest string) (Receipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var r Receipt
	if len(digest) != 64 {
		return r, ErrMaterial
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return r, ErrMaterial
	}
	err := e.st.DB.NewRaw(`SELECT * FROM reference_service_publications WHERE digest = ?`, digest).Scan(e.st.Ctx, &r)
	if err != nil {
		return r, store.ErrNoMatch
	}
	if !authorized(p, "read", r) {
		return Receipt{}, ErrDenied
	}
	return r, nil
}

// Audit rows commit atomically with the state change; they contain no credentials.
func recordEvent(tx *store.Store, subject, action, digest string) error {
	_, err := tx.DB.ExecContext(tx.Ctx, `INSERT INTO reference_service_events(subject,action,digest,occurred_at) VALUES(?,?,?,?)`, subject, action, digest, time.Now().Unix())
	if err != nil {
		return errors.New("audit write failed")
	}
	return nil
}

// An IdP's public verification document must not authorize HMAC with published
// secret bytes or accidentally retain a private signing key in service state.
func publicSigningKeys(set jwk.Set) bool {
	if set == nil || set.Len() == 0 || set.Len() > 64 {
		return false
	}
	seen := map[string]bool{}
	for i := 0; i < set.Len(); i++ {
		key, ok := set.Key(i)
		if !ok {
			return false
		}
		if key.KeyType() != jwa.RSA && key.KeyType() != jwa.EC && key.KeyType() != jwa.OKP {
			return false
		}
		if _, private := key.Get("d"); private {
			return false
		}
		if key.KeyID() == "" || len(key.KeyID()) > 128 || seen[key.KeyID()] {
			return false
		}
		seen[key.KeyID()] = true
		if key.Algorithm() == nil {
			return false
		}
		switch key.Algorithm().String() {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
		default:
			return false
		}
	}
	return true
}

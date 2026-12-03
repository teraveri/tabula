// Package profile defines the shared, versioned HashBox reference-value mapping.
// It consumes upstream CoRIM types and rejects claims outside the agreed subset.
package profile

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/corim"
)

const ID = "tag:github.com,2026:jandigitrust:hashbox-reference:1"
const MeasurementProfile = "azure-snp-vtpm-ima/1"

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
var hexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ErrInvalid = errors.New("invalid reference profile")

// Provenance is signed reference metadata, never raw deployment evidence.
type Provenance struct {
	Schema             string   `json:"schema"`
	Publisher          string   `json:"publisher"`
	Namespace          string   `json:"namespace"`
	Environment        string   `json:"environment"`
	Acquisition        string   `json:"acquisition"`
	MeasurementProfile string   `json:"measurement_profile"`
	SourceSHA256       string   `json:"source_sha256"`
	BuildSHA256        string   `json:"build_sha256"`
	DeploymentProfile  string   `json:"deployment_profile"`
	Coverage           []string `json:"coverage"`
	ReviewStatus       string   `json:"review_status"`
	ApprovedAt         uint64   `json:"approved_at"`
	MeasurementModel   *string  `json:"measurement_model,omitempty"`
}
type Material struct {
	ID         string
	Provenance Provenance
	NotAfter   time.Time
	Reference  []byte
	Platform   []byte
}
type Reference struct {
	IMA   []json.RawMessage `json:"ima_measurements"`
	PCR10 string            `json:"pcr10_sha256"`
}
type Platform struct {
	Product string  `json:"product"`
	ARK     string  `json:"ark_sha256"`
	TCB     []uint8 `json:"minimum_tcb"`
	Launch  string  `json:"launch_measurement"`
}

// StrictJSON rejects duplicate fields recursively as well as unknown typed fields.
func StrictJSON(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 64 {
			return ErrInvalid
		}
		t, e := d.Token()
		if e != nil {
			return ErrInvalid
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return ErrInvalid
				}
				s, ok := k.(string)
				if !ok || keys[s] {
					return ErrInvalid
				}
				keys[s] = true
				if value(depth+1) != nil {
					return ErrInvalid
				}
			}
			_, e = d.Token()
		case '[':
			for d.More() {
				if value(depth+1) != nil {
					return ErrInvalid
				}
			}
			_, e = d.Token()
		default:
			return ErrInvalid
		}
		return e
	}
	if value(0) != nil {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return ErrInvalid
	}
	return nil
}
func mode() cbor.DecMode {
	m, e := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 32, MaxArrayElements: 65536, MaxMapPairs: 128}).DecMode()
	if e != nil {
		panic(e)
	}
	return m
}

var decoder = mode()

func decode(data []byte, out any) error {
	if decoder.Unmarshal(data, out) != nil {
		return ErrInvalid
	}
	return nil
}
func fields(data []byte, keys ...uint64) (map[uint64]cbor.RawMessage, error) {
	var v map[uint64]cbor.RawMessage
	if decode(data, &v) != nil || len(v) != len(keys) {
		return nil, ErrInvalid
	}
	for _, k := range keys {
		if _, ok := v[k]; !ok {
			return nil, ErrInvalid
		}
	}
	return v, nil
}
func raw(data []byte) ([]byte, error) {
	m, e := fields(data, 4)
	if e != nil {
		return nil, e
	}
	var tag cbor.RawTag
	if decode(m[4], &tag) != nil || tag.Number != 560 {
		return nil, ErrInvalid
	}
	var v []byte
	if decode(tag.Content, &v) != nil || len(v) > 4*1024*1024 {
		return nil, ErrInvalid
	}
	return v, nil
}

// Validate checks exact triple shape and all cross-field applicability links.
// Signature verification is deliberately owned by the caller's publisher policy.
func Validate(rim *corim.UnsignedCorim) (*Material, error) {
	fail := func() (*Material, error) { return nil, ErrInvalid }
	if rim.Profile == nil || fmt.Sprint(rim.Profile) != ID || len(rim.Tags) != 1 || rim.Tags[0].Number != 506 || rim.RimValidity == nil {
		return fail()
	}
	encoded, e := rim.ToCBOR()
	if e != nil {
		return fail()
	}
	var outer cbor.RawTag
	if decode(encoded, &outer) != nil || outer.Number != 501 {
		return fail()
	}
	if _, e = fields(outer.Content, 0, 1, 3, 4); e != nil {
		return fail()
	}
	var all any
	if decode(rim.Tags[0].Content, &all) != nil {
		return fail()
	}
	root, e := fields(rim.Tags[0].Content, 1, 4)
	if e != nil {
		return fail()
	}
	identity, e := fields(root[1], 0)
	if e != nil {
		return fail()
	}
	var midID string
	if decode(identity[0], &midID) != nil || midID != rim.GetID() {
		return fail()
	}
	triples, e := fields(root[4], 0)
	if e != nil {
		return fail()
	}
	var rows [][]cbor.RawMessage
	if decode(triples[0], &rows) != nil || len(rows) != 1 || len(rows[0]) != 2 {
		return fail()
	}
	env, e := fields(rows[0][0], 0)
	if e != nil {
		return fail()
	}
	class, e := fields(env[0], 1, 2)
	if e != nil {
		return fail()
	}
	var namespace, environment string
	if decode(class[1], &namespace) != nil || decode(class[2], &environment) != nil {
		return fail()
	}
	var measurements []cbor.RawMessage
	if decode(rows[0][1], &measurements) != nil || len(measurements) != 4 {
		return fail()
	}
	values := make([][]byte, 4)
	for i, entry := range measurements {
		m, e := fields(entry, 0, 1)
		if e != nil {
			return fail()
		}
		var k uint64
		if decode(m[0], &k) != nil || k != uint64(i) {
			return fail()
		}
		values[i] = m[1]
	}
	digests, e := fields(values[0], 2)
	if e != nil {
		return fail()
	}
	var ds [][]cbor.RawMessage
	if decode(digests[2], &ds) != nil || len(ds) != 1 || len(ds[0]) != 2 {
		return fail()
	}
	var algorithm int64
	var digest []byte
	if decode(ds[0][0], &algorithm) != nil || algorithm != 1 || decode(ds[0][1], &digest) != nil || len(digest) != 32 {
		return fail()
	}
	refBytes, e := raw(values[1])
	if e != nil {
		return fail()
	}
	platformBytes, e := raw(values[2])
	if e != nil {
		return fail()
	}
	provBytes, e := raw(values[3])
	if e != nil {
		return fail()
	}
	var ref Reference
	var platform Platform
	var p Provenance
	if StrictJSON(refBytes, &ref) != nil || StrictJSON(platformBytes, &platform) != nil || StrictJSON(provBytes, &p) != nil {
		return fail()
	}
	for _, row := range ref.IMA {
		var item map[string]json.RawMessage
		var pcr uint64
		if json.Unmarshal(row, &item) != nil || json.Unmarshal(item["PCR"], &pcr) != nil || pcr != 10 {
			return fail()
		}
	}
	if len(ref.IMA) == 0 || !hexRE.MatchString(ref.PCR10) || ref.PCR10 != hex.EncodeToString(digest) {
		return fail()
	}
	if platform.Product != "Genoa" && platform.Product != "Milan" {
		return fail()
	}
	launch, e := hex.DecodeString(platform.Launch)
	if e != nil || len(launch) != 48 || strings.ToLower(platform.Launch) != platform.Launch || !hexRE.MatchString(platform.ARK) || len(platform.TCB) != 4 {
		return fail()
	}
	if p.Schema != "sanctio.provenance/v1" || p.MeasurementProfile != MeasurementProfile || p.ReviewStatus != "approved" ||
		!nameRE.MatchString(p.Namespace) || !nameRE.MatchString(p.Publisher) || !nameRE.MatchString(p.Environment) || p.Namespace != namespace || p.Environment != environment ||
		!hexRE.MatchString(p.SourceSHA256) || !hexRE.MatchString(p.BuildSHA256) || len(p.DeploymentProfile) == 0 || len(p.DeploymentProfile) > 200 ||
		(p.Acquisition != "controlled-reference-run" && p.Acquisition != "build-manifest") || p.ApprovedAt > uint64(time.Now().Unix()+60) ||
		(p.Acquisition == "build-manifest" && (p.MeasurementModel == nil || len(*p.MeasurementModel) == 0 || len(*p.MeasurementModel) > 200)) ||
		len(p.Coverage) != 2 || p.Coverage[0] != "boot_aggregate" || p.Coverage[1] != "kernel_modules" {
		return fail()
	}
	id := rim.GetID()
	if len(id) > 256 || len(id) <= len(namespace)+1 || id[:len(namespace)+1] != namespace+"/" {
		return fail()
	}
	for _, segment := range strings.Split(id, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.IndexFunc(segment, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.-", r))
		}) >= 0 {
			return fail()
		}
	}
	// CoRIM validity is represented by the upstream type, checked without trusting
	// the HTTP caller's clock or a store query's cached result.
	if e := rim.RimValidity.Valid(); e != nil {
		return fail()
	}
	before := rim.RimValidity.NotBefore
	after := rim.RimValidity.NotAfter
	if before == nil || before.After(time.Now()) || !after.After(time.Now()) || after.Sub(*before) > 30*24*time.Hour {
		return fail()
	}
	return &Material{ID: id, Provenance: p, NotAfter: after, Reference: refBytes, Platform: platformBytes}, nil
}

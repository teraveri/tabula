// Package tabula composes upstream Veraison APIs and corim-store.
// Operator configuration, rather than submitted material, grants authority.
package tabula

import (
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"

	"github.com/jandigitrust/tabula/profile"
)

type Principal struct {
	Subject    string   `json:"subject"`
	Namespaces []string `json:"namespaces"`
	Publishers []string `json:"publishers"`
	Actions    []string `json:"actions"`
}
type Publisher struct {
	Name         string   `json:"name"`
	PublicKey    string   `json:"public_key"`
	Namespaces   []string `json:"namespaces"`
	Environments []string `json:"environments"`
}
type Config struct {
	Listen         string      `json:"listen"`
	Database       string      `json:"database"`
	Issuer         string      `json:"issuer"`
	Audience       string      `json:"audience"`
	JWKS           string      `json:"jwks"`
	TLSCertificate string      `json:"tls_certificate,omitempty"`
	TLSKey         string      `json:"tls_key,omitempty"`
	Principals     []Principal `json:"principals"`
	Publishers     []Publisher `json:"publishers"`
}

func LoadConfig(path string) (Config, error) {
	var cfg Config
	data, e := boundedFile(path, 1024*1024)
	if e != nil {
		return cfg, e
	}
	if profile.StrictJSON(data, &cfg) != nil {
		return cfg, errors.New("invalid service configuration")
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:18082"
	}
	host, _, e := net.SplitHostPort(cfg.Listen)
	if e != nil {
		return cfg, e
	}
	if cfg.TLSCertificate == "" || cfg.TLSKey == "" {
		if cfg.TLSCertificate != "" || cfg.TLSKey != "" || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return cfg, errors.New("TLS required outside loopback")
		}
	}
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKS == "" || cfg.Database == "" || len(cfg.Principals) == 0 || len(cfg.Publishers) == 0 {
		return cfg, errors.New("missing identity, publisher or database configuration")
	}
	seen := map[string]bool{}
	for _, p := range cfg.Principals {
		if p.Subject == "" || seen[p.Subject] || len(p.Actions) == 0 || len(p.Namespaces) == 0 {
			return cfg, errors.New("invalid principal policy")
		}
		seen[p.Subject] = true
	}
	seen = map[string]bool{}
	for _, p := range cfg.Publishers {
		pub, e := base64.StdEncoding.DecodeString(p.PublicKey)
		if e != nil || len(pub) != 32 || p.Name == "" || seen[p.PublicKey] || len(p.Namespaces) == 0 || len(p.Environments) == 0 {
			return cfg, errors.New("invalid publisher policy")
		}
		seen[p.PublicKey] = true
	}
	parent := filepath.Dir(cfg.Database)
	if e = os.MkdirAll(parent, 0700); e != nil {
		return cfg, e
	}
	return cfg, nil
}

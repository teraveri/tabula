package tabula

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jandigitrust/tabula/profile"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/veraison/corim/corim"
)

// TestRustCLI is the actual cross-language OAuth/COSE/store/CoSERV boundary.
// It uses only a fresh synthetic publication, a test IdP and local TLS servers.
func TestRustCLI(t *testing.T) {
	binary := os.Getenv("SANCTIO_BIN")
	fixture := os.Getenv("SANCTIO_FIXTURE")
	if binary == "" || fixture == "" {
		t.Skip("run check.py for installed Rust CLI integration")
	}
	data, err := os.ReadFile(filepath.Join(fixture, "fixture.cose"))
	if err != nil {
		t.Fatal(err)
	}
	var trust struct {
		PublicKey string `json:"public_key"`
	}
	raw, err := os.ReadFile(filepath.Join(fixture, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &trust) != nil {
		t.Fatal("invalid public test trust")
	}
	goData, goPublisher := publication(t, "test/go-reference")
	pub := Publisher{Name: "TEST", PublicKey: trust.PublicKey, Namespaces: []string{"test"}, Environments: []string{"genoa"}}
	e, cfg, key := testEngine(t, pub)
	engineOpen := true
	defer func() {
		if engineOpen {
			e.Close()
		}
	}()
	e.cfg.Publishers = append(e.cfg.Publishers, goPublisher)
	controlled := os.Getenv("SANCTIO_CONTROLLED_FIXTURE")
	if controlled != "" {
		var trust struct {
			Publisher   string `json:"publisher"`
			PublicKey   string `json:"public_key"`
			Namespace   string `json:"namespace"`
			Environment string `json:"environment"`
		}
		raw, err := os.ReadFile(filepath.Join(controlled, "trust.json"))
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(raw, &trust) != nil {
			t.Fatal("invalid controlled fixture trust")
		}
		e.cfg.Publishers = append(e.cfg.Publishers, Publisher{Name: trust.Publisher, PublicKey: trust.PublicKey, Namespaces: []string{trust.Namespace}, Environments: []string{trust.Environment}})
	}

	root := t.TempDir()
	var issuer string
	var polls atomic.Int64
	var discoveryMode atomic.Int64
	var foreignRequests atomic.Int64
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { foreignRequests.Add(1); w.WriteHeader(500) }))
	defer foreign.Close()
	signToken := func() []byte {
		token := jwt.New()
		token.Set(jwt.SubjectKey, "alice")
		token.Set(jwt.IssuerKey, issuer)
		token.Set(jwt.AudienceKey, []string{cfg.Audience})
		token.Set(jwt.ExpirationKey, time.Now().Add(time.Hour))
		token.Set(jwt.IssuedAtKey, time.Now())
		signer, _ := jwk.FromRaw(key)
		signer.Set(jwk.KeyIDKey, "identity-test")
		encoded, err := jwt.Sign(token, jwt.WithKey(jwa.EdDSA, signer))
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	certificate, caDER := testTLSMaterial(t)
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			tokenEndpoint := issuer + "/token"
			if discoveryMode.Load() == 1 {
				tokenEndpoint = foreign.URL + "/token"
			}
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "token_endpoint": tokenEndpoint, "device_authorization_endpoint": issuer + "/device"})
		case "/device":
			json.NewEncoder(w).Encode(map[string]any{"device_code": "test-device-code", "user_code": "TEST-CODE", "verification_uri": issuer + "/verify", "expires_in": 60, "interval": 1})
		case "/token":
			if discoveryMode.Load() == 2 {
				http.Redirect(w, r, foreign.URL+"/token", 302)
				return
			}
			if r.ParseForm() != nil {
				w.WriteHeader(400)
				return
			}
			grant := r.Form.Get("grant_type")
			if grant == "client_credentials" && r.Form.Get("client_secret") != "local-test-secret" {
				w.WriteHeader(401)
				json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
				return
			}
			if grant == "urn:ietf:params:oauth:grant-type:device_code" && polls.Add(1) == 1 {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": string(signToken()), "token_type": "Bearer", "expires_in": 3600})
		default:
			w.WriteHeader(404)
		}
	}))
	idp.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	idp.StartTLS()
	defer idp.Close()
	issuer = idp.URL
	e.cfg.Issuer = issuer
	gin.SetMode(gin.TestMode)
	gin.DefaultWriter = io.Discard
	gin.DefaultErrorWriter = io.Discard
	registry := httptest.NewUnstartedServer(e.Handler())
	registry.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	registryURL := ""
	if binary := os.Getenv("TABULA_BIN"); binary != "" {
		cfg.Issuer = issuer
		cfg.Publishers = e.cfg.Publishers
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		engineOpen = false
		registryURL = startInstalledService(t, binary, cfg, certificate)
	} else {
		registry.StartTLS()
		defer registry.Close()
		registryURL = registry.URL
	}
	ca := filepath.Join(root, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600)
	secret := filepath.Join(root, "secret")
	os.WriteFile(secret, []byte("local-test-secret"), 0600)
	session := filepath.Join(root, "session.json")
	run := func(success bool, args ...string) []byte {
		t.Helper()
		command := exec.Command(binary, args...)
		var stderr bytes.Buffer
		command.Stderr = &stderr
		out, err := command.Output()
		if bytes.Contains(out, []byte("local-test-secret")) || bytes.Contains(stderr.Bytes(), []byte("local-test-secret")) || bytes.Contains(out, []byte("access_token")) {
			t.Fatal("credential appeared in CLI output")
		}

		if (err == nil) != success {
			t.Fatalf("Sanctio %s unexpected success=%v: %s", args[0], err == nil, stderr.String())
		}
		return out
	}
	login := []string{"login", "--registry", registryURL, "--issuer", issuer, "--client-id", "integration", "--audience", cfg.Audience, "--ca", ca, "--session", session}
	run(true, append(login, "--client-secret-file", secret)...)
	mode, _ := os.Stat(session)
	if mode.Mode().Perm() != 0600 {
		t.Fatal("session is not owner-only")
	}
	identity := run(true, "whoami", "--session", session)
	if !bytes.Contains(identity, []byte("alice")) {
		t.Fatal("identity missing")
	}
	receipt := run(true, "publish", filepath.Join(fixture, "fixture.cose"), "--session", session)
	hash := sha256.Sum256(data)
	digest := hex.EncodeToString(hash[:])
	if !bytes.Contains(receipt, []byte(digest)) {
		t.Fatal("wrong digest receipt")
	}
	run(true, "publish", filepath.Join(fixture, "fixture.cose"), "--session", session)
	fetch := func(output string) []string {
		return []string{"fetch", "--registry", registryURL, "--id", "test/fixture-v1", "--trust", filepath.Join(fixture, "trust.json"), "--output", output, "--ca", ca}
	}
	run(false, fetch(filepath.Join(root, "inactive.cose"))...)
	run(true, "activate", "test/fixture-v1", "--session", session)
	output := filepath.Join(root, "fetched.cose")
	run(true, fetch(output)...)
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(data, got) {
		t.Fatal("original signed artifact not preserved")
	}
	goArtifact := filepath.Join(root, "go.cose")
	os.WriteFile(goArtifact, goData, 0600)
	goTrust := filepath.Join(root, "go-trust.json")
	os.WriteFile(goTrust, mustJSON(t, map[string]string{"publisher": "TEST", "public_key": goPublisher.PublicKey, "namespace": "test", "environment": "genoa"}), 0600)
	run(true, "publish", goArtifact, "--session", session)
	run(true, "activate", "test/go-reference", "--session", session)
	run(true, "fetch", "--registry", registryURL, "--id", "test/go-reference", "--trust", goTrust, "--output", filepath.Join(root, "go-fetched.cose"), "--ca", ca)
	// A build adapter supplies predicted values and names its measurement model.
	// Approval signs them through the same profile; it does not validate the model.
	var goSigned corim.SignedCorim
	if err := goSigned.FromCOSE(goData); err != nil {
		t.Fatal(err)
	}
	material, err := profile.Validate(&goSigned.UnsignedCorim)
	if err != nil {
		t.Fatal(err)
	}
	build := filepath.Join(root, "build.json")
	platform := filepath.Join(root, "platform.json")
	var reference any
	if err := json.Unmarshal(material.Reference, &reference); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(build, mustJSON(t, map[string]any{"schema": "sanctio.build-reference/v1", "build_sha256": fmt.Sprintf("%064x", 1), "deployment_profile": "test-build", "measurement_model": "synthetic-test-model/1", "reference": reference}), 0600)
	os.WriteFile(platform, material.Platform, 0600)
	buildArtifact := filepath.Join(root, "build.cose")
	approve := []string{"approve", build, "--build-manifest", "--platform", platform, "--id", "test/build-reference", "--namespace", "test", "--environment", "genoa", "--deployment-profile", "test-build", "--publisher", "TEST", "--signing-key", filepath.Join(fixture, "publisher.pk8"), "--output", buildArtifact}
	run(true, approve...)
	run(true, "publish", buildArtifact, "--session", session)
	run(true, "activate", "test/build-reference", "--session", session)
	buildFetched := filepath.Join(root, "build-fetched.cose")
	run(true, "fetch", "--registry", registryURL, "--id", "test/build-reference", "--trust", filepath.Join(fixture, "trust.json"), "--output", buildFetched, "--ca", ca)
	run(true, "material", buildFetched, "--id", "test/build-reference", "--trust", filepath.Join(fixture, "trust.json"), "--platform", platform, "--output", filepath.Join(root, "verified-material"))

	if controlled != "" {
		artifact := filepath.Join(controlled, "reference.cose")
		original, err := os.ReadFile(artifact)
		if err != nil {
			t.Fatal(err)
		}
		var signed corim.SignedCorim
		if signed.FromCOSE(original) != nil {
			t.Fatal("invalid controlled fixture artifact")
		}
		approved, err := profile.Validate(&signed.UnsignedCorim)
		if err != nil {
			t.Fatal(err)
		}
		run(true, "publish", artifact, "--session", session)
		run(true, "activate", approved.ID, "--session", session)
		fetched := filepath.Join(root, "controlled-fetched.cose")
		run(true, "fetch", "--registry", registryURL, "--id", approved.ID, "--trust", filepath.Join(controlled, "trust.json"), "--output", fetched, "--ca", ca)
		got, err := os.ReadFile(fetched)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("controlled artifact bytes changed")
		}
		run(true, "material", fetched, "--id", approved.ID, "--trust", filepath.Join(controlled, "trust.json"), "--platform", filepath.Join(controlled, "platform.json"), "--output", filepath.Join(root, "controlled-material"))
		t.Log("controlled historical observation passed publication/retrieval/material handoff")
	}
	run(true, "deactivate", "test/fixture-v1", "--session", session)
	run(false, fetch(filepath.Join(root, "deactivated.cose"))...)
	run(true, "logout", "--session", session)
	run(false, "whoami", "--session", session)
	// Neither malicious discovery nor an HTTP redirect can forward a secret.
	for _, mode := range []int64{1, 2} {
		discoveryMode.Store(mode)
		run(false, append(login, "--client-secret-file", secret)...)
		if _, err := os.Stat(session); !os.IsNotExist(err) {
			t.Fatal("failed login wrote a session")
		}
	}
	if foreignRequests.Load() != 0 {
		t.Fatal("credential request reached another origin")
	}
	discoveryMode.Store(0)
	// Device flow uses the same external identity contract and separate session.
	run(true, login...)
	run(true, "logout", "--session", session)
	t.Log(fmt.Sprintf("verified Rust COSE + OAuth client/device + upstream provisioning + persistent store + activation + CoSERV; sha256=%s", digest))
}

func testTLSMaterial(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	rootKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local integration CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Local integration server"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	pair, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	if e != nil {
		t.Fatal(e)
	}
	return pair, rootDER
}

// Run the installed artifact with private temporary state outside its checkout.
func startInstalledService(t *testing.T, binary string, cfg Config, certificate tls.Certificate) string {
	t.Helper()
	root := t.TempDir()
	cfg.TLSCertificate = filepath.Join(root, "server.pem")
	cfg.TLSKey = filepath.Join(root, "server.key")
	os.WriteFile(cfg.TLSCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600)
	key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cfg.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
	config := filepath.Join(root, "config.json")
	os.WriteFile(config, mustJSON(t, cfg), 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	command := exec.CommandContext(ctx, binary, "--config", config)
	command.Dir = root
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { command.Process.Signal(os.Interrupt); command.Wait(); cancel() })
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal("installed service did not become ready")
	}
	var ready struct {
		Listen string `json:"listen"`
		TLS    bool   `json:"tls"`
	}
	if json.Unmarshal(line, &ready) != nil || !ready.TLS || ready.Listen == "" {
		t.Fatal("invalid readiness receipt")
	}
	return "https://" + ready.Listen
}

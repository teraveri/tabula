// Command local runs Tabula with a loopback-only development OAuth issuer.
// It owns test identities, keys and synthetic inputs, never production identity.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	tabula "github.com/jandigitrust/tabula"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const audience = "tabula-local"
const clientID = "sanctio-local"
const subject = "local-developer"

// loopback rejects wildcard/remote addresses and ephemeral ports: persisted
// issuer and registry origins must remain stable across restarts.
func loopback(address string) error {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("use a literal loopback IP and a fixed nonzero port")
	}
	return nil
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(path, append(data, '\n'))
}

func privateRead(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, fmt.Errorf("expected a small owner-only regular file: %s", path)
	}
	return os.ReadFile(path)
}

// initialize creates a complete private development configuration once. It does
// not approve or publish anything. The final config marks successful setup;
// interrupted setup must be inspected and a new state directory selected.
func initialize(ctx context.Context, state, listen, issuer, sanctio string) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(state, "issuer.seed"), key.Seed()); err != nil {
		return err
	}
	public, err := jwk.FromRaw(key.Public())
	if err != nil {
		return err
	}
	if err := public.Set(jwk.KeyIDKey, "local-development"); err != nil {
		return err
	}
	if err := public.Set(jwk.AlgorithmKey, jwa.EdDSA); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(state, "issuer.jwks.json"), map[string]any{"keys": []any{public}}); err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(state, "client-secret"), []byte(base64.RawURLEncoding.EncodeToString(secret))); err != nil {
		return err
	}
	// Sanctio owns publisher key encoding. Keep this key separate from issuer
	// credentials and capture only public metadata from its keygen command.
	command := exec.CommandContext(ctx, sanctio, "keygen", "--output", filepath.Join(state, "publisher.pk8"))
	metadata, err := command.Output()
	if err != nil {
		return errors.New("sanctio keygen failed; check the installed binary")
	}
	var publisher struct {
		PublicKey string `json:"public_key"`
	}
	if json.Unmarshal(metadata, &publisher) != nil {
		return errors.New("invalid sanctio keygen metadata")
	}
	if decoded, err := base64.StdEncoding.DecodeString(publisher.PublicKey); err != nil || len(decoded) != ed25519.PublicKeySize {
		return errors.New("invalid sanctio public key")
	}
	if err := writeJSON(filepath.Join(state, "trust.json"), map[string]string{
		"publisher": "LOCAL-DEMO", "public_key": publisher.PublicKey,
		"namespace": "demo", "environment": "local-genoa",
	}); err != nil {
		return err
	}
	// Deliberately synthetic values exercise transport/signing, not hardware
	// appraisal. Real platform policy must come from an independent source.
	if err := writeJSON(filepath.Join(state, "platform.json"), map[string]any{
		"product": "Genoa", "ark_sha256": strings.Repeat("0", 64),
		"minimum_tcb": []int{0, 0, 0, 0}, "launch_measurement": strings.Repeat("0", 96),
	}); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(state, "build.json"), map[string]any{
		"schema": "sanctio.build-reference/v1", "build_sha256": strings.Repeat("0", 64),
		"deployment_profile": "synthetic-local-demo", "measurement_model": "synthetic-local-demo/1",
		"reference": map[string]any{"ima_measurements": []any{map[string]any{"PCR": 10, "synthetic": true}}, "pcr10_sha256": strings.Repeat("0", 64)},
	}); err != nil {
		return err
	}
	cfg := tabula.Config{
		Listen: listen, Database: filepath.Join(state, "store.db"),
		Issuer: issuer, Audience: audience, JWKS: filepath.Join(state, "issuer.jwks.json"),
		Principals: []tabula.Principal{{Subject: subject, Namespaces: []string{"demo"}, Publishers: []string{"LOCAL-DEMO"}, Actions: []string{"submit", "activate", "deactivate", "read"}}},
		Publishers: []tabula.Publisher{{Name: "LOCAL-DEMO", PublicKey: publisher.PublicKey, Namespaces: []string{"demo"}, Environments: []string{"local-genoa"}}},
	}
	return writeJSON(filepath.Join(state, "config.json"), cfg)
}

// developmentIssuer implements only the client_credentials flow used by the
// local walkthrough. It never logs credentials or provides browser login.
func developmentIssuer(issuer string, key ed25519.PrivateKey, secret string) (http.Handler, error) {
	signer, err := jwk.FromRaw(key)
	if err != nil {
		return nil, err
	}
	if err := signer.Set(jwk.KeyIDKey, "local-development"); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "token_endpoint": issuer + "/token", "grant_types_supported": []string{"client_credentials"}, "token_endpoint_auth_methods_supported": []string{"client_secret_post"}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.ParseForm() != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		if r.PostForm.Get("client_id") != clientID || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("client_secret")), []byte(secret)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("audience") != audience {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		token, err := jwt.NewBuilder().Issuer(issuer).Subject(subject).Audience([]string{audience}).IssuedAt(time.Now()).Expiration(time.Now().Add(15 * time.Minute)).Build()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		encoded, err := jwt.Sign(token, jwt.WithKey(jwa.EdDSA, signer))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": string(encoded), "token_type": "Bearer", "expires_in": 900})
	})
	return mux, nil
}

func run() error {
	stateFlag := flag.String("state", "", "absolute private state directory outside the source checkout (required)")
	listen := flag.String("listen", "127.0.0.1:18082", "Tabula loopback address")
	issuerListen := flag.String("issuer-listen", "127.0.0.1:18083", "development issuer loopback address")
	tabulaBinary := flag.String("tabula", "tabula", "installed Tabula executable")
	sanctioBinary := flag.String("sanctio", "sanctio", "installed Sanctio executable (first setup)")
	flag.Parse()
	if !filepath.IsAbs(*stateFlag) || flag.NArg() != 0 {
		return errors.New("--state must be an absolute private directory; see docs/local.md")
	}
	if err := loopback(*listen); err != nil {
		return err
	}
	if err := loopback(*issuerListen); err != nil {
		return err
	}
	state := filepath.Clean(*stateFlag)
	created := false
	if err := os.Mkdir(state, 0700); err == nil {
		created = true
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(state)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("state must be a real owner-only directory (0700)")
	}
	// One launcher owns initialization, credentials and the child process.
	lock, err := os.OpenFile(filepath.Join(state, "local.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another local launcher owns this state directory")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	issuer := "http://" + *issuerListen
	if created {
		if err := initialize(ctx, state, *listen, issuer, *sanctioBinary); err != nil {
			return fmt.Errorf("local setup incomplete; inspect state and choose a new directory: %w", err)
		}
	}
	configPath := filepath.Join(state, "config.json")
	data, err := privateRead(configPath)
	if err != nil {
		return err
	}
	var cfg tabula.Config
	if json.Unmarshal(data, &cfg) != nil || cfg.Listen != *listen || cfg.Issuer != issuer || cfg.Audience != audience {
		return errors.New("state configuration mismatch; reuse the original addresses or choose a new directory")
	}
	seed, err := privateRead(filepath.Join(state, "issuer.seed"))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("invalid local issuer seed")
	}
	secret, err := privateRead(filepath.Join(state, "client-secret"))
	if err != nil || len(secret) != 43 {
		return errors.New("invalid local client secret")
	}
	handler, err := developmentIssuer(issuer, ed25519.NewKeyFromSeed(seed), string(secret))
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *issuerListen)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	defer server.Close()
	issuerDone := make(chan error, 1)
	go func() { issuerDone <- server.Serve(listener) }()
	command := exec.CommandContext(ctx, *tabulaBinary, "--config", configPath)
	command.Dir = state
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = 6 * time.Second
	if err := command.Start(); err != nil {
		return err
	}
	childDone := make(chan error, 1)
	go func() { childDone <- command.Wait() }()
	json.NewEncoder(os.Stdout).Encode(map[string]any{"development": true, "registry": "http://" + *listen, "issuer": issuer, "state": state})
	select {
	case err = <-childDone:
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("Tabula stopped: %v", err)
	case err = <-issuerDone:
		cancel()
		<-childDone
		return fmt.Errorf("development issuer stopped: %w", err)
	case <-ctx.Done():
		<-childDone
		return nil
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tabula-local:", err)
		os.Exit(1)
	}
}

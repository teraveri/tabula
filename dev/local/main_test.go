package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestLocalAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1:18082", "[::1]:18083"} {
		if err := loopback(address); err != nil {
			t.Fatal(err)
		}
	}
	for _, address := range []string{":18082", "0.0.0.0:18082", "[::]:18082", "192.0.2.1:18082", "localhost:18082", "127.0.0.1:0", "127.0.0.1:http", "127.0.0.1:65536"} {
		if loopback(address) == nil {
			t.Fatalf("unsafe or unstable development address accepted: %s", address)
		}
	}
}

func TestIssuerAuthentication(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "http://127.0.0.1:18083"
	const secret = "a-test-secret-never-returned-in-errors"
	handler, err := developmentIssuer(issuer, private, secret)
	if err != nil {
		t.Fatal(err)
	}
	valid := url.Values{"client_id": {clientID}, "client_secret": {secret}, "grant_type": {"client_credentials"}, "audience": {audience}}
	request := func(target, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, field := range []string{"client_id", "client_secret", "grant_type", "audience"} {
		values := url.Values{}
		for key, value := range valid {
			values[key] = value
		}
		values.Set(field, "wrong")
		w := request("/token", values.Encode())
		if w.Code < 400 || strings.Contains(w.Body.String(), "access_token") || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("invalid %s issued or exposed credentials", field)
		}
	}
	if w := request("/token?"+valid.Encode(), ""); w.Code != http.StatusUnauthorized {
		t.Fatal("credentials accepted from request URL")
	}
	if w := request("/token", valid.Encode()+"&padding="+strings.Repeat("x", 4096)); w.Code != http.StatusBadRequest {
		t.Fatal("oversize form accepted")
	}
	w := request("/token", valid.Encode())
	var response struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.TokenType != "Bearer" || response.ExpiresIn != 900 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("invalid token response")
	}
	token, err := jwt.Parse([]byte(response.AccessToken), jwt.WithKey(jwa.EdDSA, public), jwt.WithIssuer(issuer), jwt.WithAudience(audience))
	if err != nil || token.Subject() != subject || time.Until(token.Expiration()) > 15*time.Minute || time.Until(token.Expiration()) < 14*time.Minute {
		t.Fatal("JWT signature or identity/lifetime claims invalid")
	}
	discovery := httptest.NewRecorder()
	handler.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var endpoints map[string]any
	if discovery.Code != http.StatusOK || json.Unmarshal(discovery.Body.Bytes(), &endpoints) != nil || endpoints["issuer"] != issuer || endpoints["token_endpoint"] != issuer+"/token" {
		t.Fatal("discovery does not match local token endpoint")
	}
}

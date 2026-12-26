package oidcdiscovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverReturnsJWKSURIForMatchingIssuer(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			t.Fatalf("unexpected discovery path: %s", r.URL.Path)
		}
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, server.URL, server.URL+"/keys")
	}))
	defer server.Close()

	jwksURI, err := Discover(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if jwksURI != server.URL+"/keys" {
		t.Fatalf("got %q", jwksURI)
	}
}

func TestInspectReturnsTrustedMetadata(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, server.URL, server.URL+"/keys")
	}))
	defer server.Close()

	document, err := Inspect(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if document.Issuer != server.URL || document.JWKSURI != server.URL+"/keys" {
		t.Fatalf("unexpected metadata: %+v", document)
	}
}

func TestDiscoverRejectsIssuerMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":"https://wrong.example","jwks_uri":"https://keys.example"}`)
	}))
	defer server.Close()

	if _, err := Discover(server.URL); err == nil {
		t.Fatal("expected issuer mismatch")
	}
}

func TestDiscoverRejectsInsecureRemoteIssuer(t *testing.T) {
	if _, err := Discover("http://identity.example"); err == nil {
		t.Fatal("expected insecure issuer error")
	}
}

func TestDiscoverRejectsInsecureRemoteJWKS(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"http://identity.example/keys"}`, server.URL)
	}))
	defer server.Close()

	if _, err := Discover(server.URL); err == nil {
		t.Fatal("expected insecure JWKS error")
	}
}

func TestDiscoverRejectsRedirects(t *testing.T) {
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, target.URL, target.URL+"/keys")
	}))
	defer target.Close()

	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redirect.Close()

	if _, err := Discover(redirect.URL); err == nil {
		t.Fatal("expected redirect to be rejected")
	}
}

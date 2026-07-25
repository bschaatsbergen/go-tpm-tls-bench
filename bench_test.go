// Copyright 2026 Bruno Schaatsbergen. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

// These check that the benchmark measures what it says it does. A permissive
// server would give excellent numbers for a connection that authenticated
// nothing, so the harness is asserted here: the exchange is mutually
// authenticated, bad credentials are rejected, and the signature counts are
// what the README claims.
//
// A software key stands in for the TPM key. The harness is what's under test,
// and it can't tell the difference. Both are crypto.Signer.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"
)

// harness is a server plus the pieces needed to build clients for it.
type harness struct {
	pki    *testPKI
	server *echoServer
	signer *countingSigner
	cert   tls.Certificate
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pki, err := newTestPKI()
	if err != nil {
		t.Fatal(err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := newCountingSigner(clientKey)
	clientCert, err := pki.issue(signer.Public())
	if err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := pki.issue(&serverKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newEchoServer(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverCert}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)

	return &harness{
		pki:    pki,
		server: server,
		signer: signer,
		cert:   tls.Certificate{Certificate: [][]byte{clientCert}, PrivateKey: signer},
	}
}

func (h *harness) clientConfig(cert tls.Certificate, cache tls.ClientSessionCache) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		RootCAs:            h.pki.pool,
		ServerName:         "localhost",
		ClientSessionCache: cache,
	}
}

// TestHandshakeIsMutuallyAuthenticated is the assertion the benchmark depends
// on: the connection being timed is one where the client presented a
// certificate and proved possession of its key.
func TestHandshakeIsMutuallyAuthenticated(t *testing.T) {
	h := newHarness(t)

	conn, err := tls.Dial("tcp", h.server.addr(), h.clientConfig(h.cert, nil))
	if err != nil {
		t.Fatalf("handshake with a valid credential must succeed: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if !state.HandshakeComplete {
		t.Fatal("handshake did not complete")
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %x", state.Version)
	}
	if h.signer.signatures() != 1 {
		t.Fatalf("a full handshake must cost exactly one client signature, got %d", h.signer.signatures())
	}
	if err := roundTrip(conn); err != nil {
		t.Fatalf("round trip: %v", err)
	}
}

// TestServerRejectsClientWithoutCertificate proves the server really requires
// a client certificate, rather than merely offering to look at one.
func TestServerRejectsClientWithoutCertificate(t *testing.T) {
	h := newHarness(t)

	conn, err := tls.Dial("tcp", h.server.addr(), h.clientConfig(tls.Certificate{}, nil))
	if err == nil {
		// TLS 1.3 clients can complete their side before the server rejects,
		// so the failure may surface on first use.
		err = roundTrip(conn)
		conn.Close()
	}
	if err == nil {
		t.Fatal("a client with no certificate must not be able to use the connection")
	}
}

// TestServerRejectsCopiedCertificate proves the timed exchange is real proof
// of possession: presenting someone else's certificate without their private
// key must fail.
func TestServerRejectsCopiedCertificate(t *testing.T) {
	h := newHarness(t)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stolen := tls.Certificate{Certificate: h.cert.Certificate, PrivateKey: otherKey}

	conn, err := tls.Dial("tcp", h.server.addr(), h.clientConfig(stolen, nil))
	if err == nil {
		err = roundTrip(conn)
		conn.Close()
	}
	if err == nil {
		t.Fatal("a copied certificate without its private key must be rejected")
	}
}

// TestServerRejectsUnknownCA proves chain validation is in force.
func TestServerRejectsUnknownCA(t *testing.T) {
	h := newHarness(t)

	rogue, err := newTestPKI()
	if err != nil {
		t.Fatal(err)
	}
	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueCert, err := rogue.issue(&rogueKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cred := tls.Certificate{Certificate: [][]byte{rogueCert}, PrivateKey: rogueKey}

	conn, err := tls.Dial("tcp", h.server.addr(), h.clientConfig(cred, nil))
	if err == nil {
		err = roundTrip(conn)
		conn.Close()
	}
	if err == nil {
		t.Fatal("a certificate from an untrusted CA must be rejected")
	}
}

// TestFullHandshakesSignEveryTime backs the headline number: without
// resumption, every connection costs a signature.
func TestFullHandshakesSignEveryTime(t *testing.T) {
	h := newHarness(t)
	const n = 5

	r, err := benchmarkConnections("full", h.server, h.clientConfig(h.cert, nil), h.signer, n)
	if err != nil {
		t.Fatal(err)
	}
	if r.signatures != n {
		t.Fatalf("expected %d signatures for %d connections, got %d", n, n, r.signatures)
	}
	if r.resumed != 0 {
		t.Fatalf("no connection should resume without a session cache, got %d", r.resumed)
	}
}

// TestResumptionSkipsSignature backs the resumption claim in the README.
func TestResumptionSkipsSignature(t *testing.T) {
	h := newHarness(t)
	const n = 5

	config := h.clientConfig(h.cert, tls.NewLRUClientSessionCache(8))
	r, err := benchmarkConnections("resumed", h.server, config, h.signer, n)
	if err != nil {
		t.Fatal(err)
	}
	if r.signatures != 1 {
		t.Fatalf("only the first connection should sign, got %d signatures", r.signatures)
	}
	if r.resumed != n-1 {
		t.Fatalf("expected %d resumed connections, got %d", n-1, r.resumed)
	}
}

// TestReuseSkipsSignature backs the connection reuse claim in the README.
func TestReuseSkipsSignature(t *testing.T) {
	h := newHarness(t)
	const n = 10

	r, err := benchmarkReuse("reuse", h.server, h.clientConfig(h.cert, nil), h.signer, n)
	if err != nil {
		t.Fatal(err)
	}
	if r.signatures != 1 {
		t.Fatalf("one connection must cost one signature for %d requests, got %d", n, r.signatures)
	}
}

// TestCountingSignerIsTransparent guards the instrumentation itself: the
// wrapper must not change what crypto/tls sees.
func TestCountingSignerIsTransparent(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := newCountingSigner(key)

	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Fatal("wrapped signer must expose the same public key")
	}
	if signer.signatures() != 0 {
		t.Fatal("a fresh signer must report no signatures")
	}
	digest := make([]byte, 32)
	if _, err := rand.Read(digest); err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest, sig) {
		t.Fatal("signature produced through the wrapper must verify")
	}
	if signer.signatures() != 1 {
		t.Fatalf("expected one counted signature, got %d", signer.signatures())
	}
	signer.reset()
	if signer.signatures() != 0 {
		t.Fatal("reset must clear the counter")
	}
}

// TestIssuedCertificateCarriesTheKey guards the throwaway CA: a certificate
// must certify the public key it was given.
func TestIssuedCertificateCarriesTheKey(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.issue(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("certificate must carry the public key it was issued for")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pki.pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("certificate must chain to the test CA: %v", err)
	}
}

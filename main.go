// Copyright 2026 Bruno Schaatsbergen. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build linux

// Command go-tpm-tls-bench measures what a TLS client certificate costs when its
// private key lives in a TPM.
//
// TLS proves a client certificate by signing the handshake transcript. With a
// TPM key that signature happens inside the TPM, so the key never enters the
// process. This measures the price, then measures the two ways of avoiding it:
// session resumption and connection reuse.
//
// The key is reached through github.com/bschaatsbergen/go-tpm-tls, so what gets
// timed is the same code path an application would use. That package attaches to
// keys rather than creating them, so the benchmark provisions one first, the way
// an attestation agent would, and evicts it when it is done.
//
// Every scenario runs against both the TPM key and an ordinary in memory key,
// and reports how many signatures each needed, so a skipped signature is visible
// rather than inferred from timing.
//
// Run as root on a machine with a TPM:
//
//	sudo go-tpm-tls-bench
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"os"

	tpmtls "github.com/bschaatsbergen/go-tpm-tls"
)

// candidate is one key under test, with the credential built from it. Both keys
// go through the same scenarios so every row has something to compare against.
type candidate struct {
	name string

	// signer wraps the key so each scenario can report how many signatures it
	// actually needed.
	signer *countingSigner

	// cred is the certificate plus the key, as crypto/tls wants it.
	cred tls.Certificate
}

func main() {
	device := flag.String("device", tpmtls.DefaultDevice, "TPM device to use")
	handle := flag.Uint("handle", 0x81000004, "persistent handle to provision the benchmark key at")
	curve := flag.String("curve", "p256", "ECDSA curve for the TPM key: p256 or p384")
	signOps := flag.Int("signs", 100, "raw signing operations per key")
	iterations := flag.Int("iterations", 50, "connections or requests per scenario")
	evict := flag.Bool("evict", false, "remove the key at -handle and exit, for when a run was killed before it cleaned up")
	flag.Parse()

	if *evict {
		if err := evictKey(*device, tpmtls.Handle(*handle)); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("evicted the key at %#x\n", *handle)
		return
	}

	if err := run(*device, tpmtls.Handle(*handle), *curve, *signOps, *iterations); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(device string, handle tpmtls.Handle, curve string, signOps, iterations int) error {
	// Play the agent: put a key in the TPM for the benchmark to find.
	prov, err := provision(device, handle, curve)
	if err != nil {
		return err
	}
	defer func() {
		if err := prov.cleanup(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup: %v\n", err)
		}
	}()

	// From here on this is what an application does: attach to a key somebody
	// else provisioned, and hand it to crypto/tls.
	key, err := tpmtls.New(prov.rwc, handle)
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()

	nonExportable, err := key.NonExportable()
	if err != nil {
		return err
	}
	fmt.Printf("TPM key at %#x on %s, curve %s, non-exportable per the TPM: %v\n",
		handle, device, curve, nonExportable)

	softwareCurve := elliptic.P256()
	if prov.hash == crypto.SHA384 {
		softwareCurve = elliptic.P384()
	}
	softwareKey, err := ecdsa.GenerateKey(softwareCurve, rand.Reader)
	if err != nil {
		return err
	}

	pki, err := newTestPKI()
	if err != nil {
		return err
	}
	candidates := []*candidate{
		{name: "TPM key", signer: newCountingSigner(key)},
		{name: "software key", signer: newCountingSigner(softwareKey)},
	}
	for _, c := range candidates {
		cert, err := pki.issue(c.signer.Public())
		if err != nil {
			return err
		}
		c.cred = tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: c.signer}
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serverCert, err := pki.issue(&serverKey.PublicKey)
	if err != nil {
		return err
	}
	server, err := newEchoServer(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverCert}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.pool,
	})
	if err != nil {
		return err
	}
	defer server.Close()

	clientConfig := func(c *candidate, cache tls.ClientSessionCache) *tls.Config {
		return &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{c.cred},
			RootCAs:            pki.pool,
			ServerName:         "localhost",
			ClientSessionCache: cache,
		}
	}

	// The operation TLS performs once per full handshake. Resumption and reuse
	// have no meaning here: there is no connection, only the signature.
	fmt.Printf("\nRaw signing, %d signatures\n", signOps)
	for _, c := range candidates {
		r, err := benchmarkSigning(c.name, c.signer, prov.hash, signOps)
		if err != nil {
			return err
		}
		fmt.Println(" ", r)
	}

	// Same key material, held transiently instead of persisted. Everything else
	// in this benchmark uses the persistent key, since that is what an agent
	// would leave behind, but the gap between the two is worth seeing.
	transient, release, err := prov.transientSigner()
	if err != nil {
		return err
	}
	r, err := benchmarkSigning("TPM key, transient", transient, prov.hash, signOps)
	release()
	if err != nil {
		return err
	}
	fmt.Println(" ", r)

	// The transient penalty is charged to the transport, not to the object, so
	// the persistent key pays it too while a transient object is loaded on the
	// same descriptor. Measuring it here, against a key nothing else is touching,
	// is the only way to tell that apart from the transient key simply being
	// slow. Everything else in this benchmark keeps the signing transport clear,
	// which is why the handshake numbers below are not affected.
	fmt.Printf("\nPersistent key with an unrelated transient object loaded, %d signatures\n", signOps)
	for _, load := range []struct {
		label string
		open  func() (func(), error)
	}{
		{"nothing loaded", func() (func(), error) { return func() {}, nil }},
		{"same transport", prov.loadTransient},
		{"other transport", func() (func(), error) { return prov.loadTransientElsewhere(device) }},
	} {
		flush, err := load.open()
		if err != nil {
			return err
		}
		r, err := benchmarkSigning(load.label, candidates[0].signer, prov.hash, signOps)
		flush()
		if err != nil {
			return err
		}
		fmt.Println(" ", r)
	}

	fmt.Printf("\nOne connection per request, %d connections, no resumption\n", iterations)
	for _, c := range candidates {
		r, err := benchmarkConnections(c.name, server, clientConfig(c, nil), c.signer, iterations)
		if err != nil {
			return err
		}
		fmt.Println(" ", r)
	}

	fmt.Printf("\nOne connection per request, %d connections, session resumption\n", iterations)
	for _, c := range candidates {
		config := clientConfig(c, tls.NewLRUClientSessionCache(8))
		r, err := benchmarkConnections(c.name, server, config, c.signer, iterations)
		if err != nil {
			return err
		}
		fmt.Printf("  %s   %d resumed\n", r, r.resumed)
	}

	fmt.Printf("\nOne connection reused for %d requests\n", iterations)
	for _, c := range candidates {
		r, err := benchmarkReuse(c.name, server, clientConfig(c, nil), c.signer, iterations)
		if err != nil {
			return err
		}
		fmt.Println(" ", r)
	}
	fmt.Println("  the handshake, and its one signature, happened before the timing started")

	return nil
}

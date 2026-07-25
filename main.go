//go:build linux

// Command vtpm-tls-bench measures what it costs to authenticate a TLS client
// with a private key that lives inside a vTPM instead of in process memory.
//
// A TLS client certificate is proved by signing the handshake transcript
// (CertificateVerify in TLS 1.3). If the private key sits in a vTPM, that
// signature is produced inside the vTPM and the key never enters the process.
// This program measures the price of that property in three ways: the raw
// signing operation, a complete mutually authenticated handshake, and the
// same handshake when TLS 1.3 session resumption skips the signature.
//
// Run it as root on a machine with a vTPM:
//
//	sudo vtpm-tls-bench
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
)

func main() {
	device := flag.String("device", "/dev/tpmrm0", "TPM device to use")
	signOps := flag.Int("signs", 100, "raw signing operations per key")
	handshakes := flag.Int("handshakes", 50, "handshakes per configuration")
	flag.Parse()

	if err := run(*device, *signOps, *handshakes); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(device string, signOps, handshakes int) error {
	// The key under test: generated inside the vTPM, non-exportable.
	tpm, err := newTPMKey(device)
	if err != nil {
		return err
	}
	defer tpm.Close()

	tpmSigner, err := tpm.signer()
	if err != nil {
		return err
	}
	nonExportable, err := tpm.nonExportable()
	if err != nil {
		return err
	}
	fmt.Printf("vTPM key ready on %s, non-exportable per the TPM: %v\n\n", device, nonExportable)

	// The baseline: an ordinary in-memory key of the same type and curve.
	softwareKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	// Raw signing, the operation TLS performs once per handshake.
	tpmSigning, err := benchmarkSigning("raw signature, vTPM key", tpmSigner, signOps)
	if err != nil {
		return err
	}
	softwareSigning, err := benchmarkSigning("raw signature, software key", softwareKey, signOps)
	if err != nil {
		return err
	}
	fmt.Println(tpmSigning)
	fmt.Println(softwareSigning)
	fmt.Println()

	// Complete handshakes, which is what an application actually pays.
	pki, err := newTestPKI()
	if err != nil {
		return err
	}
	tpmCert, err := pki.issue(tpmSigner.Public())
	if err != nil {
		return err
	}
	softwareCert, err := pki.issue(&softwareKey.PublicKey)
	if err != nil {
		return err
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

	clientConfig := func(cert tls.Certificate, cache tls.ClientSessionCache) *tls.Config {
		return &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{cert},
			RootCAs:            pki.pool,
			ServerName:         "localhost",
			ClientSessionCache: cache,
		}
	}
	tpmCredential := tls.Certificate{Certificate: [][]byte{tpmCert}, PrivateKey: tpmSigner}
	softwareCredential := tls.Certificate{Certificate: [][]byte{softwareCert}, PrivateKey: softwareKey}

	for _, run := range []struct {
		label  string
		config *tls.Config
	}{
		{"mTLS handshake, vTPM key", clientConfig(tpmCredential, nil)},
		{"mTLS handshake, software key", clientConfig(softwareCredential, nil)},
		{"mTLS handshake, vTPM key, resumed", clientConfig(tpmCredential, tls.NewLRUClientSessionCache(8))},
	} {
		r, err := benchmarkHandshake(run.label, server, run.config, handshakes)
		if err != nil {
			return err
		}
		fmt.Println(r)
	}
	return nil
}

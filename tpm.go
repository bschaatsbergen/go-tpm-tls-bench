//go:build linux

package main

import (
	"crypto"
	"fmt"
	"io"

	tpmclient "github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm/legacy/tpm2"
)

// signingKeyTemplate describes an ECDSA P-256 signing key that is created
// inside the TPM and can never leave it:
//
//	FlagSensitiveDataOrigin  the TPM generates the private key itself
//	FlagFixedTPM             the key may never be duplicated to another TPM
//	FlagFixedParent          the key may not be rehomed under another parent
//	FlagSign                 the key may produce signatures
//
// The key is deliberately unrestricted: a TLS CertificateVerify signs a
// caller-supplied digest, which a restricted TPM key refuses to do.
var signingKeyTemplate = tpm2.Public{
	Type:       tpm2.AlgECC,
	NameAlg:    tpm2.AlgSHA256,
	Attributes: tpm2.FlagSign | tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth | tpm2.FlagFixedTPM | tpm2.FlagFixedParent,
	ECCParameters: &tpm2.ECCParams{
		Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
		CurveID: tpm2.CurveNISTP256,
	},
}

// tpmKey is a signing key that lives inside the TPM.
type tpmKey struct {
	key    *tpmclient.Key
	device io.ReadWriteCloser
}

// newTPMKey opens the TPM resource manager device and creates a fresh
// non-exportable signing key under the owner hierarchy.
func newTPMKey(devicePath string) (*tpmKey, error) {
	device, err := tpm2.OpenTPM(devicePath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", devicePath, err)
	}
	key, err := tpmclient.NewKey(device, tpm2.HandleOwner, signingKeyTemplate)
	if err != nil {
		device.Close()
		return nil, fmt.Errorf("create signing key: %w", err)
	}
	return &tpmKey{key: key, device: device}, nil
}

// signer returns a crypto.Signer backed by the TPM. It can be handed to
// crypto/tls as a private key: no key material enters this process, only the
// ability to ask the TPM for a signature over a digest.
func (t *tpmKey) signer() (crypto.Signer, error) {
	return t.key.GetSigner()
}

// nonExportable reports what the TPM itself says about the key, rather than
// what the template asked for.
func (t *tpmKey) nonExportable() (bool, error) {
	pub, _, _, err := tpm2.ReadPublic(t.device, t.key.Handle())
	if err != nil {
		return false, fmt.Errorf("read public: %w", err)
	}
	return pub.Attributes&tpm2.FlagFixedTPM != 0, nil
}

func (t *tpmKey) Close() {
	t.key.Close()
	t.device.Close()
}

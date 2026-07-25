// Copyright 2026 Bruno Schaatsbergen. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build linux

package main

import (
	"crypto"
	"fmt"
	"io"

	tpmtls "github.com/bschaatsbergen/go-tpm-tls"
	"github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// signingKeyTemplate is an ECDSA P-256 key created inside the TPM that can
// never leave it:
//
//	FlagSensitiveDataOrigin  the TPM generates the private key
//	FlagFixedTPM             it can't be duplicated to another TPM
//	FlagFixedParent          it can't be rehomed under another parent
//	FlagSign                 it can sign
//
// It is unrestricted on purpose. CertificateVerify signs a digest chosen by the
// peer, and a restricted TPM key refuses that.
var signingKeyTemplate = tpm2.Public{
	Type:    tpm2.AlgECC,
	NameAlg: tpm2.AlgSHA256,
	Attributes: tpm2.FlagSign | tpm2.FlagSensitiveDataOrigin |
		tpm2.FlagUserWithAuth | tpm2.FlagFixedTPM | tpm2.FlagFixedParent,
	ECCParameters: &tpm2.ECCParams{
		Sign:    &tpm2.SigScheme{Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256},
		CurveID: tpm2.CurveNISTP256,
	},
}

// provisioned is a key this benchmark put in the TPM so it has something to
// sign with.
//
// The library under measurement attaches to keys, it does not create them,
// which mirrors how this works on a real machine: an attestation agent
// provisions a key and workloads sign with it. The benchmark has no agent, so it
// plays that part first, then measures the part a workload would do.
type provisioned struct {
	// rwc is the TPM transport. The benchmark keeps it open for the whole run
	// and hands it to the library, so both halves talk to the same TPM without
	// opening the device twice.
	rwc io.ReadWriteCloser

	// handle is where the key was persisted, and what we evict on cleanup.
	handle tpmutil.Handle
}

// provision creates a signing key in the TPM at device and persists it at
// handle.
//
// It refuses to write over an existing key. Persisting is destructive, and this
// is a benchmark: leaving somebody's attestation key overwritten would be a
// remarkably poor trade for a set of timings.
func provision(device string, handle tpmutil.Handle) (*provisioned, error) {
	rwc, err := tpm2.OpenTPM(device)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", device, err)
	}

	// ReadPublic succeeding means something already lives at this handle.
	if _, _, _, err := tpm2.ReadPublic(rwc, handle); err == nil {
		rwc.Close()
		return nil, fmt.Errorf("a key already exists at %#x, pass -handle to pick a free one", handle)
	}

	key, err := client.NewCachedKey(rwc, tpm2.HandleOwner, signingKeyTemplate, handle)
	if err != nil {
		rwc.Close()
		return nil, fmt.Errorf("create key at %#x: %w", handle, err)
	}
	// Drop our own reference. The key stays at the handle, which is the state a
	// workload finds it in.
	key.Close()

	return &provisioned{rwc: rwc, handle: handle}, nil
}

// transientSigner creates a key that is loaded but never persisted, and returns
// it through the same library the rest of the benchmark uses, so the comparison
// is between where the key lives and nothing else.
//
// Nothing would use a key this way across processes, since a transient handle
// only resolves on the transport that created it. The comparison is still worth
// having: the kernel resource manager context-saves transient objects between
// commands, so each signature pays to swap the key back in, while a persistent
// object stays put in the TPM's own storage. The difference is large enough to
// change how you would provision.
func (p *provisioned) transientSigner() (crypto.Signer, func(), error) {
	created, err := client.NewKey(p.rwc, tpm2.HandleOwner, signingKeyTemplate)
	if err != nil {
		return nil, nil, fmt.Errorf("create transient key: %w", err)
	}
	key, err := tpmtls.New(p.rwc, created.Handle())
	if err != nil {
		created.Close()
		return nil, nil, fmt.Errorf("attach to transient key: %w", err)
	}
	return key, func() { key.Close(); created.Close() }, nil
}

// cleanup evicts the key and closes the transport, leaving the TPM as we found
// it. Persistent objects survive reboots, so skipping this would slowly fill the
// TPM's limited persistent storage with keys from old benchmark runs.
func (p *provisioned) cleanup() error {
	// EvictControl with a persistent handle as both object and target removes
	// it. Owner auth is empty on the platforms this runs on.
	evictErr := tpm2.EvictControl(p.rwc, "", tpm2.HandleOwner, p.handle, p.handle)
	closeErr := p.rwc.Close()

	if evictErr != nil {
		return fmt.Errorf("evict key at %#x: %w", p.handle, evictErr)
	}
	return closeErr
}

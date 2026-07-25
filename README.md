# go-tpm-tls-bench

Research code. Measures the cost of a TLS client certificate whose private key
is held in a TPM rather than in process memory.

TLS proves a client certificate by signing the handshake transcript
(CertificateVerify in TLS 1.3). With a TPM key that signature is produced inside
the TPM, so the key never enters the process and cannot be copied off the
machine. This measures the per connection cost of that, and the effect of TLS
session resumption and connection reuse.

The key is reached through
[go-tpm-tls](https://github.com/bschaatsbergen/go-tpm-tls), so what gets timed
is the code path an application would use. That package attaches to keys rather
than creating them, so the benchmark provisions one first, the way an
attestation agent would, and evicts it afterwards.

Each scenario runs against the TPM key and an in memory key of the same type and
curve, and reports the number of signatures performed. The signer is wrapped in
a counter, so scenarios that skip the handshake signature report a count rather
than an inference from latency.

## Running it

Requires Linux, a TPM, and root for `/dev/tpmrm0`.

```sh
go build -o go-tpm-tls-bench .
sudo ./go-tpm-tls-bench
```

The benchmark writes a key to a persistent handle, `0x81000004` by default, and
refuses to start if something already lives there. Pass `-handle` to pick
another.

Tests require neither TPM nor root and run on any platform:

```sh
go test ./...
```

## Results

Google Cloud Confidential VM, `n2d-standard-2` (AMD SEV-SNP), Ubuntu 24.04,
sequential, single stream.

```
TPM key at 0x81000004 on /dev/tpmrm0, non-exportable per the TPM: true

Raw signing, 100 signatures TPM key median 2.18 ms p95 2.54 ms 456 signature/s
software key median 0.06 ms p95 0.10 ms 15900 signature/s TPM key, transient
median 21.59 ms p95 21.92 ms 47 signature/s

One connection per request, 50 connections, no resumption TPM key median 3.65 ms
p95 5.09 ms 264 conn/s 50 signatures software key median 1.49 ms p95 2.18 ms 604
conn/s 50 signatures

One connection per request, 50 connections, session resumption TPM key median
1.01 ms p95 1.13 ms 921 conn/s 1 signatures 49 resumed software key median 1.01
ms p95 1.66 ms 924 conn/s 1 signatures 49 resumed

One connection reused for 50 requests
  TPM key            median    0.04 ms   p95    0.05 ms     21595 req/s     1 signatures
  software key       median    0.04 ms   p95    0.05 ms     22462 req/s     1 signatures
```

Resumption and reuse do not apply to raw signing, which has no connection.

## Observations

A TPM signature takes 2.18 ms against 0.06 ms in software, and accounts for 2.18
ms of the 3.65 ms full handshake. The TPM serializes commands, giving a ceiling
of roughly 264 new mutually authenticated connections per second per machine.
The ceiling is per machine, since each machine has its own TPM.

Where the key is held matters more than the ten lines of code it takes to use
it. The same key material reached the same way but held transiently costs 21.59
ms per signature, ten times the persistent case. The kernel resource manager
context-saves transient objects between commands, so every signature pays to
swap the key back in, while a persistent object stays in the TPM's own storage.
Anything signing regularly wants a persisted key, which is what an attestation
agent would leave behind anyway.

Handshake signatures cannot be reused across connections. The transcript
includes fresh randomness from both peers, so each signature is valid for one
connection only.

Signature counts are identical for both keys in every scenario: 50 signatures
for 50 fresh connections, 1 for 50 connections with resumption, 1 for 50
requests on a reused connection. With the signature out of the path the two keys
are within noise of each other, 1.01 ms for both on resumed connections and 0.04
ms for both per request on a reused connection.

Cost is therefore a function of handshake count, not request count.

## Caveats

Single instance type, single cloud. The GCE vTPM is hypervisor software; these
numbers do not apply to discrete TPM hardware or to a vTPM running inside the
confidential VM. Single threaded, since the TPM serializes regardless.
Resumption is measured against a server issuing tickets in the same process.

## Layout

| File | Contents |
| --- | --- |
| `main.go` | scenarios and output |
| `provision.go` | putting a key in the TPM, and taking it out again |
| `pki.go` | throwaway CA |
| `bench.go` | timing, signature counting, TLS test server |
| `bench_test.go` | assertions that the harness measures a real mTLS exchange |

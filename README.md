# go-tpm-tls-bench

[![CI](https://github.com/bschaatsbergen/go-tpm-tls-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/bschaatsbergen/go-tpm-tls-bench/actions/workflows/ci.yml)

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
another, `-curve p384` to measure P-384 instead of P-256, and `-evict` to free a
handle left behind by a run that was killed before it cleaned up.

Tests require neither TPM nor root and run on any platform:

```sh
go test ./...
golangci-lint run
```

## Results

Two Google Cloud Confidential VMs, both Ubuntu 24.04, sequential, single stream:
`n2d-standard-2` with AMD SEV-SNP, and `c3-standard-4` with Intel TDX. The vTPM
is hypervisor software on both.

What the tool prints, here on SEV-SNP with the default P-256 key:

```
TPM key at 0x81000004 on /dev/tpmrm0, curve p256, non-exportable per the TPM: true

Raw signing, 100 signatures
  TPM key            median    2.16 ms   p95    2.50 ms       456 signature/s
  software key       median    0.04 ms   p95    0.07 ms     21530 signature/s
  TPM key, transient median   21.70 ms   p95   22.19 ms        46 signature/s

One connection per request, 50 connections, no resumption
  TPM key            median    3.65 ms   p95    4.91 ms       258 conn/s    50 signatures
  software key       median    1.52 ms   p95    1.83 ms       635 conn/s    50 signatures

One connection per request, 50 connections, session resumption
  TPM key            median    1.02 ms   p95    1.17 ms       906 conn/s     1 signatures   49 resumed
  software key       median    1.01 ms   p95    1.56 ms       945 conn/s     1 signatures   49 resumed

One connection reused for 50 requests
  TPM key            median    0.03 ms   p95    0.04 ms     31936 req/s     1 signatures
  software key       median    0.03 ms   p95    0.04 ms     31725 req/s     1 signatures
```

Medians across both machines and both curves:

|                             | SNP P-256 | SNP P-384 | TDX P-256 | TDX P-384 |
| --------------------------- | --------- | --------- | --------- | --------- |
| signature, persistent key   | 2.16 ms   | 2.51 ms   | 1.99 ms   | 3.29 ms   |
| signature, transient key    | 21.70 ms  | 22.01 ms  | 30.10 ms  | 31.74 ms  |
| signature, software key     | 0.04 ms   | 0.25 ms   | 0.04 ms   | 0.22 ms   |
| full handshake              | 3.65 ms   | 4.74 ms   | 3.25 ms   | 5.20 ms   |
| resumed handshake           | 1.02 ms   | 1.03 ms   | 0.72 ms   | 0.73 ms   |
| cold handshakes per second  | 258       | 204       | 299       | 189       |

Resumption and reuse do not apply to raw signing, which has no connection.

## Observations

A TPM signature costs single digit milliseconds against tens of microseconds in
software, and it accounts for most of a full handshake: 2.16 ms of 3.65 ms on
SEV-SNP, 1.99 ms of 3.25 ms on TDX. The TPM serializes commands, so a machine is
limited to a few hundred new mutually authenticated connections per second. The
limit is per machine, since each machine has its own TPM.

Signature counts are identical everywhere: 50 signatures for 50 fresh
connections, 1 for 50 connections with resumption, 1 for 50 requests on a reused
connection. Handshake signatures cannot be reused across connections, since the
transcript includes fresh randomness from both peers, so each signature is valid
for one connection only. What resumption and reuse avoid is doing the handshake
at all, and with the signature out of the path the TPM key and the software key
are within noise of each other on both machines.

Cost is therefore a function of handshake count, not request count.

Two things vary by platform, in size rather than direction.

Holding the key transiently costs ten times a persistent key on SEV-SNP and
fifteen times on TDX. The kernel resource manager context-saves transient objects
between commands, so every signature pays to swap the key back in, while a
persistent object stays in the TPM's own storage. Provision a persistent key.

P-384 costs 16% more per signature than P-256 on SEV-SNP and 65% more on TDX,
which works out to 204 and 189 cold handshakes per second. Resumption erases the
difference on both. Worth knowing if a policy such as CNSA 1.0 puts you on P-384,
since the cost lands only on cold handshakes.

## Caveats

Two instance types, one cloud. The GCE vTPM is hypervisor software on both, so
these numbers say nothing about discrete TPM hardware or about a vTPM running
inside the confidential VM. The two machines differ in CPU generation as well as
TEE, so read the columns as two data points rather than as a comparison of AMD
against Intel. Single threaded, since the TPM serializes regardless. Resumption
is measured against a server issuing tickets in the same process.

## Layout

| File | Contents |
| --- | --- |
| `main.go` | scenarios and output |
| `provision.go` | putting a key in the TPM, and taking it out again |
| `pki.go` | throwaway CA |
| `bench.go` | timing, signature counting, TLS test server |
| `bench_test.go` | assertions that the harness measures a real mTLS exchange |

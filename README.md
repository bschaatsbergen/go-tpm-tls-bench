# vtpm-tls-bench

Research code. It measures what it costs to authenticate a TLS client with a
private key held in a vTPM instead of in process memory.

A TLS client proves its certificate by signing the handshake transcript
(`CertificateVerify` in TLS 1.3). When the private key lives in a vTPM, that
signature is produced inside the vTPM, so the key never enters the process and
cannot be copied off the machine. The question this answers is what that
property costs per connection.

Three measurements: the raw signing operation, a complete mutually
authenticated handshake, and the same handshake when TLS 1.3 session
resumption skips the signature. An in-memory ECDSA P-256 key of the same type
is measured alongside as the baseline.

## Running it

Needs a Linux machine with a vTPM, and root for `/dev/tpmrm0`.

```sh
go build -o vtpm-tls-bench .
sudo ./vtpm-tls-bench
```

## Results

Google Cloud Confidential VM, `n2d-standard-2` (AMD SEV-SNP), Ubuntu 24.04,
sequential, no caching except where stated.

```
vTPM key ready on /dev/tpmrm0, non-exportable per the TPM: true

raw signature, vTPM key                median   21.75 ms   p95   22.30 ms       47 /s
raw signature, software key            median    0.06 ms   p95    0.13 ms    14773 /s

mTLS handshake, vTPM key               median   23.52 ms   p95   24.62 ms       42 /s
mTLS handshake, software key           median    1.59 ms   p95    2.21 ms      564 /s
mTLS handshake, vTPM key, resumed      median    1.40 ms   p95    1.67 ms      545 /s
```

Reading it:

- The vTPM signature dominates the handshake: roughly 22 ms of the 23.5 ms.
- A vTPM serializes its operations, so one machine sustains about 42 new
  mutually authenticated connections per second. This is a per machine limit,
  not a fleet one.
- The signature cannot be cached. Every handshake signs a transcript
  containing fresh randomness from both sides, which is what makes it
  replay resistant. What can be avoided is doing full handshakes: with
  session resumption the signature is skipped and the vTPM cost disappears.
  Ordinary connection reuse has the same effect.

## Caveats

Numbers come from one instance type on one cloud. On GCE the vTPM is software
provided by the hypervisor, so these figures say nothing about discrete TPM
hardware or about vTPM implementations that run inside the confidential VM.
The benchmark is single threaded by design, since the TPM serializes anyway.

## Layout

| File | Contents |
| --- | --- |
| `main.go` | what is measured and in what order |
| `tpm.go` | creating a non-exportable signing key inside the TPM |
| `pki.go` | throwaway CA, so the benchmark is self contained |
| `bench.go` | timing, latency distribution, TLS test server |

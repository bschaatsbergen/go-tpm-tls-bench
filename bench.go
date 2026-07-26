// Copyright 2026 Bruno Schaatsbergen. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

// countingSigner counts the signatures asked of a crypto.Signer.
//
// This is what makes the claims here checkable. A scenario that avoids the
// handshake signature reports a count, not a shorter time that you have to take
// on faith.
type countingSigner struct {
	inner crypto.Signer
	count atomic.Int64
}

func newCountingSigner(inner crypto.Signer) *countingSigner {
	return &countingSigner{inner: inner}
}

func (c *countingSigner) Public() crypto.PublicKey { return c.inner.Public() }

func (c *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.count.Add(1)
	return c.inner.Sign(r, digest, opts)
}

func (c *countingSigner) signatures() int64 { return c.count.Load() }

func (c *countingSigner) reset() { c.count.Store(0) }

// result is a latency distribution over n identical operations, plus what those
// operations cost in signatures and how many TLS sessions resumed.
type result struct {
	label      string
	unit       string // what one sample is: "handshake", "request", "signature"
	samples    []time.Duration
	signatures int64
	countsSigs bool // whether the signature column is meaningful for this row
	resumed    int
}

func (r result) median() time.Duration { return r.quantile(0.50) }
func (r result) p95() time.Duration    { return r.quantile(0.95) }

func (r result) quantile(q float64) time.Duration {
	if len(r.samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), r.samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[int(float64(len(sorted)-1)*q)]
}

// perSecond is throughput over the total time of all samples.
//
// The benchmark is sequential on purpose. A TPM executes one command at a time,
// so running these in parallel would measure how well the kernel queues rather
// than what a machine can do.
func (r result) perSecond() float64 {
	var total time.Duration
	for _, d := range r.samples {
		total += d
	}
	if total == 0 {
		return 0
	}
	return float64(len(r.samples)) / total.Seconds()
}

func (r result) String() string {
	line := fmt.Sprintf("%-18s median %7.2f ms   p95 %7.2f ms   %7.0f %s/s",
		r.label,
		float64(r.median().Microseconds())/1000,
		float64(r.p95().Microseconds())/1000,
		r.perSecond(), r.unit)
	if r.countsSigs {
		line += fmt.Sprintf("   %3d signatures", r.signatures)
	}
	return line
}

// measure runs op n times and records how long each call took.
func measure(label, unit string, n int, op func() error) (result, error) {
	r := result{label: label, unit: unit, samples: make([]time.Duration, 0, n)}
	for i := 0; i < n; i++ {
		start := time.Now()
		if err := op(); err != nil {
			return r, fmt.Errorf("%s: %w", label, err)
		}
		r.samples = append(r.samples, time.Since(start))
	}
	return r, nil
}

// benchmarkSigning times one signature, the operation TLS performs for
// CertificateVerify. The digest is sized to the key's hash, since the TPM
// rejects one that is not the width its scheme expects.
func benchmarkSigning(label string, signer crypto.Signer, hash crypto.Hash, n int) (result, error) {
	digest := make([]byte, hash.Size())
	if _, err := rand.Read(digest); err != nil {
		return result{}, err
	}
	return measure(label, "signature", n, func() error {
		_, err := signer.Sign(rand.Reader, digest, hash)
		return err
	})
}

// echoServer answers a byte per byte received over mutually authenticated TLS,
// so a client can time either a fresh handshake or a round trip on a connection
// that is already open.
type echoServer struct {
	listener net.Listener
}

func newEchoServer(config *tls.Config) (*echoServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &echoServer{listener: listener}
	go s.serve(config)
	return s, nil
}

func (s *echoServer) serve(config *tls.Config) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			tlsConn := tls.Server(conn, config)
			if tlsConn.Handshake() != nil {
				return
			}
			buf := make([]byte, 1)
			for {
				if _, err := io.ReadFull(tlsConn, buf); err != nil {
					return
				}
				if _, err := tlsConn.Write(buf); err != nil {
					return
				}
			}
		}()
	}
}

func (s *echoServer) addr() string { return s.listener.Addr().String() }
func (s *echoServer) Close()       { _ = s.listener.Close() }

func roundTrip(conn *tls.Conn) error {
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}
	buf := make([]byte, 1)
	_, err := io.ReadFull(conn, buf)
	return err
}

// benchmarkConnections opens n connections, one request each. Without a
// session cache every connection handshakes in full. With one, connections
// after the first resume and skip the signature.
func benchmarkConnections(label string, server *echoServer, clientConfig *tls.Config, signer *countingSigner, n int) (result, error) {
	signer.reset()
	resumed := 0
	r, err := measure(label, "conn", n, func() error {
		conn, err := tls.Dial("tcp", server.addr(), clientConfig)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if conn.ConnectionState().DidResume {
			resumed++
		}
		return roundTrip(conn)
	})
	r.signatures = signer.signatures()
	r.countsSigs = true
	r.resumed = resumed
	return r, err
}

// benchmarkReuse sends n requests over one connection, the way an HTTP client
// with keep-alive does. The handshake, and its signature, happen once.
func benchmarkReuse(label string, server *echoServer, clientConfig *tls.Config, signer *countingSigner, n int) (result, error) {
	signer.reset()
	conn, err := tls.Dial("tcp", server.addr(), clientConfig)
	if err != nil {
		return result{}, err
	}
	defer func() { _ = conn.Close() }()
	r, err := measure(label, "req", n, func() error { return roundTrip(conn) })
	r.signatures = signer.signatures()
	r.countsSigs = true
	return r, err
}

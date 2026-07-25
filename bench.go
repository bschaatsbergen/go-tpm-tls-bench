//go:build linux

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sort"
	"time"
)

// result is a latency distribution over n identical operations.
type result struct {
	label   string
	samples []time.Duration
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

// perSecond is the throughput implied by the total time of all samples. The
// benchmark is deliberately sequential: a TPM serializes its operations, so a
// single stream is the meaningful number for one machine.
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
	return fmt.Sprintf("%-38s median %7.2f ms   p95 %7.2f ms   %6.0f /s",
		r.label,
		float64(r.median().Microseconds())/1000,
		float64(r.p95().Microseconds())/1000,
		r.perSecond())
}

// measure runs op n times and records how long each call took.
func measure(label string, n int, op func() error) (result, error) {
	r := result{label: label, samples: make([]time.Duration, 0, n)}
	for i := 0; i < n; i++ {
		start := time.Now()
		if err := op(); err != nil {
			return r, fmt.Errorf("%s: %w", label, err)
		}
		r.samples = append(r.samples, time.Since(start))
	}
	return r, nil
}

// benchmarkSigning measures one raw signature over a 32 byte digest, which is
// the exact operation TLS performs for CertificateVerify.
func benchmarkSigning(label string, signer crypto.Signer, n int) (result, error) {
	digest := make([]byte, 32)
	if _, err := rand.Read(digest); err != nil {
		return result{}, err
	}
	return measure(label, n, func() error {
		_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
		return err
	})
}

// echoServer accepts mutually authenticated TLS connections and writes a
// single byte, so the client can time a complete handshake.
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
			defer conn.Close()
			tlsConn := tls.Server(conn, config)
			if tlsConn.Handshake() != nil {
				return
			}
			_, _ = tlsConn.Write([]byte("."))
			_ = tlsConn.CloseWrite()
			_, _ = io.Copy(io.Discard, tlsConn)
		}()
	}
}

func (s *echoServer) addr() string { return s.listener.Addr().String() }
func (s *echoServer) Close()       { s.listener.Close() }

// benchmarkHandshake measures complete mutually authenticated TLS 1.3
// connections, including the client's CertificateVerify signature. Passing a
// session cache lets the client resume, which skips that signature entirely.
func benchmarkHandshake(label string, server *echoServer, clientConfig *tls.Config, n int) (result, error) {
	return measure(label, n, func() error {
		conn, err := tls.Dial("tcp", server.addr(), clientConfig)
		if err != nil {
			return err
		}
		defer conn.Close()
		buf := make([]byte, 1)
		_, err = io.ReadFull(conn, buf)
		return err
	})
}

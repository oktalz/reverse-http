package rhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"runtime/pprof"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestRedialDelay(t *testing.T) {
	now := time.Now()
	j := 300 * time.Millisecond
	cases := []struct {
		name    string
		readyAt time.Time
		want    time.Duration
	}{
		{"never ready", time.Time{}, time.Second + j},
		{"dropped within guard", now.Add(-500 * time.Millisecond), time.Second + j},
		{"exactly at guard", now.Add(-time.Second), 0},
		{"long lived", now.Add(-time.Hour), 0},
	}
	for _, c := range cases {
		if got := redialDelay(c.readyAt, now, j); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// redialPeer accepts tunnels, sends SETTINGS, holds each for hold, then closes.
type redialPeer struct {
	opts ServerOptions
	ca   *testCA
	cns  []string // client certificate CN per accepted tunnel
	// rotatedAt holds the arrival time of each rotation GOAWAY.
	rotatedAt []time.Time

	mu      sync.Mutex
	accepts []time.Time
	closes  []time.Time
}

func (rp *redialPeer) times() (accepts, closes []time.Time) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return slices.Clone(rp.accepts), slices.Clone(rp.closes)
}

func newRedialPeer(t *testing.T, hold time.Duration) *redialPeer {
	t.Helper()
	ca := newCA(t)
	serverPEM, serverKeyPEM := ca.issue(t, "rhttp-test", true)
	serverCert, err := tls.X509KeyPair(serverPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("server cert: %v", err)
	}
	workerPEM, workerKeyPEM := ca.issue(t, "test-worker", false)
	workerCert, err := tls.X509KeyPair(workerPEM, workerKeyPEM)
	if err != nil {
		t.Fatalf("worker cert: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.certPEM)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"h2"},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	rp := &redialPeer{ca: ca, opts: ServerOptions{
		Addr:       ln.Addr().String(),
		TLSCert:    workerCert,
		CACertPool: roots,
		Handler:    http.NotFoundHandler(),
		NBConn:     1,
	}}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok || tc.Handshake() != nil {
					return
				}
				rp.mu.Lock()
				rp.accepts = append(rp.accepts, time.Now())
				rp.cns = append(rp.cns, tc.ConnectionState().PeerCertificates[0].Subject.CommonName)
				rp.mu.Unlock()
				fr := http2.NewFramer(c, c)
				go func() {
					// Skip the client preface, then watch for GOAWAY.
					if _, err := io.CopyN(io.Discard, c, int64(len(clientPreface))); err != nil {
						return
					}
					for {
						f, err := fr.ReadFrame()
						if err != nil {
							return
						}
						// Only rotation uses the "no stream refused" last-stream-id.
						if g, ok := f.(*http2.GoAwayFrame); ok && g.ErrCode == http2.ErrCodeNo && g.LastStreamID == 1<<31-1 {
							rp.mu.Lock()
							rp.rotatedAt = append(rp.rotatedAt, time.Now())
							rp.mu.Unlock()
						}
					}
				}()
				_ = fr.WriteSettings()
				time.Sleep(hold)
				rp.mu.Lock()
				rp.closes = append(rp.closes, time.Now())
				rp.mu.Unlock()
			}()
		}
	}()
	return rp
}

func startRedialPool(t *testing.T, rp *redialPeer) *Pool {
	t.Helper()
	pool, err := NewConnectionPool(rp.opts)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = pool.Shutdown(ctx)
	})
	return pool
}

func TestRedialStormGuard(t *testing.T) {
	rp := newRedialPeer(t, 0)
	startRedialPool(t, rp)
	time.Sleep(3 * time.Second)
	if accepts, _ := rp.times(); len(accepts) == 0 || len(accepts) > 4 {
		t.Fatalf("accepted %d connections in 3s, want 1 to 4", len(accepts))
	}
}

func TestRedialImmediateAfterStableTunnel(t *testing.T) {
	old := minStableUptime
	minStableUptime = 100 * time.Millisecond
	t.Cleanup(func() { minStableUptime = old })

	rp := newRedialPeer(t, minStableUptime+50*time.Millisecond)
	startRedialPool(t, rp)

	const cycles = 5
	deadline := time.Now().Add(5 * time.Second)
	for {
		if accepts, _ := rp.times(); len(accepts) > cycles {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fewer than 6 tunnels in 5s: redial is not immediate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	accepts, closes := rp.times()
	for i := range cycles {
		if gap := accepts[i+1].Sub(closes[i]); gap >= 200*time.Millisecond {
			t.Errorf("cycle %d: redial took %v, want < 200ms", i, gap)
		}
	}
}

func TestShutdownDuringFastRedial(t *testing.T) {
	old := minStableUptime
	minStableUptime = 100 * time.Millisecond
	t.Cleanup(func() { minStableUptime = old })

	rp := newRedialPeer(t, minStableUptime+50*time.Millisecond)
	pool := startRedialPool(t, rp)
	time.Sleep(400 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pool.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	prof := pprof.Lookup("goroutineleak")
	var buf bytes.Buffer
	_ = prof.WriteTo(&buf, 1)
	if n := prof.Count(); n != 0 {
		t.Fatalf("%d leaked goroutines:\n%s", n, buf.String())
	}
}

func TestMaxTunnelAgeRotatesGracefully(t *testing.T) {
	oldMin := minTunnelAge
	minTunnelAge = 0
	t.Cleanup(func() { minTunnelAge = oldMin })

	// The peer never closes: only rotation can produce new tunnels.
	rp := newRedialPeer(t, time.Hour)
	rp.opts.MaxTunnelAge = 400 * time.Millisecond
	pool := startRedialPool(t, rp)
	rp.waitTunnels(t, 3)

	deadline := time.Now().Add(3 * time.Second)
	var accepts, rotated []time.Time
	for {
		accepts, _ = rp.times()
		rp.mu.Lock()
		rotated = slices.Clone(rp.rotatedAt)
		rp.mu.Unlock()
		if len(rotated) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d rotation GOAWAY frames for %d tunnels, want at least 2", len(rotated), len(accepts))
		}
		time.Sleep(10 * time.Millisecond)
	}
	// With one slot, rotation k retires tunnel k after tunnel k+1 is up.
	for i, at := range rotated[:2] {
		if at.Before(accepts[i+1]) {
			t.Errorf("tunnel %d got GOAWAY %v before its replacement was accepted", i, accepts[i+1].Sub(at))
		}
	}
	// Retired tunnels must close although the peer never does: a tunnel
	// lives one age plus the 1 s grace, so only a few are open at once.
	rp.waitTunnels(t, 12)
	pool.connsMu.Lock()
	n := len(pool.conns)
	pool.connsMu.Unlock()
	if n > 8 {
		t.Fatalf("%d tunnels registered after 12 dials: retired tunnels do not close", n)
	}
}

func TestMaxTunnelAgeTooShortIsRejected(t *testing.T) {
	rp := newRedialPeer(t, time.Hour)
	rp.opts.MaxTunnelAge = time.Second
	if _, err := NewConnectionPool(rp.opts); err == nil {
		t.Fatal("MaxTunnelAge of 1s accepted, want an error")
	}
}

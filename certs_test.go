package rhttp

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const day = 24 * time.Hour

func stateWithLeaf(t *testing.T, notAfter time.Time) tls.ConnectionState {
	t.Helper()
	certPEM, _ := newCA(t).issueUntil(t, "worker", false, notAfter)
	block, _ := pem.Decode(certPEM)
	return tls.ConnectionState{LocalCertificate: [][]byte{block.Bytes}}
}

func TestCertExpiryWarning(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		validFor time.Duration
		window   time.Duration
		warn     bool
	}{
		{"inside window", 10 * day, 14 * day, true},
		{"inside default window", 10 * day, 0, true},
		{"outside window", 30 * day, 14 * day, false},
		{"already expired", -day, 14 * day, true},
		{"disabled", 10 * day, -1, false},
	}
	for _, c := range cases {
		notAfter := now.Add(c.validFor).Truncate(time.Second)
		got, warn := certExpiryWarning(stateWithLeaf(t, notAfter), c.window, now)
		if warn != c.warn {
			t.Errorf("%s: warn = %v, want %v", c.name, warn, c.warn)
		}
		if c.warn && !got.Equal(notAfter) {
			t.Errorf("%s: notAfter = %v, want %v", c.name, got, notAfter)
		}
	}
	if _, warn := certExpiryWarning(tls.ConnectionState{}, 14*day, now); warn {
		t.Error("empty LocalCertificate: warn = true, want false")
	}
}

func TestValidateOptionsAcceptsGetClientCertificate(t *testing.T) {
	opts := ServerOptions{Addr: "127.0.0.1:1", Handler: http.NotFoundHandler()}
	if err := validateOptions(&opts); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("no certificate source: err = %v, want ErrMTLSRequired", err)
	}
	opts.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return nil, errors.New("unused")
	}
	if err := validateOptions(&opts); err != nil {
		t.Fatalf("callback set: err = %v, want nil", err)
	}
}

func shortStableUptime(t *testing.T) {
	t.Helper()
	old := minStableUptime
	minStableUptime = 100 * time.Millisecond
	t.Cleanup(func() { minStableUptime = old })
}

func (rp *redialPeer) workerCert(t *testing.T, cn string, notAfter time.Time) *tls.Certificate {
	t.Helper()
	certPEM, keyPEM := rp.ca.issueUntil(t, cn, false, notAfter)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("worker cert %s: %v", cn, err)
	}
	return &cert
}

func (rp *redialPeer) waitTunnels(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rp.mu.Lock()
		cns := slices.Clone(rp.cns)
		rp.mu.Unlock()
		if len(cns) >= n {
			return cns
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d tunnels within 5s, want %d", len(cns), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestClientCertificateReloadedOnRedial(t *testing.T) {
	shortStableUptime(t)
	rp := newRedialPeer(t, minStableUptime+50*time.Millisecond)
	certs := []*tls.Certificate{
		rp.workerCert(t, "worker-a", time.Now().Add(30*day)),
		rp.workerCert(t, "worker-b", time.Now().Add(30*day)),
	}
	var calls atomic.Int32
	rp.opts.TLSCert = tls.Certificate{}
	rp.opts.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return certs[min(int(calls.Add(1))-1, 1)], nil
	}
	startRedialPool(t, rp)
	if cns := rp.waitTunnels(t, 2); cns[0] != "worker-a" || cns[1] != "worker-b" {
		t.Fatalf("peer saw %v, want worker-a then worker-b", cns[:2])
	}
}

func TestGetClientCertificateFailureBacksOff(t *testing.T) {
	for name, get := range map[string]func() (*tls.Certificate, error){
		"error":             func() (*tls.Certificate, error) { return nil, errors.New("no certificate yet") },
		"empty certificate": func() (*tls.Certificate, error) { return &tls.Certificate{}, nil },
		"nil certificate":   func() (*tls.Certificate, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			rp := newRedialPeer(t, time.Hour)
			var calls atomic.Int32
			rp.opts.TLSCert = tls.Certificate{}
			rp.opts.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				calls.Add(1)
				return get()
			}
			pool := startRedialPool(t, rp)
			time.Sleep(2500 * time.Millisecond)
			if accepts, _ := rp.times(); len(accepts) != 0 {
				t.Errorf("peer completed %d handshakes, want 0", len(accepts))
			}
			if n := calls.Load(); n < 1 || n > 3 {
				t.Errorf("callback ran %d times in 2.5s, want 1 to 3", n)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := pool.Shutdown(ctx); err != nil {
				t.Errorf("shutdown: %v", err)
			}
		})
	}
}

func TestVerifyConnectionRejects(t *testing.T) {
	h := captureWarnings(t)
	rp := newRedialPeer(t, time.Hour)
	var calls atomic.Int32
	rp.opts.VerifyConnection = func(tls.ConnectionState) error {
		calls.Add(1)
		return errors.New("issuer not allowed")
	}
	pool := startRedialPool(t, rp)
	defer func() {
		if calls.Load() == 0 {
			t.Error("VerifyConnection never ran")
		}
		// The same error repeats on every retry; it must be logged once.
		if n := h.count("rhttp: dial failed"); n != 1 {
			t.Errorf("%d dial failure warnings, want 1", n)
		}
	}()
	ready := make(chan struct{})
	go func() { pool.Ready().Wait(); close(ready) }()
	select {
	case <-ready:
		t.Fatal("tunnel became ready although VerifyConnection rejected the proxy")
	case <-time.After(time.Second):
	}
}

// warnCounter counts slog records at warn level or above.
type warnCounter struct {
	slog.Handler
	mu       sync.Mutex
	messages []string
}

func (*warnCounter) Enabled(context.Context, slog.Level) bool { return true }

func (h *warnCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.mu.Lock()
		h.messages = append(h.messages, r.Message)
		h.mu.Unlock()
	}
	return nil
}

func captureWarnings(t *testing.T) *warnCounter {
	t.Helper()
	h := &warnCounter{Handler: slog.DiscardHandler}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return h
}

func (h *warnCounter) expiryWarnings() int {
	return h.count("rhttp: worker certificate expires soon")
}

func (h *warnCounter) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, m := range h.messages {
		if m == msg {
			n++
		}
	}
	return n
}

// The peer rejects an expired certificate; the worker still warns and backs off.
func TestExpiredCertificateWarnsAndBacksOff(t *testing.T) {
	h := captureWarnings(t)
	rp := newRedialPeer(t, time.Hour)
	rp.opts.TLSCert = *rp.workerCert(t, "worker-expired", time.Now().Add(-time.Hour))
	startRedialPool(t, rp)
	time.Sleep(2500 * time.Millisecond)
	if accepts, _ := rp.times(); len(accepts) != 0 {
		t.Errorf("peer accepted %d tunnels with an expired certificate", len(accepts))
	}
	if n := h.expiryWarnings(); n < 1 || n > 3 {
		t.Errorf("%d expiry warnings in 2.5s, want 1 to 3", n)
	}
}

func TestExpiryWarningLoggedOncePerDial(t *testing.T) {
	shortStableUptime(t)
	h := captureWarnings(t)

	rp := newRedialPeer(t, minStableUptime+50*time.Millisecond)
	rp.opts.TLSCert = *rp.workerCert(t, "worker-old", time.Now().Add(day))
	pool := startRedialPool(t, rp)
	rp.waitTunnels(t, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = pool.Shutdown(ctx)

	accepts, _ := rp.times()
	// A dial cut by Shutdown may warn without the peer recording the tunnel.
	if n := h.expiryWarnings(); n < len(accepts) || n > len(accepts)+1 {
		t.Fatalf("%d expiry warnings for %d tunnels", n, len(accepts))
	}
}

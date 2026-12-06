package rhttp

import (
	"crypto/tls"
	"crypto/x509"
	"time"
)

const defaultCertExpiryWarning = 14 * 24 * time.Hour

// certExpiryWarning reports whether the certificate presented to the peer
// expires within window. A zero window means 14 days; a negative one disables.
func certExpiryWarning(state tls.ConnectionState, window time.Duration, now time.Time) (notAfter time.Time, warn bool) {
	if window == 0 {
		window = defaultCertExpiryWarning
	}
	if window < 0 || len(state.LocalCertificate) == 0 {
		return time.Time{}, false
	}
	leaf, err := x509.ParseCertificate(state.LocalCertificate[0])
	if err != nil {
		return time.Time{}, false
	}
	return leaf.NotAfter, leaf.NotAfter.Sub(now) <= window
}

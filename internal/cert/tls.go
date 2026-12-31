package cert

import "crypto/tls"

// PQHybridCurves returns the RFC 10024 post-quantum/traditional hybrid TLS 1.3
// key exchange groups supported by Go's crypto/tls. Classical-only groups
// (X25519, P-256, P-384, P-521) and non-hybrid groups are excluded.
func PQHybridCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
	}
}

// IsPQHybridCurve reports whether id is an RFC 10024 post-quantum hybrid
// key exchange group.
func IsPQHybridCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// ServerTLSConfig returns a TLS server configuration that strictly requires
// TLS 1.3 with post-quantum hybrid key exchange (RFC 10024). Clients that only
// offer TLS 1.2 or classical-only key exchange are rejected.
func ServerTLSConfig(certs ...tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: PQHybridCurves(),
		Certificates:     certs,
	}
}

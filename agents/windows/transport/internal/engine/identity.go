//go:build windows && kanade_transport

package engine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// Identity
//
// The installation identity is an Ed25519 key pair supplied out of band. The IPC
// `start` message carries this end's 32-byte seed and the peer's 32-byte public
// key; nothing else is accepted, and nothing here invents, derives or falls back
// to another key. TLS 1.3 with mutual authentication is the only handshake, and
// the *pinned public key* -- not a name, a CA or a chain -- is the peer's
// identity.
//
// There is no custom cryptography. The certificate is a throwaway self-signed
// Ed25519 certificate whose only job is to carry the pinned public key into the
// TLS handshake; verification compares raw public-key bytes and ignores the
// certificate's name and validity chain.
//
// This pinning applies *only* to this outer, fixed QUIC hop between the two
// Kanade sidecars. It changes no TLS behaviour of Moonlight, of Foundation, or of
// any GameStream/RTSP connection, and it does not lower verification anywhere
// else: those remain whatever their own code specifies.

// identity is the derived key material of one end.
type identity struct {
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	peerPub ed25519.PublicKey
	cert    tls.Certificate
	// reset is a one-shot random QUIC stateless-reset key. It is not derived from
	// the installation seed: the reset key only lets a restarted peer answer
	// stray packets, and mixing it with the identity would couple two unrelated
	// secrets for no benefit. Nil means stateless resets are disabled, which is
	// also acceptable for a single-session process.
	reset []byte
}

// newIdentity derives the certificate from the seed. It performs no I/O and
// stores nothing on disk.
func newIdentity(policy session.Policy) (*identity, error) {
	cfg := policy.Config
	if err := cfg.Validate(); err != nil {
		return nil, ErrConfig
	}
	if err := validateTransportTuple(cfg); err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(cfg.LocalSeed[:])
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrConfig
	}
	peer := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(peer, cfg.PeerKey[:])
	if bytes.Equal(pub, peer) {
		// Both ends presenting one key would make the mutual check meaningless
		// and would hide a mis-provisioned installation.
		return nil, ErrConfig
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kanade-rem2"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, ErrConfig
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrConfig
	}
	id := &identity{
		priv:    priv,
		pub:     pub,
		peerPub: peer,
		cert: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        leaf,
		},
	}
	// A fresh random stateless-reset key for this process only. Failure to read
	// randomness leaves resets disabled rather than falling back to a derived
	// value; the handshake and the data path do not depend on it.
	var reset [32]byte
	if _, err := rand.Read(reset[:]); err == nil {
		id.reset = reset[:]
	}
	return id, nil
}

// serverConfig is the host-side TLS configuration.
//
// Session tickets and 0-RTT are disabled, and the pinning hook is
// VerifyConnection rather than VerifyPeerCertificate on purpose: per the
// crypto/tls documentation, VerifyPeerCertificate is *not* called on resumed
// connections while VerifyConnection is. Rejecting a resumed connection must not
// depend on remembering to check Config.SessionTicketsDisabled everywhere, so the
// hook itself refuses DidResume.
func (id *identity) serverConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{id.cert},
		NextProtos:             []string{ALPN},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection:       id.verifyPin,
	}
}

// clientConfig is the client-side TLS configuration. ServerName is a fixed label
// because there is no DNS name; the identity check is exact key equality.
func (id *identity) clientConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{id.cert},
		NextProtos:             []string{ALPN},
		ServerName:             "kanade-rem2",
		SessionTicketsDisabled: true,
		// Deliberate and narrow: the only thing skipped is CA/name validation,
		// which this design does not use. It is replaced, in the same handshake,
		// by exact pinned-key equality in verifyPin below.
		InsecureSkipVerify: true,
		VerifyConnection:   id.verifyPin,
	}
}

// verifyPin is the official pin check for this outer QUIC hop.
//
// It runs as the TLS VerifyConnection hook on every certificate exchange,
// including a resumed one. Under QUIC the hook fires *before* the handshake is
// flagged complete, so HandshakeComplete is deliberately not part of this
// check: the engine re-runs it on the established connection, where the flag
// is set, immediately after Dial/Accept (see handshake in channel.go). The
// hook requires all of:
//
//	TLS 1.3 (not 1.2, not a downgrade)
//	our ALPN selected
//	not a resumed session, and no 0-RTT
//	exactly one peer certificate
//	that certificate's key is Ed25519
//	its raw public key equals the pinned peer key, byte for byte
//
// Anything else is refused with one static error that never contains key
// material.
func (id *identity) verifyPin(state tls.ConnectionState) error {
	if state.Version != tls.VersionTLS13 {
		return ErrHandshake
	}
	if state.NegotiatedProtocol != ALPN {
		return ErrHandshake
	}
	if state.DidResume {
		return ErrHandshake
	}
	if len(state.PeerCertificates) != 1 {
		return ErrHandshake
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil {
		return ErrHandshake
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrHandshake
	}
	if !bytes.Equal(pub, id.peerPub) {
		return ErrHandshake
	}
	// A signature from the pinned key was already verified by crypto/tls as part
	// of the TLS 1.3 handshake (CertificateVerify), so checking the key identity
	// here is sufficient and no separate signature check is needed.
	return nil
}

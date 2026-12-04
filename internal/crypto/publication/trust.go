package publication

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
)

var ErrTrust = errors.New("invalid, stale or conflicting controller publication trust configuration")

// TrustRevision is a snapshot of independently provisioned operator trust, not
// a claim from a publication. The caller must get this configuration from an
// authenticated local source and serialize its changes with activation.
type TrustRevision struct {
	trust    Trust
	revision uint64
	id       string
}

// Equal reports whether both operator revision and exact key set match.
func (r TrustRevision) Equal(other TrustRevision) bool {
	return r.revision == other.revision && r.id == other.id
}

// NewTrustRevision pins the target, era and exact key set at revision. Only a
// trusted operator may advance revision. An explicit empty key set revokes all
// signers. This constructor grants no authority
// to configuration obtained from the policy ConfigMap or a signing key.
func NewTrustRevision(trust Trust, revision uint64) (TrustRevision, error) {
	if !trust.Target.valid() || !token(trust.Era, 128) || revision == 0 || trust.Keys == nil || len(trust.Keys) > 64 {
		return TrustRevision{}, ErrTrust
	}
	keys := make(map[string]ed25519.PublicKey, len(trust.Keys))
	seen := make(map[[ed25519.PublicKeySize]byte]bool, len(trust.Keys))
	for id, key := range trust.Keys {
		if !token(id, 128) || len(key) != ed25519.PublicKeySize || seen[[ed25519.PublicKeySize]byte(key)] {
			return TrustRevision{}, ErrTrust
		}
		seen[[ed25519.PublicKeySize]byte(key)] = true
		keys[id] = slices.Clone(key)
	}
	trust.Keys = keys
	// encoding/json sorts the map keys. This identity is a local storage
	// contract, independent of the signing envelope's wire format.
	encoded, err := json.Marshal(trust)
	if err != nil {
		return TrustRevision{}, err
	}
	return TrustRevision{trust: trust, revision: revision, id: digest(encoded)}, nil
}

// VerificationTrust returns an independent copy suitable for verification.
func (r TrustRevision) VerificationTrust() Trust {
	trust := r.trust
	trust.Keys = make(map[string]ed25519.PublicKey, len(r.trust.Keys))
	for id, key := range r.trust.Keys {
		trust.Keys[id] = slices.Clone(key)
	}
	return trust
}

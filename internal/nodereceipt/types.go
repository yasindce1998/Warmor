// Package nodereceipt implements authenticated, fresh node self-reports. A
// compromised node can lie about its own activation: this is NOT attestation.
package nodereceipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const ManifestDataKey = "activation-manifest.json"

const (
	ManifestVersionLegacy = 1
	ManifestVersionSigned = 2
)

// Posture describes actual local mode, not a promise that every operation is
// blocked. DefaultDenyRequested does not assert policy eligibility or coverage.
type Posture struct {
	Audit                bool `json:"audit"`
	Learning             bool `json:"learning"`
	LSMEnforcement       bool `json:"lsmEnforcement"`
	DefaultDenyRequested bool `json:"defaultDenyRequested"`
}

type Source struct {
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}

// Manifest is committed atomically alongside the artifact and accepted source
// snapshot. Its ID binds exact accepted generations even when bytes are equal.
type Manifest struct {
	Version int `json:"version"`
	// PublicationEpoch is random per committed publication transition. Content
	// hashes alone are reusable after A->B->A and must not revive old evidence.
	PublicationEpoch string   `json:"publicationEpoch"`
	Revision         string   `json:"revision"`
	Digest           string   `json:"digest"`
	SnapshotDigest   string   `json:"snapshotDigest"`
	Compiler         string   `json:"compiler"`
	ArtifactCompiler string   `json:"artifactCompiler"`
	DefaultAction    string   `json:"defaultAction"`
	ABI              uint32   `json:"abi"`
	Posture          Posture  `json:"posture"`
	Sources          []Source `json:"sources"`
	// SignedPublicationID identifies the exact verified signed envelope. It is
	// mandatory in signed manifests and absent from the legacy wire format.
	SignedPublicationID string `json:"signedPublicationID,omitempty"`
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (m Manifest) ID() string {
	b, _ := json.Marshal(m)
	return Digest(b)
}

func (m Manifest) Validate() error {
	validDigest := func(s string) bool {
		b, err := hex.DecodeString(s)
		return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
	}
	switch m.Version {
	case ManifestVersionLegacy:
		if m.SignedPublicationID != "" {
			return fmt.Errorf("legacy manifest cannot include a signed publication identity")
		}
	case ManifestVersionSigned:
		if !validDigest(m.SignedPublicationID) || m.Sources == nil {
			return fmt.Errorf("signed manifest requires an exact publication identity")
		}
	default:
		return fmt.Errorf("unsupported receipt manifest version")
	}
	if !validDigest(m.PublicationEpoch) || m.Revision == "" || m.Compiler == "" || m.ArtifactCompiler == "" || (m.DefaultAction != "allow" && m.DefaultAction != "deny" && m.DefaultAction != "log") || !validDigest(m.Digest) || !validDigest(m.SnapshotDigest) || (m.Version == ManifestVersionLegacy && len(m.Sources) == 0) || m.ABI == 0 {
		return fmt.Errorf("no eligible desired manifest")
	}
	seen := map[string]bool{}
	for _, s := range m.Sources {
		if s.Namespace == "" || s.Name == "" || s.UID == "" || s.Generation <= 0 || seen[s.UID] {
			return fmt.Errorf("invalid accepted source identity")
		}
		seen[s.UID] = true
	}
	return nil
}

type Registration struct {
	BootEpoch string `json:"bootEpoch"` // new random value per daemon process
}

type Challenge struct {
	Nonce     string    `json:"nonce"`
	BootEpoch string    `json:"bootEpoch"`
	ExpiresAt time.Time `json:"expiresAt"`
	Manifest  Manifest  `json:"manifest"`
}

// Activation is captured from the active evaluator, not a downloaded/prepared
// candidate or a second read of the policy pathname.
type Activation struct {
	Digest           string    `json:"digest"`
	ABI              uint32    `json:"abi"`
	ArtifactCompiler string    `json:"artifactCompiler"`
	DefaultAction    string    `json:"defaultAction"`
	Posture          Posture   `json:"posture"`
	ActivatedAt      time.Time `json:"activatedAt"`
	// In signed mode this comes from the same successful commit that selected
	// this evaluator, never from a challenge or a later projection read.
	SignedPublicationID string `json:"signedPublicationID,omitempty"`
}

func (a Activation) matches(m Manifest) bool {
	return a.Digest == m.Digest && a.ABI == m.ABI && a.ArtifactCompiler == m.ArtifactCompiler &&
		a.DefaultAction == m.DefaultAction && a.Posture == m.Posture && a.SignedPublicationID == m.SignedPublicationID
}

type Receipt struct {
	Challenge  string    `json:"challenge"`
	BootEpoch  string    `json:"bootEpoch"`
	Sequence   uint64    `json:"sequence"`
	MeasuredAt time.Time `json:"measuredAt"`
	// Withdrawn revokes earlier evidence in this session without asserting an
	// active identity (e.g. the local enforcer is not ready). It shares the
	// same challenge, boot epoch, sequence and freshness fences as positives.
	Withdrawn bool       `json:"withdrawn,omitempty"`
	Manifest  Manifest   `json:"manifest"`
	Active    Activation `json:"active"`
}

type Result struct {
	Required  int
	Applied   int
	All       bool
	Oldest    time.Time
	ExpiresAt time.Time
}

// Package publication authenticates exact Kubernetes controller publications.
// It also provides a Linux checkpoint store; it does not provision trust or
// activate policy.
package publication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	Format            = 1
	Domain            = "warmor/controller-publication/ed25519/v1\x00"
	DataKey           = "signed-publication.json"
	MaxEnvelopeBytes  = 256 << 10
	MaxSnapshotBytes  = 256 << 10
	MaxProjectedBytes = 900 << 10
)

var (
	ErrInvalid   = errors.New("invalid controller publication")
	ErrTarget    = errors.New("controller publication target or era mismatch")
	ErrSignature = errors.New("controller publication signature verification failed")
	ErrContent   = errors.New("controller publication content mismatch")
	ErrReplay    = errors.New("controller publication below checkpoint or conflicts at the same sequence")
	// ErrIndeterminate is also used by platform-independent activation code.
	ErrIndeterminate = errors.New("controller publication checkpoint durability indeterminate; stop activation and reopen")
)

// Target is provisioned independently of the publication. Empty WatchNamespace
// means cluster-wide watch scope; it is an exact value, never a wildcard.
type Target struct {
	InstallationID string `json:"installationID"`
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	WatchNamespace string `json:"watchNamespace"`
}

type Source struct {
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}

// Posture is what the signer authorizes. Callers must independently check actual
// evaluator and kernel compatibility before committing the publication.
type Posture struct {
	Audit                bool `json:"audit"`
	Learning             bool `json:"learning"`
	LSMEnforcement       bool `json:"lsmEnforcement"`
	DefaultDenyRequested bool `json:"defaultDenyRequested"`
}

type Publication struct {
	Format           uint32   `json:"format"`
	Target           Target   `json:"target"`
	Era              string   `json:"era"`
	Sequence         uint64   `json:"sequence"`
	KeyID            string   `json:"keyID"`
	Epoch            string   `json:"epoch"`
	Revision         string   `json:"revision"`
	ArtifactDigest   string   `json:"artifactDigest"`
	SnapshotDigest   string   `json:"snapshotDigest"`
	Compiler         string   `json:"compiler"`
	ArtifactCompiler string   `json:"artifactCompiler"`
	ABI              uint32   `json:"abi"`
	DefaultAction    string   `json:"defaultAction"`
	Posture          Posture  `json:"posture"`
	Sources          []Source `json:"sources"`
}

type Envelope struct {
	Publication Publication `json:"publication"`
	Signature   []byte      `json:"signature"`
}

func token(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:/+-~", r))
	})
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validDigest(s string) bool {
	if len(s) != 2*sha256.Size || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (t Target) valid() bool {
	return token(t.InstallationID, 128) && token(t.Namespace, 63) && token(t.Name, 253) &&
		(t.WatchNamespace == "" || token(t.WatchNamespace, 63))
}

func (p Publication) validate() error {
	t := p.Target
	if p.Format != Format || p.Sequence == 0 || !t.valid() || !token(p.Era, 128) ||
		!token(p.KeyID, 128) || !validDigest(p.Epoch) || !token(p.Revision, 128) || !validDigest(p.ArtifactDigest) || !validDigest(p.SnapshotDigest) ||
		!token(p.Compiler, 256) || !token(p.ArtifactCompiler, 256) || p.ABI == 0 ||
		(p.DefaultAction != "allow" && p.DefaultAction != "deny" && p.DefaultAction != "log") || p.Sources == nil || len(p.Sources) > 2048 {
		return ErrInvalid
	}
	seenUID := make(map[string]bool, len(p.Sources))
	seenName := make(map[[2]string]bool, len(p.Sources))
	for _, s := range p.Sources {
		key := [2]string{s.Namespace, s.Name}
		if !token(s.Namespace, 63) || !token(s.Name, 253) || !token(s.UID, 128) || s.Generation <= 0 ||
			(t.WatchNamespace != "" && s.Namespace != t.WatchNamespace) || seenUID[s.UID] || seenName[key] {
			return fmt.Errorf("%w: accepted source identity", ErrInvalid)
		}
		seenUID[s.UID], seenName[key] = true, true
	}
	return nil
}

// The v1 signature covers Domain followed by the compact JSON of Publication
// in field order, with no omitted values. The source array order is signed.
func signatureInput(p Publication) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEnvelopeBytes {
		return nil, ErrInvalid
	}
	return append([]byte(Domain), raw...), nil
}

func (p Publication) checkArtifact(wasm []byte) error {
	if len(wasm) == 0 || len(wasm) > MaxProjectedBytes || digest(wasm) != p.ArtifactDigest {
		return ErrContent
	}
	return nil
}

func (p Publication) checkSnapshot(snapshot []byte) error {
	if len(snapshot) == 0 || len(snapshot) > MaxSnapshotBytes || digest(snapshot) != p.SnapshotDigest {
		return ErrContent
	}
	// The signed summary and the accepted-source journal must describe the
	// same inputs. Policy specs stay opaque to this wire package; the controller
	// still has to validate the full journal before using it to compile policy.
	var journal struct {
		Version        int      `json:"version"`
		WatchNamespace string   `json:"watchNamespace"`
		Sources        []Source `json:"sources"`
	}
	if err := json.Unmarshal(snapshot, &journal); err != nil || journal.Version != 1 ||
		journal.WatchNamespace != p.Target.WatchNamespace || !slices.Equal(journal.Sources, p.Sources) {
		return fmt.Errorf("%w: accepted source summary", ErrContent)
	}
	return nil
}

// Sign returns the sole supported v1 wire encoding. It checks that both digests
// describe the exact bytes the caller intends to publish. The caller must
// validate the source specs and runtime compatibility claims independently.
func Sign(key ed25519.PrivateKey, p Publication, wasm, snapshot []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrSignature
	}
	input, err := signatureInput(p)
	if err != nil {
		return nil, err
	}
	if err := p.checkArtifact(wasm); err != nil {
		return nil, err
	}
	if err := p.checkSnapshot(snapshot); err != nil {
		return nil, err
	}
	wire, err := json.Marshal(Envelope{Publication: p, Signature: ed25519.Sign(key, input)})
	if err != nil {
		return nil, err
	}
	if !withinBudget(len(wire), len(wasm), len(snapshot)) {
		return nil, ErrInvalid
	}
	return wire, nil
}

func withinBudget(wire, wasm, snapshot int) bool {
	return wire <= MaxEnvelopeBytes && wasm <= MaxProjectedBytes && snapshot <= MaxSnapshotBytes && wire+wasm+snapshot <= MaxProjectedBytes
}

// Checkpoint belongs to one configured target and era. An enrollment minimum
// has an empty ID; a committed checkpoint also binds the exact publication.
type Checkpoint struct {
	Target   Target
	Era      string
	Sequence uint64
	ID       string
}

// Trust is independently provisioned. Rotation and commit must be serialized by
// the caller; a successful Verify does not authorize an action after revocation.
type Trust struct {
	Target Target
	Era    string
	Keys   map[string]ed25519.PublicKey
}

type Verified struct {
	publication Publication
	id          string
	signer      [ed25519.PublicKeySize]byte
	wire        []byte
	wasm        []byte
	journal     []byte
}

func (v Verified) Publication() Publication {
	p := v.publication
	p.Sources = slices.Clone(p.Sources)
	return p
}

// Artifact returns a copy of the exact verified bytes for evaluator preparation.
func (v Verified) Artifact() []byte {
	return bytes.Clone(v.wasm)
}

// Envelope returns a copy of the exact signed wire encoding.
func (v Verified) Envelope() []byte { return bytes.Clone(v.wire) }

// Journal returns the exact accepted-source bytes, if verified by Verify.
func (v Verified) Journal() []byte { return bytes.Clone(v.journal) }

// Checkpoint returns a candidate for persistence only as part of a successful
// activation commit. Verify itself does not update durable or active state.
func (v Verified) Checkpoint() Checkpoint {
	p := v.publication
	return Checkpoint{Target: p.Target, Era: p.Era, Sequence: p.Sequence, ID: v.id}
}

// Verify authenticates supplied bytes against a locally configured target, era,
// key set and mandatory nonzero sequence floor. Inputs must remain immutable
// during verification. The result owns the exact envelope, artifact and journal.
func Verify(wire, wasm, snapshot []byte, trust Trust, floor Checkpoint) (Verified, error) {
	if !withinBudget(len(wire), len(wasm), len(snapshot)) {
		return Verified{}, ErrInvalid
	}
	verified, err := VerifyArtifact(wire, wasm, trust, floor)
	if err != nil {
		return Verified{}, err
	}
	if err := verified.publication.checkSnapshot(snapshot); err != nil {
		return Verified{}, err
	}
	verified.journal = bytes.Clone(snapshot)
	return verified, nil
}

// VerifyArtifact checks the projection consumed by a node. The accepted-source
// journal is not projected to nodes; only controllers use Verify to authenticate
// the journal before reusing it. A node still verifies its signed digest and
// source summary as part of the envelope identity.
func VerifyArtifact(wire, wasm []byte, trust Trust, floor Checkpoint) (Verified, error) {
	if !withinBudget(len(wire), len(wasm), 0) {
		return Verified{}, ErrInvalid
	}
	var e Envelope
	if err := json.Unmarshal(wire, &e); err != nil {
		return Verified{}, ErrInvalid
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, wire) {
		return Verified{}, ErrInvalid // also rejects duplicate, missing and unknown fields
	}
	p := e.Publication
	input, err := signatureInput(p)
	if err != nil {
		return Verified{}, err
	}
	if p.Target != trust.Target || p.Era != trust.Era || floor.Target != trust.Target || floor.Era != trust.Era {
		return Verified{}, ErrTarget
	}
	key := trust.Keys[p.KeyID]
	if len(key) != ed25519.PublicKeySize || len(e.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, input, e.Signature) {
		return Verified{}, ErrSignature
	}
	if err := p.checkArtifact(wasm); err != nil {
		return Verified{}, err
	}
	id := digest(wire)
	if floor.Sequence == 0 || (floor.ID != "" && !validDigest(floor.ID)) || p.Sequence < floor.Sequence ||
		(p.Sequence == floor.Sequence && floor.ID != "" && id != floor.ID) {
		return Verified{}, ErrReplay
	}
	return Verified{publication: p, id: id, signer: [ed25519.PublicKeySize]byte(key), wire: bytes.Clone(wire), wasm: bytes.Clone(wasm)}, nil
}

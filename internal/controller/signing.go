package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/policybuild"
	"github.com/yasindce1998/warmor/internal/wasm"
)

var signedReceiptPosture = nodereceipt.Posture{Audit: true}

// PublicationLedger is the controller's independently provisioned checkpoint
// store, never a daemon checkpoint or a volume restored with Kubernetes.
type PublicationLedger interface {
	InstallTrust(publication.TrustRevision) (publication.Checkpoint, error)
	Reserve(publication.Verified, publication.TrustRevision) error
}

type publicationSigner struct {
	keyID string
	key   ed25519.PrivateKey
	trust publication.TrustRevision
	check publication.Trust
	store PublicationLedger
}

// EnableSigning configures one writer, before Run or receipt serving. Trust
// and signer rotation require replacing that writer with no overlap.
func (c *Controller) EnableSigning(keyID string, key ed25519.PrivateKey, trust publication.TrustRevision, store PublicationLedger) error {
	if c.signing != nil || c.receipts != nil || store == nil {
		return errors.New("configure one publication signer before enabling receipts")
	}
	check := trust.VerificationTrust()
	if check.Target.Namespace != c.opts.ConfigMapNamespace || check.Target.Name != c.opts.ConfigMapName || check.Target.WatchNamespace != c.opts.Namespace {
		return publication.ErrTarget
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) || !bytes.Equal(key[ed25519.SeedSize:], check.Keys[keyID]) {
		return errors.New("publication signing key does not match the configured trust set")
	}
	if _, err := store.InstallTrust(trust); err != nil {
		return err
	}
	c.signing = &publicationSigner{keyID: keyID, key: slices.Clone(key), trust: trust, check: check, store: store}
	return nil
}

func (c *Controller) authenticatedPublication(cm *ConfigMap) (publication.Publication, error) {
	if c.signing == nil {
		if c.opts.PublicationFence.required() {
			return publication.Publication{}, errors.New("a publication writer fence requires signed publication")
		}
		if cm != nil {
			if _, signed := cm.Data[publication.DataKey]; signed {
				return publication.Publication{}, errors.New("unsigned controller refuses a signed ConfigMap")
			}
		}
		return publication.Publication{}, nil
	}
	if cm == nil {
		floor, err := c.signing.store.InstallTrust(c.signing.trust)
		if err == nil && floor.ID != "" {
			err = errors.New("missing reserved signed publication; operator recovery required")
		}
		return publication.Publication{}, err
	}
	v, err := c.verifySignedPublication(cm)
	return v.Publication(), err
}

func (c *Controller) verifySignedPublication(cm *ConfigMap) (publication.Verified, error) {
	s := c.signing
	floor, err := s.store.InstallTrust(s.trust)
	if err != nil {
		return publication.Verified{}, err
	}
	v, err := publication.Verify([]byte(cm.Data[publication.DataKey]), cm.BinaryData[PolicyDataKey], []byte(cm.Data[SnapshotDataKey]), s.check, floor)
	if err != nil {
		return publication.Verified{}, err
	}
	if v.Checkpoint() != floor || v.Publication().Posture != publication.Posture(signedReceiptPosture) {
		return publication.Verified{}, errors.New("ConfigMap does not match the reserved signed audit publication")
	}
	return v, nil
}

func (c *Controller) signConfigMap(ctx context.Context, existing, desired *ConfigMap) (publication.Verified, error) {
	s := c.signing
	previous, err := c.authenticatedPublication(existing)
	if err != nil {
		return publication.Verified{}, err
	}
	wasmBytes, snapshot := desired.BinaryData[PolicyDataKey], []byte(desired.Data[SnapshotDataKey])
	metadata, err := policybuild.Read(wasmBytes)
	if err != nil || metadata == nil || metadata.Compiler != compiler.Identity || (c.publicationDefaultAction != "" && metadata.DefaultAction != c.publicationDefaultAction) {
		return publication.Verified{}, errors.New("signed publication requires current artifact build metadata")
	}
	var accepted sourceSnapshot
	if err := json.Unmarshal(snapshot, &accepted); err != nil {
		return publication.Verified{}, err
	}
	p := publication.Publication{
		Format: publication.Format, Target: s.check.Target, Era: s.check.Era,
		KeyID: s.keyID, Compiler: compilerIdentity, ArtifactCompiler: metadata.Compiler,
		Revision: desired.Metadata.Annotations[AnnotationPolicySHA], ArtifactDigest: digest(wasmBytes), SnapshotDigest: digest(snapshot),
		DefaultAction: metadata.DefaultAction, Posture: publication.Posture(signedReceiptPosture), Sources: make([]publication.Source, 0, len(accepted.Sources)),
	}
	for _, source := range accepted.Sources {
		p.Sources = append(p.Sources, publication.Source{Namespace: source.Namespace, Name: source.Name, UID: source.UID, Generation: source.Generation})
	}
	if existing != nil && previous.KeyID == p.KeyID && previous.Compiler == p.Compiler && previous.Revision == p.Revision &&
		previous.ArtifactDigest == p.ArtifactDigest && previous.SnapshotDigest == p.SnapshotDigest &&
		(c.publicationABI == 0 || c.publicationABI == previous.ABI) {
		desired.Data[publication.DataKey] = existing.Data[publication.DataKey]
		return publication.Verified{}, nil
	}
	// Inspect the actual candidate, including the baked default (no parsed CR
	// declares its ABI). This is a compatibility check, not runtime isolation.
	if len(wasmBytes) > publication.MaxProjectedBytes {
		return publication.Verified{}, publication.ErrContent
	}
	rt, err := wasm.NewRuntime(ctx)
	if err != nil {
		return publication.Verified{}, err
	}
	defer rt.Close(context.Background())
	if err := rt.LoadPolicyBytes(ctx, wasmBytes); err != nil {
		return publication.Verified{}, err
	}
	pool, err := wasm.NewPool(ctx, rt, 1)
	if err != nil {
		return publication.Verified{}, err
	}
	defer pool.Close(context.Background())
	p.ABI = pool.Metadata().ABIVersion
	if (c.publicationABI != 0 && p.ABI != c.publicationABI) || pool.Metadata().MatchArtifact(p.ArtifactDigest, p.ABI, p.ArtifactCompiler, p.DefaultAction) != nil {
		return publication.Verified{}, errors.New("candidate does not match its expected build metadata and ABI")
	}
	floor, err := s.store.InstallTrust(s.trust)
	if err != nil {
		return publication.Verified{}, err
	}
	p.Sequence = floor.Sequence // fresh enrollment uses its independently supplied minimum
	if floor.ID != "" {
		if floor.Sequence == math.MaxUint64 {
			return publication.Verified{}, errors.New("publication sequence exhausted; operator recovery required")
		}
		p.Sequence++
	}
	p.Epoch, err = nodereceipt.RandomEpoch()
	if err != nil {
		return publication.Verified{}, err
	}
	wire, err := publication.Sign(s.key, p, wasmBytes, snapshot)
	if err != nil {
		return publication.Verified{}, err
	}
	v, err := publication.Verify(wire, wasmBytes, snapshot, s.check, floor)
	if err != nil {
		return publication.Verified{}, err
	}
	desired.Data[publication.DataKey] = string(wire)
	return v, nil
}

// Reserve before sending the API request so a restored ConfigMap or an
// ambiguous API response cannot cause the same sequence to be re-signed. If
// the ConfigMap does not contain this exact reservation on the next read,
// further publishing stops; the controller cannot determine what nodes saw.
func (c *Controller) reserveSignedPublication(v publication.Verified) error {
	if v.Checkpoint().ID == "" {
		return nil
	}
	return c.signing.store.Reserve(v, c.signing.trust)
}

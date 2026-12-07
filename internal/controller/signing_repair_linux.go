package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/kube"
)

// PublicationRepair names one independently approved reservation and the
// exact object state the operator inspected. Create requires explicit absence.
type PublicationRepair struct {
	ID              string
	UID             string
	ResourceVersion string
	Create          bool
}

func (r PublicationRepair) Validate() error {
	if len(r.ID) != 64 || strings.ContainsFunc(r.ID, func(c rune) bool { return !strings.ContainsRune("0123456789abcdef", c) }) {
		return errors.New("repair requires the full lowercase SHA-256 reservation ID")
	}
	if (r.Create && (r.UID != "" || r.ResourceVersion != "")) || (!r.Create && (r.UID == "" || r.ResourceVersion == "")) {
		return errors.New("repair requires expected ConfigMap UID and resourceVersion, or explicit create-if-absent")
	}
	return nil
}

// RepairSignedPublication restores only the exact reserved ConfigMap payload.
// The caller must stop the writer and hold the opened ledger through readback.
// It does not compile, sign, change the publication floor, or serve receipts.
func (c *Controller) RepairSignedPublication(ctx context.Context, store *publication.CheckpointStore, trust publication.TrustRevision, repair PublicationRepair, legacyJournal []byte) (publication.Checkpoint, error) {
	if err := repair.Validate(); err != nil {
		return publication.Checkpoint{}, err
	}
	if c.signing != nil || c.receipts != nil {
		return publication.Checkpoint{}, errors.New("repair cannot run with signing or receipts enabled")
	}
	if c.opts.PublicationFence.required() && (repair.Create || repair.UID != c.opts.PublicationFence.UID) {
		return publication.Checkpoint{}, ErrPublicationFence
	}
	target := trust.VerificationTrust().Target
	if target.Namespace != c.opts.ConfigMapNamespace || target.Name != c.opts.ConfigMapName || target.WatchNamespace != c.opts.Namespace {
		return publication.Checkpoint{}, publication.ErrTarget
	}
	v, err := store.RecoverReservation(trust, legacyJournal)
	if err != nil {
		return publication.Checkpoint{}, err
	}
	floor, p := v.Checkpoint(), v.Publication()
	if floor.ID != repair.ID || p.Posture != publication.Posture(signedReceiptPosture) {
		return publication.Checkpoint{}, errors.New("ledger does not match the approved signed audit reservation")
	}
	existing, err := c.readConfigMap(ctx)
	if err != nil {
		return publication.Checkpoint{}, err
	}
	if (repair.Create && existing != nil) || (!repair.Create && (existing == nil || existing.Metadata.UID != repair.UID || existing.Metadata.ResourceVersion != repair.ResourceVersion)) {
		return publication.Checkpoint{}, errors.New("repair precondition failed; inspect the ConfigMap before authorizing a new repair")
	}

	sources := make([]string, 0, len(p.Sources))
	for _, source := range p.Sources {
		sources = append(sources, source.Namespace+"/"+source.Name)
	}
	sourceNames := "cluster-default"
	if len(sources) != 0 {
		sourceNames = strings.Join(sources, ",")
	}
	annotations := map[string]string{
		AnnotationPolicySHA: p.Revision, AnnotationCompiler: p.Compiler,
		AnnotationArtifactSHA: p.ArtifactDigest, AnnotationSnapshotSHA: p.SnapshotDigest,
		AnnotationSources: sourceNames,
	}
	desired := ConfigMap{
		Metadata:   ObjectMeta{Name: target.Name, Namespace: target.Namespace, Labels: map[string]string{"app.kubernetes.io/managed-by": "warmor-controller"}},
		Data:       map[string]string{publication.DataKey: string(v.Envelope()), SnapshotDataKey: string(v.Journal())},
		BinaryData: map[string][]byte{PolicyDataKey: v.Artifact()},
	}
	matches := func(cm *ConfigMap) bool {
		if cm == nil || cm.Metadata.Name != target.Name || cm.Metadata.Namespace != target.Namespace || cm.Metadata.UID == "" ||
			(!repair.Create && cm.Metadata.UID != repair.UID) || !maps.Equal(cm.Data, desired.Data) ||
			!maps.EqualFunc(cm.BinaryData, desired.BinaryData, bytes.Equal) {
			return false
		}
		for key, value := range annotations {
			if cm.Metadata.Annotations[key] != value {
				return false
			}
		}
		return true
	}
	if matches(existing) {
		return floor, nil
	}
	if existing != nil {
		if existing.Immutable != nil && *existing.Immutable {
			return publication.Checkpoint{}, errors.New("managed ConfigMap is immutable; cannot repair")
		}
		desired.Metadata = existing.Metadata // retain UID, resourceVersion and unowned metadata
	}
	if desired.Metadata.Annotations == nil {
		desired.Metadata.Annotations = make(map[string]string)
	}
	maps.Copy(desired.Metadata.Annotations, annotations)
	if repair.Create {
		err = c.kube.Create(ctx, configMapsPath(target.Namespace), &desired, nil)
	} else {
		err = c.kube.Update(ctx, configMapPath(target.Namespace, target.Name), &desired, nil)
	}
	var status *kube.StatusError
	if errors.As(err, &status) && status.Code >= 400 && status.Code < 500 && status.Code != http.StatusRequestTimeout {
		return publication.Checkpoint{}, fmt.Errorf("repair write rejected; inspect the ConfigMap before retrying: %w", err)
	}
	// Read only after the one write, including after an ambiguous reply. Never
	// use the returned object to retry the write with a different precondition.
	actual, readErr := c.readConfigMap(ctx)
	if readErr != nil || !matches(actual) {
		return publication.Checkpoint{}, errors.Join(errors.New("repair could not confirm the exact reservation; inspect the ConfigMap"), err, readErr)
	}
	return floor, nil
}

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"os"

	"github.com/yasindce1998/warmor/internal/controller"
	"github.com/yasindce1998/warmor/internal/crypto"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
)

func configureSigning(ctl *controller.Controller, opts controller.Options) (func(), error) {
	target := publicationTarget(opts)
	trust, err := publication.LoadTrustRevision(*signingTrust, target)
	if err != nil {
		return nil, err
	}
	if *signingEnroll != 0 {
		store, err := publication.EnrollCheckpointStore(*signingState, trust, *signingEnroll)
		if err != nil {
			return nil, err
		}
		return func() {}, store.Close()
	}
	keyFile, err := os.Open(*signingKey)
	if err != nil {
		return nil, err
	}
	defer keyFile.Close()
	info, err := keyFile.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o007 != 0 {
		return nil, errors.New("publication key must be a regular file without world access")
	}
	const maxKeyBytes = 4096
	raw, err := io.ReadAll(io.LimitReader(keyFile, maxKeyBytes+1))
	if err != nil || len(raw) > maxKeyBytes {
		return nil, errors.New("could not read bounded publication key")
	}
	defer clear(raw)
	key, err := crypto.LoadSigningKeyFromPEM(raw)
	if err != nil {
		return nil, errors.New("publication signing key is not Ed25519 PKCS#8 PEM")
	}
	defer clear(key.Private)
	store, err := publication.OpenCheckpointStore(*signingState, target)
	if err != nil {
		return nil, err
	}
	if err := ctl.EnableSigning(*signingKeyID, key.Private, trust, store); err != nil {
		_ = store.Close()
		return nil, err
	}
	return func() { _ = store.Close() }, nil
}

func publicationTarget(opts controller.Options) publication.Target {
	return publication.Target{InstallationID: *signingInstallation, Namespace: opts.ConfigMapNamespace, Name: opts.ConfigMapName, WatchNamespace: opts.Namespace}
}

func repairPublication(ctx context.Context, ctl *controller.Controller, opts controller.Options) error {
	repair := controller.PublicationRepair{ID: *repairID, UID: *repairUID, ResourceVersion: *repairRV, Create: *repairCreate}
	if err := repair.Validate(); err != nil {
		return err
	}
	target := publicationTarget(opts)
	trust, err := publication.LoadTrustRevision(*signingTrust, target)
	if err != nil {
		return err
	}
	store, err := publication.OpenCheckpointStore(*signingState, target)
	if err != nil {
		return err
	}
	defer store.Close()
	var journal []byte
	if *repairJournal != "" {
		journal, err = publication.ReadSavedJournal(*repairJournal)
		if err != nil {
			return err
		}
	}
	floor, err := ctl.RepairSignedPublication(ctx, store, trust, repair, journal)
	if err != nil {
		return err
	}
	log.Printf("Verified repaired publication %s at sequence %d", floor.ID, floor.Sequence)
	return nil
}

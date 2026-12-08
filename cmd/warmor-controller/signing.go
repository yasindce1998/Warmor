package main

import (
	"errors"
	"flag"

	"github.com/yasindce1998/warmor/internal/controller"
)

var (
	signingInstallation = flag.String("publication-installation", "", "Independently assigned signed-publication installation ID")
	signingTrust        = flag.String("publication-trust", "", "Operator-provisioned controller publication trust JSON")
	signingState        = flag.String("publication-ledger", "", "Private controller reservation directory outside the Kubernetes datastore restore domain")
	signingKeyID        = flag.String("publication-key-id", "", "Signer ID in the independently provisioned trust revision")
	signingKey          = flag.String("publication-private-key", "", "Read-only Ed25519 PKCS#8 PEM file available only to the controller")
	signingEnroll       = flag.Uint64("publication-enroll", 0, "Explicitly initialize a fresh publication ledger at this operator-established minimum sequence and exit")
	repairID            = flag.String("publication-repair", "", "Restore this exact reserved publication ID with the writer stopped and exit")
	repairUID           = flag.String("publication-repair-uid", "", "Expected UID of the managed ConfigMap to repair")
	repairRV            = flag.String("publication-repair-resource-version", "", "Expected resourceVersion of the managed ConfigMap to repair")
	repairCreate        = flag.Bool("publication-repair-create", false, "Explicitly authorize repair by creating the ConfigMap only if absent")
	repairJournal       = flag.String("publication-repair-journal", "", "Independently saved exact journal file (legacy reservations only)")
	publicationWriter   = flag.String("publication-writer", "", "Unique operator-approved writer identity on a fenced signed ConfigMap")
	publicationUID      = flag.String("publication-configmap-uid", "", "Independently approved UID of the fenced signed ConfigMap")
)

func configuredPublicationFence() controller.PublicationFence {
	return controller.PublicationFence{Writer: *publicationWriter, UID: *publicationUID}
}

func signingConfigured() bool {
	return *signingInstallation != "" || *signingTrust != "" || *signingState != "" || *signingKey != "" || *signingKeyID != "" || *signingEnroll != 0 || *repairID != "" || *publicationWriter != "" || *publicationUID != ""
}

func validateSigningFlags() error {
	if err := configuredPublicationFence().Validate(); err != nil {
		return err
	}
	if *publicationWriter != "" && (*signingEnroll != 0 || *repairCreate) {
		return errors.New("writer fence applies only to an existing signed ConfigMap")
	}
	if *repairID == "" && (*repairUID != "" || *repairRV != "" || *repairCreate || *repairJournal != "") {
		return errors.New("repair options require --publication-repair")
	}
	if !signingConfigured() {
		return nil
	}
	if *signingInstallation == "" || *signingTrust == "" || *signingState == "" {
		return errors.New("signed publication requires installation identity, independent trust and a reservation ledger")
	}
	if *repairID != "" {
		if *signingEnroll != 0 || *signingKey != "" || *signingKeyID != "" || *receiptsEnabled {
			return errors.New("ledger repair cannot enroll, sign, or serve receipts")
		}
	} else if *signingEnroll != 0 {
		if *signingKey != "" || *signingKeyID != "" || *receiptsEnabled {
			return errors.New("ledger enrollment does not use a signing key or serve receipts")
		}
	} else if *signingKey == "" || *signingKeyID == "" {
		return errors.New("signed publication requires a signing key file and key ID")
	}
	return nil
}

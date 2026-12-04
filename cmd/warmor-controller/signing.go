package main

import (
	"errors"
	"flag"
)

var (
	signingInstallation = flag.String("publication-installation", "", "Independently assigned signed-publication installation ID")
	signingTrust        = flag.String("publication-trust", "", "Operator-provisioned controller publication trust JSON")
	signingState        = flag.String("publication-ledger", "", "Private controller reservation directory outside the Kubernetes datastore restore domain")
	signingKeyID        = flag.String("publication-key-id", "", "Signer ID in the independently provisioned trust revision")
	signingKey          = flag.String("publication-private-key", "", "Read-only Ed25519 PKCS#8 PEM file available only to the controller")
	signingEnroll       = flag.Uint64("publication-enroll", 0, "Explicitly initialize a fresh publication ledger at this operator-established minimum sequence and exit")
)

func signingConfigured() bool {
	return *signingInstallation != "" || *signingTrust != "" || *signingState != "" || *signingKey != "" || *signingKeyID != "" || *signingEnroll != 0
}

func validateSigningFlags() error {
	if !signingConfigured() {
		return nil
	}
	if *signingInstallation == "" || *signingTrust == "" || *signingState == "" {
		return errors.New("signed publication requires installation identity, independent trust and a reservation ledger")
	}
	if *signingEnroll != 0 {
		if *signingKey != "" || *signingKeyID != "" || *receiptsEnabled {
			return errors.New("ledger enrollment does not use a signing key or serve receipts")
		}
	} else if *signingKey == "" || *signingKeyID == "" {
		return errors.New("signed publication requires a signing key file and key ID")
	}
	return nil
}

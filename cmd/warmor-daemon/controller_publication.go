package main

import (
	"errors"
	"flag"
)

var (
	controllerProjection = flag.String("controller-publication-dir", "", "Require a signed controller publication from this Kubernetes volume (Linux audit mode only)")
	controllerTrustPath  = flag.String("controller-publication-trust", "", "Independent administrator-managed controller publication trust JSON")
	controllerStateDir   = flag.String("controller-publication-state", "", "Private node-local checkpoint directory outside the controller restore domain")
	controllerInstallID  = flag.String("controller-publication-installation", "", "Expected installation ID, independently provisioned")
	controllerNamespace  = flag.String("controller-publication-namespace", "", "Expected publication namespace")
	controllerName       = flag.String("controller-publication-name", "", "Expected publication ConfigMap name")
	controllerWatchScope = flag.String("controller-publication-watch-namespace", "", "Expected watch namespace (empty means cluster-wide)")
	controllerEnroll     = flag.Uint64("controller-publication-enroll", 0, "Explicitly enroll a fresh checkpoint at this independently established minimum sequence, then exit")
)

func controllerPublicationConfigured() bool {
	return *controllerProjection != "" || *controllerTrustPath != "" || *controllerStateDir != "" ||
		*controllerInstallID != "" || *controllerNamespace != "" || *controllerName != "" || *controllerWatchScope != "" || *controllerEnroll != 0
}

func validateControllerPublicationFlags() error {
	if !controllerPublicationConfigured() {
		return nil
	}
	if *controllerTrustPath == "" || *controllerStateDir == "" || *controllerInstallID == "" || *controllerNamespace == "" || *controllerName == "" {
		return errors.New("signed controller publication requires independent trust, state directory and exact installation/namespace/name")
	}
	if *controllerEnroll != 0 {
		if *controllerProjection != "" {
			return errors.New("explicit enrollment does not read a controller projection")
		}
	} else if *controllerProjection == "" || !*auditMode {
		return errors.New("signed controller activation requires a projection and --audit")
	}
	if *serverURL != "" || *signedAssignments || *policyFallback != "" || *verifyKey != "" ||
		*atomicGenerations || *supervisedPolicyHost || *defaultDeny || *receiptManifest != "" {
		return errors.New("signed controller mode cannot use fleet, fallback, detached signatures, atomic generation, supervised Host, default deny, or a separate receipt manifest")
	}
	var policyOverridden bool
	flag.Visit(func(f *flag.Flag) { policyOverridden = policyOverridden || f.Name == "policy" })
	if policyOverridden {
		return errors.New("signed controller mode cannot use --policy")
	}
	return nil
}

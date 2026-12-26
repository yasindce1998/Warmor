package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
)

var (
	receiptURL      = flag.String("receipt-controller", "", "Opt-in authenticated node receipts: HTTPS controller origin (disabled by default)")
	receiptToken    = flag.String("receipt-token-file", "", "Projected pod-bound token with controller receipt audience; never use node labels or a shared static token")
	receiptCA       = flag.String("receipt-ca", "", "Trusted CA PEM for the HTTPS receipt controller (required when enabled)")
	receiptManifest = flag.String("receipt-manifest", "", "Mounted activation-manifest.json from the effective policy ConfigMap")
)

func newNodeReceiptClient(enf *enforcer.Enforcer, manager *controllerPublicationManager) (*nodereceipt.Client, error) {
	if err := validateNodeReceiptMode(); err != nil {
		return nil, err
	}
	if *receiptURL == "" {
		return nil, nil
	}
	if *receiptCA == "" {
		return nil, fmt.Errorf("--receipt-ca is required: explicit controller trust must be provisioned")
	}
	b, err := os.ReadFile(*receiptCA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("invalid receipt controller CA")
	}
	cfg := nodereceipt.ClientConfig{URL: *receiptURL, TokenPath: *receiptToken, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	if manager != nil {
		cfg.SignedActivation = manager.receipt(enf)
	} else {
		cfg.ManifestPath, cfg.Active = *receiptManifest, enf.ActiveReceipt
	}
	return nodereceipt.NewClient(cfg)
}

// Run before opening trust stores, TLS clients/listeners, or capture. Controller
// ConfigMap intent and fleet assignment intent are separate protocols; neither
// signed nor legacy fleet downloads are controller-generation evidence.
func validateNodeReceiptMode() error {
	if *receiptURL != "" && (*signedAssignments || *serverURL != "") {
		return fmt.Errorf("controller node receipts cannot be combined with --server or --signed-assignments")
	}
	return nil
}

func runNodeReceipts(ctx context.Context, client *nodereceipt.Client) {
	for {
		if err := client.Report(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Node activation receipt withheld: %v", err)
		}
		timer := time.NewTimer(client.NextReportDelay())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/yasindce1998/warmor/internal/admission"
)

var (
	webhookEnabled = flag.Bool("webhook", false, "Serve the WarmorPolicy validating admission webhook (requires --webhook-tls-cert and --webhook-tls-key)")
	webhookAddress = flag.String("webhook-address", ":9443", "HTTPS listen address for the WarmorPolicy admission webhook")
	webhookCert    = flag.String("webhook-tls-cert", "", "Provisioned admission webhook server certificate PEM")
	webhookKey     = flag.String("webhook-tls-key", "", "Provisioned admission webhook server key PEM")
)

func startWebhook(stop context.CancelFunc) (*http.Server, error) {
	if !*webhookEnabled {
		return nil, nil
	}
	if *webhookCert == "" || *webhookKey == "" {
		return nil, fmt.Errorf("admission webhook requires provisioned TLS certificate and key")
	}
	if *receiptsEnabled && *webhookAddress == *receiptsAddress {
		return nil, fmt.Errorf("admission webhook and node receipts cannot share listen address %s", *webhookAddress)
	}
	cert, err := tls.LoadX509KeyPair(*webhookCert, *webhookKey)
	if err != nil {
		return nil, err
	}
	listener, err := tls.Listen("tcp", *webhookAddress, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(admission.RoutePath, admission.Handler())
	mux.Handle(admission.ClusterRoutePath, admission.ClusterHandler())
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("admission webhook listener failed: %v", err)
			stop()
		}
	}()
	log.Printf("admission webhook listening on %s%s", *webhookAddress, admission.RoutePath)
	return server, nil
}

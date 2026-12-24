package main

import "testing"

func TestWebhookDisabledUnlessExplicitAndProvisioned(t *testing.T) {
	oldEnabled, oldAddress, oldCert, oldKey := *webhookEnabled, *webhookAddress, *webhookCert, *webhookKey
	oldReceiptsEnabled, oldReceiptsAddress := *receiptsEnabled, *receiptsAddress
	t.Cleanup(func() {
		*webhookEnabled, *webhookAddress, *webhookCert, *webhookKey = oldEnabled, oldAddress, oldCert, oldKey
		*receiptsEnabled, *receiptsAddress = oldReceiptsEnabled, oldReceiptsAddress
	})

	*webhookEnabled = false
	if server, err := startWebhook(func() {}); server != nil || err != nil {
		t.Fatalf("disabled webhook started: %v %v", server, err)
	}

	*webhookEnabled = true
	*webhookCert, *webhookKey = "", ""
	if server, err := startWebhook(func() {}); server != nil || err == nil {
		t.Fatal("webhook enabled without provisioned TLS")
	}

	*receiptsEnabled = true
	*webhookAddress, *receiptsAddress = ":9443", ":9443"
	*webhookCert, *webhookKey = "unused.crt", "unused.key"
	if server, err := startWebhook(func() {}); server != nil || err == nil {
		t.Fatal("webhook accepted a listen-address conflict with receipts")
	}
}

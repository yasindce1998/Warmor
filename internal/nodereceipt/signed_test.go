package nodereceipt_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/nodereceipt/receipttest"
)

func TestSignedReceiptRejectsSameArtifactFromDifferentPublication(t *testing.T) {
	f := setup(t)
	f.m.Version = nodereceipt.ManifestVersionSigned
	f.m.SignedPublicationID = nodereceipt.Digest([]byte("new publication"))
	claim := f.register(t, strings.Repeat("a", 64))
	claim.Active.SignedPublicationID = nodereceipt.Digest([]byte("old publication"))
	if code := f.post(t, "/v1/node-receipts", "bound-token-a", claim, nil); code != 409 {
		t.Fatalf("server accepted old publication with identical WASM: HTTP %d", code)
	}
	f.all(t, false)

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("bound-token-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	committed := f.m
	committed.SignedPublicationID = claim.Active.SignedPublicationID
	active := claim.Active
	active.ActivatedAt = time.Now().Add(-time.Second)
	client, err := nodereceipt.NewClient(nodereceipt.ClientConfig{
		URL: f.http.URL, TokenPath: token, TLS: receipttest.Trust(f.http),
		SignedActivation: func() (nodereceipt.Manifest, nodereceipt.Activation, error) { return committed, active, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Report(context.Background()); err == nil {
		t.Fatal("client acknowledged the challenge instead of its committed manifest")
	}
	f.all(t, false)
	committed = f.m
	if err := client.Report(context.Background()); err == nil {
		t.Fatal("client acknowledged an evaluator without the committed publication ID")
	}
	f.all(t, false)
	active.SignedPublicationID = committed.SignedPublicationID
	if err := client.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.all(t, true)
}

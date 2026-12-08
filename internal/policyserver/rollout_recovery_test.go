package policyserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/pkg/controlplane"
)

// Exercises the legacy recovery runbook through authenticated HTTP, the durable
// store and stock clients. The activation callbacks stand in for real daemons.
func TestRestoreActiveRolloutAndAcknowledgeManualAbort(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	const (
		policyID  = "p"
		rollout   = "canary"
		baseline  = "known-good module"
		candidate = "candidate module"
	)
	path := filepath.Join(dir, "state.json")
	store := openTestStore(t, path, StoreOptions{})
	if err := store.CreatePolicy(&Policy{ID: policyID}, writeWASM(t, dir, "base.wasm", baseline)); err != nil {
		t.Fatal(err)
	}
	if err := store.StagePolicy(policyID, writeWASM(t, dir, "candidate.wasm", candidate)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRolloutManager(store).CreateRollout(RolloutConfig{ID: rollout, PolicyID: policyID, Percentage: 50}); err != nil {
		t.Fatal(err)
	}
	start := func(store *Store) *httptest.Server {
		t.Helper()
		ts := httptest.NewTLSServer(NewServer(ServerConfig{Store: store, JWTSecret: testJWTSecret}).Handler())
		t.Cleanup(ts.Close)
		return ts
	}
	server := start(store)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate()) // httptest servers use the same test certificate.
	admin := issueToken(t, testJWTSecret, "admin", time.Minute)
	request := func(method, route string, code int, out any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+route, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != code {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: status %d, want %d: %s", method, route, resp.StatusCode, code, body)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	canaryID, baselineID := splitAgents(t, rollout, 50)
	loaded := make(map[string]string)
	agents := make(map[string]*Client)
	for _, id := range []string{canaryID, baselineID} {
		token, err := newJWTIssuerFromSecret(testJWTSecret).Issue(id, "agent", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		c := NewClient(ClientConfig{
			AgentID: id, ServerURL: server.URL, Token: token, TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			OnUpdate: func(_ *PolicyAssignment, data []byte) error { loaded[id] = string(data); return nil },
		})
		t.Cleanup(c.httpClient.CloseIdleConnections)
		if err := c.Register(ctx); err != nil {
			t.Fatal(err)
		}
		agents[id] = c
	}
	pollAndReport := func() {
		t.Helper()
		for id, agent := range agents {
			if err := agent.Poll(ctx); err != nil {
				t.Fatalf("poll %s: %v", id, err)
			}
			if err := agent.SendHeartbeat(ctx); err != nil {
				t.Fatalf("heartbeat %s: %v", id, err)
			}
		}
	}
	checkAcknowledgements := func(canaryVersion int64, canaryBytes string, after time.Time) {
		t.Helper()
		var reported []Agent
		request(http.MethodGet, controlplane.RouteAdminAgents, http.StatusOK, &reported)
		if len(reported) != len(agents) {
			t.Fatalf("unexpected agent list: %+v", reported)
		}
		seen := make(map[string]bool)
		for _, agent := range reported {
			version, module := int64(1), baseline
			if agent.ID == canaryID {
				version, module = canaryVersion, canaryBytes
			}
			if agents[agent.ID] == nil || seen[agent.ID] || !agent.LastHeartbeat.After(after) || agent.ActivationError != "" ||
				agent.PolicyID != policyID || agent.PolicyVersion != version || agent.PolicyHash != fmt.Sprintf("%x", sha256.Sum256([]byte(module))) || loaded[agent.ID] != module {
				t.Fatalf("unexpected acknowledgement for %s, want %s v%d with a heartbeat after %v: %+v", agent.ID, policyID, version, after, agent)
			}
			seen[agent.ID] = true
		}
	}
	pollAndReport()
	checkAcknowledgements(2, candidate, time.Time{})
	server.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	restoreDir := t.TempDir()
	preparePrivateSnapshotDir(t, restoreDir)
	restoredPath := filepath.Join(restoreDir, "state.json")
	if err := os.WriteFile(restoredPath, backup, 0600); err != nil {
		t.Fatal(err)
	}
	server = start(openTestStore(t, restoredPath, StoreOptions{}))
	for _, agent := range agents {
		agent.baseURL = server.URL
	}
	route := controlplane.RouteAdminRolloutPrefix + rollout
	var state RolloutState
	request(http.MethodGet, route, http.StatusOK, &state)
	if state.Status != "active" || state.BaseVersion != 1 || state.TargetVersion != 2 {
		t.Fatalf("backup did not restore the active rollout: %+v", state)
	}
	request(http.MethodDelete, route, http.StatusNoContent, nil)
	abortedAt := time.Now()
	request(http.MethodGet, route, http.StatusOK, &state)
	if state.Status != "aborted" {
		t.Fatalf("rollout was not aborted: %+v", state)
	}
	// The persisted heartbeat still describes the candidate until the agent polls.
	checkAcknowledgements(2, candidate, time.Time{})
	pollAndReport()
	checkAcknowledgements(1, baseline, abortedAt)
}

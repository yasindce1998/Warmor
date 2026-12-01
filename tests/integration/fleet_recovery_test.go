//go:build linux && integration

package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/crypto"
	"github.com/yasindce1998/warmor/internal/policyserver"
	"github.com/yasindce1998/warmor/pkg/controlplane"
)

// Use two real release-built daemons in distinct cgroups and the reference
// server's durable store. A fresh process is not needed to restore the store,
// but the HTTPS listener and server handler must both be replaced.
func testFleetBackupRecovery(t *testing.T, canary *outcomeFixture) {
	t.Helper()
	const (
		policyID   = "recovery-policy"
		rolloutID  = "fleet-recovery"
		canaryID   = "recovery-canary"   // Bucket 49 for fleet-recovery.
		baselineID = "recovery-baseline" // Bucket 59.
	)
	baseline := *canary
	baseline.cgroup += "-baseline"
	if err := os.Mkdir(baseline.cgroup, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(baseline.cgroup); err != nil {
			t.Error(err)
		}
	})
	fd, err := os.Open(baseline.cgroup)
	if err != nil {
		t.Fatal(err)
	}
	baseline.fd = fd
	t.Cleanup(func() { _ = fd.Close() })

	work := t.TempDir() // Guest-local filesystem, not the shared artifact mount.
	policyDir := filepath.Join(work, "uploads")
	if err := os.Mkdir(policyDir, 0700); err != nil {
		t.Fatal(err)
	}
	var modules [2][]byte
	for i, name := range []string{"generation-A.wasm", "generation-B.wasm"} {
		modules[i], err = os.ReadFile(filepath.Join(canary.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(policyDir, name), modules[i], 0600)
	}
	digest := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	issuer := crypto.NewJWTIssuer(secret)
	token := func(id, role string) string {
		t.Helper()
		tok, err := issuer.Issue(id, role, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	adminToken := token("recovery-operator", policyserver.RoleAdmin)
	startServer := func(path, addr string) (*policyserver.Store, *httptest.Server) {
		t.Helper()
		store, err := policyserver.OpenStore(path, policyserver.StoreOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		srv := policyserver.NewServer(policyserver.ServerConfig{Store: store, PolicyDir: policyDir, JWTSecret: secret})
		ts := httptest.NewUnstartedServer(srv.Handler())
		if addr != "" {
			_ = ts.Listener.Close()
			ts.Listener, err = net.Listen("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
		}
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		ts.StartTLS()
		ts.Client().Timeout = time.Second
		t.Cleanup(ts.Close)
		return store, ts
	}
	statePath := filepath.Join(work, "state.json")
	store, server := startServer(statePath, "")
	addr, url := server.Listener.Addr().String(), server.URL
	ca := filepath.Join(work, "ca.pem")
	mustWrite(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	admin := func(method, route, body string, status int, out any) {
		t.Helper()
		req, err := http.NewRequest(method, url+route, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, route, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			msg, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: got %d, want %d: %s", method, route, resp.StatusCode, status, msg)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	admin(http.MethodPost, controlplane.RouteAdminPolicies, `{"id":"recovery-policy","wasm_path":"generation-A.wasm"}`, http.StatusCreated, nil)
	admin(http.MethodPut, controlplane.RouteAdminPolicyPrefix+policyID, `{"wasm_path":"generation-B.wasm","stage":true}`, http.StatusOK, nil)

	startDaemon := func(f *outcomeFixture, name, id, path string) *daemonProcess {
		t.Helper()
		return f.startDaemonEnv(t, name, path, []string{"WARMOR_SERVER_TOKEN=" + token(id, policyserver.RoleAgent)},
			"--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s",
			"--server", url, "--tls-ca", ca, "--agent-id", id, "--poll-interval", "250ms")
	}
	canaryPath, baselinePath := filepath.Join(work, "canary.wasm"), filepath.Join(work, "baseline.wasm")
	mustWrite(t, canaryPath, modules[0], 0600)
	mustWrite(t, baselinePath, modules[0], 0600)
	d := startDaemon(canary, "recovery-canary", canaryID, canaryPath)
	baseDaemon := startDaemon(&baseline, "recovery-baseline", baselineID, baselinePath)
	checkAcks := func(phase string, canaryVersion int64, after time.Time) {
		t.Helper()
		var agents []policyserver.Agent
		// The timestamp rules out treating the snapshot's persisted heartbeats
		// as proof that the recovered server received a fresh acknowledgement.
		waitFor(t, phase+" fleet acknowledgements", func() bool {
			admin(http.MethodGet, controlplane.RouteAdminAgents, "", http.StatusOK, &agents)
			if len(agents) != 2 || agents[0].ID == agents[1].ID {
				return false
			}
			for _, a := range agents {
				version := int64(1)
				switch a.ID {
				case canaryID:
					version = canaryVersion
				case baselineID:
				default:
					return false
				}
				if !a.LastHeartbeat.After(after) || a.PolicyID != policyID || a.PolicyVersion != version ||
					a.PolicyHash != digest(modules[version-1]) || a.ActivationError != "" {
					return false
				}
			}
			return true
		})
		data, err := json.MarshalIndent(agents, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(canary.dir, "fleet-recovery-"+phase+".json"), data, 0644)
	}
	checkPolicy := func(f *outcomeFixture, phase string, candidate bool) {
		t.Helper()
		allowed, denied := "allowed", "reload-denied"
		if candidate {
			allowed, denied = denied, allowed
		}
		f.requireFirstDenied(t, denied, phase+"-denied")
		f.runAllowed(t, allowed, phase+"-allowed", 0)
	}
	checkAcks("initial", 1, time.Time{})
	checkPolicy(canary, "recovery-initial", false)
	startedAt := time.Now()
	admin(http.MethodPost, controlplane.RouteAdminRollouts,
		`{"id":"fleet-recovery","policy_id":"recovery-policy","target_version":2,"percentage":50}`, http.StatusCreated, nil)
	checkAcks("active-canary", 2, startedAt)
	checkPolicy(canary, "recovery-canary-active", true)
	checkPolicy(&baseline, "recovery-baseline-active", false)

	server.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// The rollback must use bytes from the restored snapshot, not the upload
	// source or a new seeding operation.
	for _, name := range []string{"generation-A.wasm", "generation-B.wasm"} {
		if err := os.Remove(filepath.Join(policyDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	checkPolicy(canary, "recovery-canary-offline", true)
	checkPolicy(&baseline, "recovery-baseline-offline", false)

	restoredPath := filepath.Join(t.TempDir(), "state.json")
	mustWrite(t, restoredPath, backup, 0600)
	restoredAt := time.Now()
	store, server = startServer(restoredPath, addr)
	route := controlplane.RouteAdminRolloutPrefix + rolloutID
	var rollout policyserver.RolloutState
	admin(http.MethodGet, route, "", http.StatusOK, &rollout)
	if rollout.Status != "active" || rollout.BaseVersion != 1 || rollout.TargetVersion != 2 || rollout.Percentage != 50 {
		t.Fatalf("incorrect rollout state after restore: %+v", rollout)
	}
	checkAcks("restored", 2, restoredAt)
	admin(http.MethodDelete, route, "", http.StatusNoContent, nil)
	admin(http.MethodGet, route, "", http.StatusOK, &rollout)
	if rollout.Status != "aborted" || rollout.CompletedAt == nil {
		t.Fatalf("rollout not aborted: %+v", rollout)
	}
	checkAcks("aborted", 1, *rollout.CompletedAt)
	checkPolicy(canary, "recovery-canary-rolled-back", false)
	checkPolicy(&baseline, "recovery-baseline-rolled-back", false)

	// Reopen the daemon's own published policy with the server offline. A
	// live rollback alone must not pass if the on-disk policy stayed on B.
	server.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	d.stop(t)
	restarted := startDaemon(canary, "recovery-canary-restarted", canaryID, canaryPath)
	checkPolicy(canary, "recovery-canary-restarted", false)
	restarted.stop(t)
	baseDaemon.stop(t)
}

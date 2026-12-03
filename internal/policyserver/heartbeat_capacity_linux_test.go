package policyserver

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/pkg/controlplane"
)

var (
	capacityAgents   = flag.Int("fleet-agents", 0, "agents for the opt-in TLS heartbeat capacity test")
	capacityRounds   = flag.Int("fleet-rounds", 1, "heartbeat rounds, one request per agent per round")
	capacityBurst    = flag.Int("fleet-burst", 1, "maximum simultaneous heartbeats in each burst")
	capacityInterval = flag.Duration("fleet-burst-interval", 0, "planned time between burst starts; zero runs back-to-back")
	capacityHistory  = flag.String("fleet-history", "", "directory of .wasm revisions, applied in filename order to one policy")
)

func TestDurableHeartbeatTLSSmoke(t *testing.T) {
	runDurableHeartbeatTLS(t, 4, 2, 2, 0, "")
}

// TestDurableHeartbeatTLSCapacity drives the real authenticated heartbeat
// handler over loopback TLS and reads the resulting durable state after reopen.
// TMPDIR selects storage; the test never opens a deployment state file.
func TestDurableHeartbeatTLSCapacity(t *testing.T) {
	if *capacityAgents == 0 {
		t.Skip("set -fleet-agents to run the opt-in fleet capacity test")
	}
	runDurableHeartbeatTLS(t, *capacityAgents, *capacityRounds, *capacityBurst, *capacityInterval, *capacityHistory)
}

func runDurableHeartbeatTLS(t *testing.T, agents, rounds, burst int, interval time.Duration, historyDir string) {
	t.Helper()
	limits := DefaultStoreLimits()
	if agents < 1 || agents > limits.MaxAgents || rounds < 1 || rounds > 1000000/agents || burst < 1 || burst > min(256, agents) || interval < 0 || interval > time.Minute {
		t.Fatal("invalid fleet test parameters (max 1,000,000 requests, 256 concurrent, 1 minute between bursts)")
	}
	modules := []string{"../wasm/testdata/allow_policy.wasm"}
	if historyDir != "" {
		modules = nil
		entries, err := os.ReadDir(historyDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() && filepath.Ext(entry.Name()) == ".wasm" {
				modules = append(modules, filepath.Join(historyDir, entry.Name()))
			}
		}
		if len(modules) == 0 {
			t.Fatal("fleet history directory has no regular .wasm files")
		}
	}
	seed := NewStore()
	const policyID = "capacity-policy"
	if err := seed.CreatePolicy(&Policy{ID: policyID}, modules[0]); err != nil {
		t.Fatal(err)
	}
	for _, module := range modules[1:] {
		if err := seed.UpdatePolicy(policyID, module); err != nil {
			t.Fatal(err)
		}
	}
	policy, ok := seed.GetPolicy(policyID)
	if !ok {
		t.Fatal("capacity policy was not seeded")
	}
	issuer := newJWTIssuerFromSecret(testJWTSecret)
	type agentRequest struct {
		id, token string
		body      []byte
	}
	requests := make([]agentRequest, agents)
	for i := range requests {
		id := fmt.Sprintf("capacity-agent-%05d", i)
		if _, err := seed.RegisterAgentChecked(&RegisterRequest{ID: id, Hostname: id, Labels: map[string]string{"pool": "capacity"}}); err != nil {
			t.Fatal(err)
		}
		token, err := issuer.Issue(id, RoleAgent, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(HeartbeatRequest{AgentID: id, PolicyID: policyID, PolicyVersion: policy.ActiveVersion, PolicyHash: policy.WASMHash})
		if err != nil {
			t.Fatal(err)
		}
		requests[i] = agentRequest{id, token, body}
	}
	path := filepath.Join(t.TempDir(), "state.json")
	backend := snapshotBackend{path: path}
	if _, err := backend.write(seed.snapshotLocked(), limits.MaxSnapshotBytes); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline.Add(-time.Second))
		defer cancel()
	}
	var start, lastRound time.Time
	var elapsed time.Duration
	var attempted int
	scheduledLatency := make([]time.Duration, 0, agents*rounds)
	requestLatency := make([]time.Duration, 0, agents*rounds)
	errorsByMessage := make(map[string]int)
	func() {
		store, err := OpenStore(path, StoreOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}()
		server := NewServer(ServerConfig{Store: store, JWTSecret: testJWTSecret})
		listener := httptest.NewUnstartedServer(server.Handler())
		listener.Config.ReadTimeout = server.httpServer.ReadTimeout
		listener.Config.WriteTimeout = server.httpServer.WriteTimeout
		listener.Config.IdleTimeout = server.httpServer.IdleTimeout
		listener.StartTLS()
		defer listener.Close()
		client := listener.Client()
		client.Timeout = server.httpServer.WriteTimeout
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("TLS test client returned unexpected transport %T", client.Transport)
		}
		transport.MaxIdleConnsPerHost = burst
		transport.MaxIdleConns = burst
		post := func(agent agentRequest) string {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, listener.URL+controlplane.RouteHeartbeat, bytes.NewReader(agent.body))
			if err != nil {
				return "build heartbeat"
			}
			req.Header.Set("Authorization", "Bearer "+agent.token)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return "HTTPS request failed: " + err.Error()
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return resp.Status
			}
			var assignment controlplane.PolicyAssignment
			if err := json.NewDecoder(resp.Body).Decode(&assignment); err != nil {
				return "decode policy assignment: " + err.Error()
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				return "read policy assignment: " + err.Error()
			}
			if assignment.PolicyID != policyID || assignment.Version != policy.ActiveVersion || assignment.WASMHash != policy.WASMHash {
				return "wrong policy assignment"
			}
			return ""
		}
		type result struct {
			latency, fromSchedule time.Duration
			err                   string
		}
		results := make([]result, burst)
		start = time.Now()
		defer func() { elapsed = time.Since(start) }()
		scheduled := start
		for range rounds {
			lastRound = time.Now()
			for offset := 0; offset < agents; offset += burst {
				if interval == 0 {
					scheduled = time.Now()
				} else if wait := time.Until(scheduled); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
					case <-timer.C:
					}
				}
				if ctx.Err() != nil {
					return
				}
				n := min(burst, agents-offset)
				var wg sync.WaitGroup
				for i := range n {
					wg.Go(func() {
						begin := time.Now()
						message := post(requests[offset+i])
						end := time.Now()
						results[i] = result{end.Sub(begin), end.Sub(scheduled), message}
					})
				}
				wg.Wait()
				attempted += n
				for _, r := range results[:n] {
					if r.err != "" {
						errorsByMessage[r.err]++
						continue
					}
					requestLatency = append(requestLatency, r.latency)
					scheduledLatency = append(scheduledLatency, r.fromSchedule)
				}
				scheduled = scheduled.Add(interval)
			}
		}
	}()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("agents=%d revisions=%d burst=%d interval=%s rounds=%d snapshot=%d bytes attempted=%d ok=%d errors=%d ok/s=%.1f",
		agents, len(modules), burst, interval, rounds, info.Size(), attempted, len(requestLatency), attempted-len(requestLatency), float64(len(requestLatency))/elapsed.Seconds())
	for _, sample := range []struct {
		name   string
		values []time.Duration
	}{{"request", requestLatency}, {"scheduled to completion", scheduledLatency}} {
		if len(sample.values) == 0 {
			continue
		}
		slices.Sort(sample.values)
		n := len(sample.values)
		t.Logf("%s p50=%s p95=%s p99=%s max=%s", sample.name,
			sample.values[(50*n+99)/100-1], sample.values[(95*n+99)/100-1], sample.values[(99*n+99)/100-1], sample.values[n-1])
	}
	if attempted != agents*rounds || len(errorsByMessage) != 0 {
		t.Fatalf("heartbeat load incomplete or failed: context=%v errors=%v", ctx.Err(), errorsByMessage)
	}
	reopenStart := time.Now()
	reopened, err := OpenStore(path, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, req := range requests {
		a, ok := reopened.GetAgent(req.id)
		if !ok || a.LastHeartbeat.Before(lastRound) || a.PolicyID != policyID || a.PolicyVersion != policy.ActiveVersion || a.PolicyHash != policy.WASMHash || a.ActivationError != "" {
			t.Fatalf("missing final-round durable acknowledgement for %s: %+v", req.id, a)
		}
	}
	t.Logf("snapshot reopened and %d final-round acknowledgements verified in %s", agents, time.Since(reopenStart))
}

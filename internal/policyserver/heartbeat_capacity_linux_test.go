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
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	capacityMixed    = flag.Int("fleet-mixed-every", 0, "add a policy lookup, WASM download, and admin agent list every N bursts (0 disables)")
)

func TestDurableHeartbeatTLSSmoke(t *testing.T) {
	runDurableHeartbeatTLS(t, 4, 2, 2, 0, "", 2)
}

// TestDurableHeartbeatTLSCapacity drives the real authenticated heartbeat
// handler over loopback TLS and reads the resulting durable state after reopen.
// TMPDIR selects storage; the test never opens a deployment state file.
func TestDurableHeartbeatTLSCapacity(t *testing.T) {
	if *capacityAgents == 0 {
		t.Skip("set -fleet-agents to run the opt-in fleet capacity test")
	}
	runDurableHeartbeatTLS(t, *capacityAgents, *capacityRounds, *capacityBurst, *capacityInterval, *capacityHistory, *capacityMixed)
}

func runDurableHeartbeatTLS(t *testing.T, agents, rounds, burst int, interval time.Duration, historyDir string, mixedEvery int) {
	t.Helper()
	limits := DefaultStoreLimits()
	if agents < 1 || agents > limits.MaxAgents || rounds < 1 || rounds > 1000000/agents || burst < 1 || burst > min(256, agents) || interval < 0 || interval > time.Minute {
		t.Fatal("invalid fleet test parameters (max 1,000,000 requests, 256 concurrent, 1 minute between bursts)")
	}
	burstCount := ((agents + burst - 1) / burst) * rounds
	if mixedEvery < 0 || mixedEvery > burstCount {
		t.Fatalf("mixed traffic interval must be between 0 and %d bursts", burstCount)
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
	var adminToken string
	var activeWASM []byte
	if mixedEvery != 0 {
		var err error
		adminToken, err = issuer.Issue("capacity-admin", RoleAdmin, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		activeWASM, ok = seed.GetWASM(policyID)
		if !ok {
			t.Fatal("capacity policy bytes were not seeded")
		}
	}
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
	type timedRequest struct {
		name               string
		latency, scheduled []time.Duration
		attempted          int
	}
	mixed := []timedRequest{{name: "policy lookup"}, {name: "WASM download"}, {name: "admin agent list"}}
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
		connections := burst
		if mixedEvery != 0 {
			connections += len(mixed)
		}
		transport.MaxIdleConnsPerHost = connections
		transport.MaxIdleConns = connections
		checkAssignment := func(body io.Reader) string {
			var assignment controlplane.PolicyAssignment
			if err := json.NewDecoder(body).Decode(&assignment); err != nil {
				return "decode policy assignment: " + err.Error()
			}
			if assignment.PolicyID != policyID || assignment.Version != policy.ActiveVersion || assignment.WASMHash != policy.WASMHash {
				return "wrong policy assignment"
			}
			return ""
		}
		request := func(method, path, token string, payload []byte, check func(io.Reader) string) string {
			req, err := http.NewRequestWithContext(ctx, method, listener.URL+path, bytes.NewReader(payload))
			if err != nil {
				return "build request: " + err.Error()
			}
			req.Header.Set("Authorization", "Bearer "+token)
			if len(payload) != 0 {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				return "HTTPS request failed: " + err.Error()
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return resp.Status
			}
			if message := check(resp.Body); message != "" {
				return message
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				return "read response: " + err.Error()
			}
			return ""
		}
		wasmQuery := url.Values{controlplane.QueryPolicyID: {policyID}, controlplane.QueryVersion: {strconv.FormatInt(policy.ActiveVersion, 10)}}
		checks := []func(agentRequest) string{
			func(agent agentRequest) string {
				query := url.Values{controlplane.QueryAgentID: {agent.id}}
				return request(http.MethodGet, controlplane.RoutePolicy+"?"+query.Encode(), agent.token, nil, checkAssignment)
			},
			func(agent agentRequest) string {
				return request(http.MethodGet, controlplane.RoutePolicyWASM+"?"+wasmQuery.Encode(), agent.token, nil, func(body io.Reader) string {
					data, err := io.ReadAll(io.LimitReader(body, int64(len(activeWASM))+1))
					if err != nil || !bytes.Equal(data, activeWASM) {
						return fmt.Sprintf("WASM differs from assigned revision (read error: %v)", err)
					}
					return ""
				})
			},
			func(agent agentRequest) string {
				return request(http.MethodGet, controlplane.RouteAdminAgents, adminToken, nil, func(body io.Reader) string {
					var listed []Agent
					if err := json.NewDecoder(body).Decode(&listed); err != nil {
						return "decode agents: " + err.Error()
					}
					if len(listed) != agents || !slices.ContainsFunc(listed, func(a Agent) bool { return a.ID == agent.id }) {
						return "wrong admin agent list"
					}
					return ""
				})
			},
		}
		type result struct {
			latency, fromSchedule time.Duration
			err                   string
		}
		results := make([]result, burst)
		mixedResults := make([]result, len(checks))
		start = time.Now()
		defer func() { elapsed = time.Since(start) }()
		scheduled := start
		burstIndex := 0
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
				burstIndex++
				includeMixed := mixedEvery != 0 && burstIndex%mixedEvery == 0
				var wg sync.WaitGroup
				if includeMixed {
					for i, call := range checks {
						wg.Go(func() {
							begin := time.Now()
							message := call(requests[offset])
							end := time.Now()
							mixedResults[i] = result{end.Sub(begin), end.Sub(scheduled), message}
						})
					}
				}
				for i := range n {
					wg.Go(func() {
						begin := time.Now()
						agent := requests[offset+i]
						message := request(http.MethodPost, controlplane.RouteHeartbeat, agent.token, agent.body, checkAssignment)
						end := time.Now()
						results[i] = result{end.Sub(begin), end.Sub(scheduled), message}
					})
				}
				wg.Wait()
				if includeMixed {
					for i, r := range mixedResults {
						sample := &mixed[i]
						sample.attempted++
						if r.err != "" {
							errorsByMessage[sample.name+": "+r.err]++
							continue
						}
						sample.latency = append(sample.latency, r.latency)
						sample.scheduled = append(sample.scheduled, r.fromSchedule)
					}
				}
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
	logLatency := func(name string, values []time.Duration) {
		if len(values) == 0 {
			return
		}
		slices.Sort(values)
		n := len(values)
		t.Logf("%s p50=%s p95=%s p99=%s max=%s", name, values[(50*n+99)/100-1], values[(95*n+99)/100-1], values[(99*n+99)/100-1], values[n-1])
	}
	logLatency("heartbeat request", requestLatency)
	logLatency("heartbeat scheduled to completion", scheduledLatency)
	if mixedEvery != 0 {
		for _, sample := range mixed {
			if want := burstCount / mixedEvery; sample.attempted != want {
				t.Errorf("%s: attempted %d requests, want %d", sample.name, sample.attempted, want)
			}
			t.Logf("%s attempted=%d ok=%d errors=%d", sample.name, sample.attempted, len(sample.latency), sample.attempted-len(sample.latency))
			logLatency(sample.name+" request", sample.latency)
			logLatency(sample.name+" scheduled to completion", sample.scheduled)
		}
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

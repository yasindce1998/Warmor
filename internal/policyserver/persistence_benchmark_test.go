//go:build linux

package policyserver

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkDurableHeartbeat measures the synchronous store transaction,
// including snapshot encoding, file sync, replacement and directory sync.
// It does not measure HTTP, authentication or a paced fleet workload.
func BenchmarkDurableHeartbeat(b *testing.B) {
	for _, agents := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("agents=%d", agents), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "state.json")
			seed := NewStore()
			const policyID = "benchmark-policy"
			if err := seed.CreatePolicy(&Policy{ID: policyID}, "../wasm/testdata/allow_policy.wasm"); err != nil {
				b.Fatal(err)
			}
			policy, ok := seed.GetPolicy(policyID)
			if !ok {
				b.Fatal("missing seed policy")
			}
			heartbeats := make([]HeartbeatRequest, agents)
			for i := range heartbeats {
				id := fmt.Sprintf("agent-%05d", i)
				if _, err := seed.RegisterAgentChecked(&RegisterRequest{ID: id, Hostname: id, Labels: map[string]string{"pool": "benchmark"}}); err != nil {
					b.Fatal(err)
				}
				heartbeats[i] = HeartbeatRequest{AgentID: id, PolicyID: policyID, PolicyVersion: policy.ActiveVersion, PolicyHash: policy.WASMHash}
				if err := seed.HeartbeatRevision(heartbeats[i]); err != nil {
					b.Fatal(err)
				}
			}
			// Populate one snapshot up front so the increasing cost of registering
			// the simulated fleet on disk does not dominate benchmark setup.
			backend := snapshotBackend{path: path}
			if _, err := backend.write(seed.snapshotLocked(), DefaultStoreLimits().MaxSnapshotBytes); err != nil {
				b.Fatal(err)
			}
			store, err := OpenStore(path, StoreOptions{})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := store.Close(); err != nil {
					b.Error(err)
				}
			})
			b.ReportAllocs()
			index := 0
			for b.Loop() {
				if err := store.HeartbeatRevision(heartbeats[index%len(heartbeats)]); err != nil {
					b.Fatal(err)
				}
				index++
			}
			info, err := os.Stat(path)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(info.Size()), "B/snapshot")
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "heartbeats/s")
		})
	}
}

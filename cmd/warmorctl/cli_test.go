package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectProbeLinux(t *testing.T) {
	dir := t.TempDir()
	lsm := filepath.Join(dir, "lsm")
	cgroup := filepath.Join(dir, "cgroup.controllers")
	btf := filepath.Join(dir, "vmlinux")
	ima := filepath.Join(dir, "ima")
	rel := filepath.Join(dir, "osrelease")

	if err := os.WriteFile(lsm, []byte("lockdown,capability,bpf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cgroup, []byte("cpu memory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(btf, []byte("btf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ima, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rel, []byte("6.18.0-test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := probePaths{lsmList: lsm, cgroupControllers: cgroup, btfVmlinux: btf, imaDir: ima, kernelRelease: rel}
	got := collectProbe("linux", "amd64", paths)
	if !got.ReadyForAudit || !got.ReadyForLSMEnforce || !got.BPFLSMEnabled || !got.CgroupV2 || !got.BTFAvailable || !got.IMAAvailable || got.KernelRelease != "6.18.0-test" {
		t.Fatalf("unexpected ready probe: %+v", got)
	}

	// Without bpf in lsm list: audit still ready, enforce not ready.
	if err := os.WriteFile(lsm, []byte("lockdown,capability,apparmor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	noBPF := collectProbe("linux", "amd64", paths)
	if !noBPF.ReadyForAudit || noBPF.ReadyForLSMEnforce || noBPF.BPFLSMEnabled || len(noBPF.Notes) == 0 {
		t.Fatalf("unexpected no-bpf probe: %+v", noBPF)
	}

	// Non-Linux reports unsupported cleanly.
	win := collectProbe("windows", "amd64", paths)
	if win.ReadyForAudit || win.ReadyForLSMEnforce || len(win.Notes) == 0 {
		t.Fatalf("unexpected windows probe: %+v", win)
	}
}

func TestRunCLISubcommands(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case routeAdminAgents:
			_ = json.NewEncoder(w).Encode([]agentInfo{{
				ID:             "node-1",
				Hostname:       "worker-1",
				Status:         "online",
				PolicyVersion:  3,
				Labels:         map[string]string{"env": "prod"},
				ReportedLabels: map[string]string{"role": "spoofed"},
			}})
		case routeAdminPolicies:
			_ = json.NewEncoder(w).Encode([]policyInfo{{ID: "default", Version: 2}})
		case routeAdminRollouts:
			_ = json.NewEncoder(w).Encode([]rolloutInfo{{ID: "r1", PolicyID: "default", Status: "active", Percentage: 50}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stubProbe := func() ProbeReport {
		return ProbeReport{OS: "linux", Arch: "amd64", KernelRelease: "6.18.0", CgroupV2: true, BTFAvailable: true, BPFLSMEnabled: true, LSMList: []string{"bpf"}, ReadyForAudit: true, ReadyForLSMEnforce: true}
	}

	// Empty args hands off to TUI.
	var out, errBuf bytes.Buffer
	handled, err := runCLI(nil, &out, &errBuf, srv.URL, "tok", stubProbe)
	if handled || err != nil {
		t.Fatalf("empty args = (%v, %v), want (false, nil)", handled, err)
	}

	// version
	out.Reset()
	if handled, err := runCLI([]string{"version"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil || !strings.Contains(out.String(), "warmorctl ") {
		t.Fatalf("version = (%v, %v, %q)", handled, err, out.String())
	}

	// probe table + json
	out.Reset()
	if handled, err := runCLI([]string{"probe"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil || !strings.Contains(out.String(), "Ready (lsm-enforce): yes") {
		t.Fatalf("probe = (%v, %v, %q)", handled, err, out.String())
	}
	out.Reset()
	if handled, err := runCLI([]string{"probe", "--json"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil {
		t.Fatalf("probe --json = (%v, %v)", handled, err)
	}
	var parsed ProbeReport
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || !parsed.ReadyForLSMEnforce {
		t.Fatalf("invalid probe json %q: %v", out.String(), err)
	}

	// agents table includes both authoritative labels and reported_labels.
	out.Reset()
	if handled, err := runCLI([]string{"agents"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil || !strings.Contains(out.String(), "env=prod") || !strings.Contains(out.String(), "role=spoofed") {
		t.Fatalf("agents = (%v, %v, %q)", handled, err, out.String())
	}

	// policies & rollouts
	out.Reset()
	if handled, err := runCLI([]string{"policies"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil || !strings.Contains(out.String(), "default") {
		t.Fatalf("policies = (%v, %v, %q)", handled, err, out.String())
	}
	out.Reset()
	if handled, err := runCLI([]string{"rollouts"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err != nil || !strings.Contains(out.String(), "50%") {
		t.Fatalf("rollouts = (%v, %v, %q)", handled, err, out.String())
	}

	// unknown subcommand fails cleanly.
	if handled, err := runCLI([]string{"nope"}, &out, &errBuf, srv.URL, "tok", stubProbe); !handled || err == nil {
		t.Fatalf("unknown subcommand = (%v, %v), want (true, error)", handled, err)
	}
}

package policyserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/pkg/controlplane"
)

func TestAgentCannotControlPolicyAuthorizationViaLabels(t *testing.T) {
	srv := NewServer(ServerConfig{JWTSecret: testJWTSecret})
	dir := t.TempDir()
	if err := srv.Store().CreatePolicy(&Policy{ID: "group-a", Priority: 10, Selector: map[string]string{"group": "a"}}, writeWASM(t, dir, "a.wasm", "wasm-a")); err != nil {
		t.Fatal(err)
	}
	if err := srv.Store().CreatePolicy(&Policy{ID: "group-b", Priority: 20, Selector: map[string]string{"group": "b"}}, writeWASM(t, dir, "b.wasm", "wasm-b")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.httpServer.Handler)
	defer ts.Close()

	adminTok, err := srv.jwt.inner.Issue("admin", RoleAdmin, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	agentTok, err := srv.jwt.inner.Issue("agent-a", RoleAgent, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Self-registration claiming group=b stores ReportedLabels only and matches no policy.
	resp := do(http.MethodPost, controlplane.RouteRegister, agentTok, `{"id":"agent-a","hostname":"h1","labels":{"group":"b"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status = %d, want 200", resp.StatusCode)
	}
	var reg Agent
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(reg.Labels) != 0 || reg.ReportedLabels["group"] != "b" {
		t.Fatalf("expected authoritative Labels empty and ReportedLabels[group]=b, got %+v", reg)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicy+"?agent_id=agent-a", agentTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unlabeled agent matched policy: status=%d", resp.StatusCode)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicyWASM+"?policy_id=group-b", agentTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent downloaded group-b WASM via self-reported label: status=%d", resp.StatusCode)
	}

	// 2. Non-admin agent cannot call PUT /api/v1/admin/agents/{id}/labels.
	resp = do(http.MethodPut, controlplane.RouteAdminAgentPrefix+"agent-a/labels", agentTok, `{"labels":{"group":"b"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent token modified authoritative labels: status=%d, want 403", resp.StatusCode)
	}

	// 3. Admin API validation: unknown field, trailing JSON, invalid label, unknown agent, wrong path.
	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"unknown field", http.MethodPut, controlplane.RouteAdminAgentPrefix + "agent-a/labels", `{"labels":{},"extra":1}`, http.StatusBadRequest},
		{"trailing json", http.MethodPut, controlplane.RouteAdminAgentPrefix + "agent-a/labels", `{"labels":{}}{}`, http.StatusBadRequest},
		{"empty label key", http.MethodPut, controlplane.RouteAdminAgentPrefix + "agent-a/labels", `{"labels":{"":"v"}}`, http.StatusBadRequest},
		{"unknown agent", http.MethodPut, controlplane.RouteAdminAgentPrefix + "ghost/labels", `{"labels":{"group":"a"}}`, http.StatusNotFound},
		{"wrong method", http.MethodGet, controlplane.RouteAdminAgentPrefix + "agent-a/labels", "", http.StatusMethodNotAllowed},
		{"unknown subpath", http.MethodPut, controlplane.RouteAdminAgentPrefix + "agent-a/other", `{"labels":{}}`, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := do(tc.method, tc.path, adminTok, tc.body)
			r.Body.Close()
			if r.StatusCode != tc.want {
				t.Fatalf("got %d, want %d", r.StatusCode, tc.want)
			}
		})
	}

	// 4. Operator assigns group=a; agent gets group-a only.
	resp = do(http.MethodPut, controlplane.RouteAdminAgentPrefix+"agent-a/labels", adminTok, `{"labels":{"group":"a"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin SetAgentLabels status = %d, want 200", resp.StatusCode)
	}

	// 5. Re-registering with forged group=b updates ReportedLabels but MUST NOT change group-a assignment.
	resp = do(http.MethodPost, controlplane.RouteRegister, agentTok, `{"id":"agent-a","hostname":"h2","labels":{"group":"b"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-register status = %d, want 200", resp.StatusCode)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicy+"?agent_id=agent-a", agentTok, "")
	var assign PolicyAssignment
	if err := json.NewDecoder(resp.Body).Decode(&assign); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || assign.PolicyID != "group-a" {
		t.Fatalf("expected group-a after forged re-register, got status=%d policy=%q", resp.StatusCode, assign.PolicyID)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicyWASM+"?policy_id=group-b", agentTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged re-register allowed group-b download: status=%d", resp.StatusCode)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicyWASM+"?policy_id=group-a", agentTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected authorized group-a download to succeed: status=%d", resp.StatusCode)
	}

	// 6. Operator clearing labels removes policy authorization immediately.
	resp = do(http.MethodPut, controlplane.RouteAdminAgentPrefix+"agent-a/labels", adminTok, `{"labels":{}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin clear labels status = %d, want 200", resp.StatusCode)
	}
	resp = do(http.MethodGet, controlplane.RoutePolicyWASM+"?policy_id=group-a", agentTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cleared labels still authorized group-a download: status=%d", resp.StatusCode)
	}
}

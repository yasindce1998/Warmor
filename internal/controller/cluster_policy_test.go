package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/kube"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
)

func TestReconcileClusterWarmorPolicyWithNamespaced(t *testing.T) {
	origCompile := compilePolicy
	defer func() { compilePolicy = origCompile }()
	var compiledYAML string
	compilePolicy = func(_ context.Context, _ *compiler.Policy, yamlBytes []byte, _ string) ([]byte, error) {
		compiledYAML = string(yamlBytes)
		return []byte("wasm-bytes"), nil
	}

	var mu sync.Mutex
	var cm *ConfigMap
	clusterListCalls := 0
	var statusesPut []string
	var events []kubeEvent

	clusterCR := WarmorPolicy{
		Kind: KindClusterWarmorPolicy,
		Metadata: ObjectMeta{
			Name:       "shared-policy",
			UID:        "cwp-uid-1",
			Generation: 1,
		},
		Spec: WarmorPolicySpec{
			Name:          "shared-policy",
			Version:       1,
			DefaultAction: "allow",
			Variables:     map[string]any{"blocked": []any{"xmrig"}},
			Rules: []PolicyRule{{
				Name:   "deny-miner",
				Event:  "process",
				Action: "deny",
				Conditions: &RuleConditions{
					All: []map[string]any{{"comm": map[string]any{"any_of": "$blocked"}}},
				},
			}},
		},
	}
	nsCR := WarmorPolicy{
		Kind: KindWarmorPolicy,
		Metadata: ObjectMeta{
			Namespace:  "default",
			Name:       "shared-policy",
			UID:        "wp-uid-1",
			Generation: 1,
		},
		Spec: WarmorPolicySpec{
			Name:          "shared-policy",
			Version:       1,
			DefaultAction: "allow",
			Variables:     map[string]any{"blocked": []any{"nc"}},
			Rules: []PolicyRule{{
				Name:   "deny-nc",
				Event:  "process",
				Action: "deny",
				Conditions: &RuleConditions{
					All: []map[string]any{{"comm": map[string]any{"any_of": "$blocked"}}},
				},
			}},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/warmor/configmaps/effective":
			if cm == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/warmor/configmaps":
			var obj ConfigMap
			_ = json.NewDecoder(r.Body).Decode(&obj)
			obj.Metadata.ResourceVersion = "1"
			cm = &obj
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/warmor/configmaps/effective":
			var obj ConfigMap
			_ = json.NewDecoder(r.Body).Decode(&obj)
			obj.Metadata.ResourceVersion = "2"
			cm = &obj
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/warmor.io/v1alpha1/namespaces/default/warmorpolicies":
			_ = json.NewEncoder(w).Encode(WarmorPolicyList{Items: []WarmorPolicy{nsCR}})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/warmor.io/v1alpha1/clusterwarmorpolicies":
			clusterListCalls++
			_ = json.NewEncoder(w).Encode(WarmorPolicyList{Items: []WarmorPolicy{clusterCR}})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/status"):
			statusesPut = append(statusesPut, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/warmor/events":
			var ev kubeEvent
			_ = json.NewDecoder(r.Body).Decode(&ev)
			events = append(events, ev)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Disabled mode must never call the clusterwarmorpolicies endpoint.
	disabled := New(kube.New(&kube.Config{BaseURL: srv.URL}), Options{
		Namespace:          "default",
		ConfigMapNamespace: "warmor",
		ConfigMapName:      "effective",
	})
	if _, err := disabled.Reconcile(context.Background()); err != nil {
		t.Fatalf("disabled reconcile: %v", err)
	}
	if clusterListCalls != 0 {
		t.Fatalf("expected 0 cluster policy list calls when disabled, got %d", clusterListCalls)
	}

	// Enabled mode merges both CRs with distinct rule prefixes and variable namespaces.
	cm = nil
	statusesPut = nil
	ctl := New(kube.New(&kube.Config{BaseURL: srv.URL}), Options{
		Namespace:            "default",
		ConfigMapNamespace:   "warmor",
		ConfigMapName:        "effective",
		WatchClusterPolicies: true,
		EmitEvents:           true,
	})
	ctl.now = func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }

	if _, err := ctl.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !strings.Contains(compiledYAML, "cluster/shared-policy/cwp-uid-1/deny-miner") {
		t.Fatalf("missing cluster-scoped rule prefix in compiled YAML:\n%s", compiledYAML)
	}
	if !strings.Contains(compiledYAML, "default/shared-policy/wp-uid-1/deny-nc") {
		t.Fatalf("missing namespaced rule prefix in compiled YAML:\n%s", compiledYAML)
	}
	if cm.Metadata.Annotations[AnnotationSources] != "cluster/shared-policy,default/shared-policy" {
		t.Fatalf("unexpected sources annotation: %q", cm.Metadata.Annotations[AnnotationSources])
	}
	if len(statusesPut) != 2 {
		t.Fatalf("expected 2 status PUTs, got %v", statusesPut)
	}
	var sawCWPEvent bool
	for _, ev := range events {
		if ev.InvolvedObject.Kind == KindClusterWarmorPolicy && ev.InvolvedObject.Namespace == "" && ev.Metadata.Namespace == "warmor" {
			sawCWPEvent = true
		}
	}
	if !sawCWPEvent {
		t.Fatalf("expected ClusterWarmorPolicy Event in ConfigMapNamespace warmor, got %+v", events)
	}

	// Verify selector on ClusterWarmorPolicy stays Pending while retaining prior snapshot.
	clusterCR.Metadata.Generation = 2
	clusterCR.Spec.Selector = &Selector{}
	if _, err := ctl.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile with selector: %v", err)
	}
	if !strings.Contains(cm.Metadata.Annotations[AnnotationSources], "cluster/shared-policy") {
		t.Fatalf("previous accepted ClusterWarmorPolicy snapshot was not retained: %q", cm.Metadata.Annotations[AnnotationSources])
	}

	// Verify namespaced WarmorPolicy with empty namespace is still rejected.
	badNS, _ := ctl.classify(&WarmorPolicy{Kind: KindWarmorPolicy, Metadata: ObjectMeta{Name: "x", UID: "u"}})
	if badNS.Phase != PhaseError {
		t.Fatalf("namespaced policy with empty namespace = %s, want Error", badNS.Phase)
	}
	// Verify EnableReceipts refuses WatchClusterPolicies.
	if err := ctl.EnableReceipts(nodereceipt.Config{}, nodereceipt.Posture{}); err == nil {
		t.Fatal("expected EnableReceipts to refuse WatchClusterPolicies")
	}
}

func TestValidateClusterPolicySpec(t *testing.T) {
	spec := WarmorPolicySpec{
		Name:          "cwp",
		Version:       1,
		DefaultAction: "allow",
		Rules: []PolicyRule{{
			Name:       "deny-tmp",
			Event:      "process",
			Action:     "deny",
			Conditions: &RuleConditions{All: []map[string]any{{"path": map[string]any{"glob": "/tmp/*"}}}},
		}},
	}
	if err := ValidateClusterPolicySpec("cwp", "u1", spec); err != nil {
		t.Fatalf("valid cluster policy rejected: %v", err)
	}
	if err := ValidateClusterPolicySpec("", "u1", spec); err == nil {
		t.Fatal("empty cluster policy name should be rejected")
	}
}

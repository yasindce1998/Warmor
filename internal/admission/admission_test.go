package admission

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reviewBody(t *testing.T, operation, namespace, name string, object any) string {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	review := AdmissionReview{
		APIVersion: APIVersionV1,
		Kind:       KindReview,
		Request: &AdmissionRequest{
			UID:       "uid-1",
			Operation: operation,
			Namespace: namespace,
			Name:      name,
			Object:    raw,
		},
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func validPolicy() map[string]any {
	return map[string]any{
		"apiVersion": "warmor.io/v1alpha1",
		"kind":       "WarmorPolicy",
		"metadata":   map[string]any{"name": "block-miners", "namespace": "warmor"},
		"spec": map[string]any{
			"name":          "block-crypto-miners",
			"version":       1,
			"defaultAction": "allow",
			"rules": []any{
				map[string]any{
					"name":   "deny-xmrig",
					"event":  "process",
					"action": "deny",
					"conditions": map[string]any{
						"all": []any{map[string]any{"comm": map[string]any{"any_of": []any{"xmrig"}}}},
					},
				},
			},
		},
	}
}

func post(t *testing.T, body string) (*httptest.ResponseRecorder, AdmissionReview) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, RoutePath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	var out AdmissionReview
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response: %v\n%s", err, rec.Body.String())
		}
		if out.Response == nil || out.Response.UID != "uid-1" {
			t.Fatalf("missing/mismatched response uid: %s", rec.Body.String())
		}
	}
	return rec, out
}

func TestValidPolicyAllowed(t *testing.T) {
	for _, op := range []string{"CREATE", "UPDATE"} {
		rec, out := post(t, reviewBody(t, op, "warmor", "block-miners", validPolicy()))
		if rec.Code != http.StatusOK || !out.Response.Allowed {
			t.Fatalf("%s: status=%d body=%s", op, rec.Code, rec.Body.String())
		}
		if len(out.Response.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", out.Response.Warnings)
		}
	}
}

func specOf(p map[string]any) map[string]any {
	spec, ok := p["spec"].(map[string]any)
	if !ok {
		panic("test policy spec is not an object")
	}
	return spec
}

func firstRuleOf(p map[string]any) map[string]any {
	rules, ok := specOf(p)["rules"].([]any)
	if !ok || len(rules) == 0 {
		panic("test policy has no rules")
	}
	rule, ok := rules[0].(map[string]any)
	if !ok {
		panic("test policy rule is not an object")
	}
	return rule
}

func TestInvalidPolicyDeniedWithoutOperandEcho(t *testing.T) {
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"missing name", func(p map[string]any) { specOf(p)["name"] = "" }, "spec.name"},
		{"bad action", func(p map[string]any) {
			firstRuleOf(p)["action"] = "block"
		}, "action"},
		{"bad condition", func(p map[string]any) {
			firstRuleOf(p)["conditions"] = map[string]any{"all": []any{map[string]any{"comm": map[string]any{"any_of": "secret-operand-value"}}}}
		}, "failed validation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := validPolicy()
			tc.mut(policy)
			rec, out := post(t, reviewBody(t, "CREATE", "warmor", "block-miners", policy))
			if rec.Code != http.StatusOK || out.Response.Allowed {
				t.Fatalf("expected denial, status=%d body=%s", rec.Code, rec.Body.String())
			}
			if out.Response.Status == nil || !strings.Contains(out.Response.Status.Message, tc.want) {
				t.Fatalf("unexpected message: %s", rec.Body.String())
			}
			if strings.Contains(out.Response.Status.Message, "secret-operand-value") {
				t.Fatalf("admission response echoed operand value: %s", out.Response.Status.Message)
			}
		})
	}
}

func TestSelectorAcceptedWithWarning(t *testing.T) {
	policy := validPolicy()
	specOf(policy)["selector"] = map[string]any{"matchLabels": map[string]any{"app": "payments"}}
	_, out := post(t, reviewBody(t, "CREATE", "warmor", "block-miners", policy))
	if !out.Response.Allowed {
		t.Fatalf("selector policy should be admitted with warning, got %+v", out.Response)
	}
	if len(out.Response.Warnings) != 1 || !strings.Contains(out.Response.Warnings[0], "Pending") {
		t.Fatalf("missing selector warning: %+v", out.Response.Warnings)
	}
}

func TestDeleteAndNonPost(t *testing.T) {
	policy := validPolicy()
	raw, _ := json.Marshal(policy)
	body, _ := json.Marshal(AdmissionReview{
		APIVersion: APIVersionV1, Kind: KindReview,
		Request: &AdmissionRequest{UID: "uid-1", Operation: "DELETE", Object: raw},
	})
	_, out := post(t, string(body))
	if !out.Response.Allowed {
		t.Fatal("DELETE should be allowed")
	}

	req := httptest.NewRequest(http.MethodGet, RoutePath, nil)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, RoutePath, bytes.NewReader([]byte("not json")))
	rec = httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d", rec.Code)
	}
}

func TestOversizedReviewRejected(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, RoutePath, bytes.NewReader(bytes.Repeat([]byte("a"), MaxReviewBytes+1)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized status = %d", rec.Code)
	}
}

func TestClusterPolicyAdmission(t *testing.T) {
	p := validPolicy()
	p["kind"] = "ClusterWarmorPolicy"
	meta, ok := p["metadata"].(map[string]any)
	if !ok {
		t.Fatal("test policy metadata is not an object")
	}
	delete(meta, "namespace")
	specOf(p)["selector"] = map[string]any{}

	req := httptest.NewRequest(http.MethodPost, ClusterRoutePath, strings.NewReader(reviewBody(t, "CREATE", "", "block-miners", p)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ClusterHandler().ServeHTTP(rec, req)
	var out AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if rec.Code != http.StatusOK || !out.Response.Allowed || len(out.Response.Warnings) != 1 {
		t.Fatalf("expected cluster policy allowed with warning, got %d %s", rec.Code, rec.Body.String())
	}

	specOf(p)["name"] = ""
	req = httptest.NewRequest(http.MethodPost, ClusterRoutePath, strings.NewReader(reviewBody(t, "CREATE", "", "block-miners", p)))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	ClusterHandler().ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Response.Allowed {
		t.Fatalf("expected invalid cluster policy denied, got %s", rec.Body.String())
	}
}

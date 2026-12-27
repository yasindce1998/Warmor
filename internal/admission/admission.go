// Package admission implements the WarmorPolicy validating admission webhook.
//
// It rejects invalid WarmorPolicy CREATE/UPDATE requests at apply time with
// the same renderer and compiler parser the controller and daemon use. It is
// not a Pod admission controller and does not evaluate spec.selector: policies
// carrying a selector are accepted with a warning because the controller
// still holds them Pending until per-workload execution ships.
package admission

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/yasindce1998/warmor/internal/controller"
)

const (
	// MaxReviewBytes bounds one AdmissionReview request body.
	MaxReviewBytes   = 1 << 20
	APIVersionV1     = "admission.k8s.io/v1"
	KindReview       = "AdmissionReview"
	RoutePath        = "/validate-warmor-io-v1alpha1-warmorpolicies"
	ClusterRoutePath = "/validate-warmor-io-v1alpha1-clusterwarmorpolicies"

	selectorWarning = "spec.selector is not evaluated yet: the policy remains Pending until per-workload selectors ship"
)

// AdmissionReview is the minimal admission.k8s.io/v1 wire shape this handler
// reads and writes. Unknown fields are ignored by encoding/json.
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion,omitempty"`
	Kind       string             `json:"kind,omitempty"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

// AdmissionRequest is the subset of an AdmissionRequest the webhook uses.
type AdmissionRequest struct {
	UID       string          `json:"uid"`
	Operation string          `json:"operation"`
	Namespace string          `json:"namespace,omitempty"`
	Name      string          `json:"name,omitempty"`
	Object    json.RawMessage `json:"object,omitempty"`
}

// AdmissionResponse is the subset of an AdmissionResponse the webhook sets.
type AdmissionResponse struct {
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Status   *Status  `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Status carries a user-facing denial message.
type Status struct {
	Code    int32  `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// Handler returns the admission HTTP handler for WarmorPolicy validation.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(w, r, false)
	})
}

// ClusterHandler returns the admission HTTP handler for ClusterWarmorPolicy validation.
func ClusterHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(w, r, true)
	})
}

func handle(w http.ResponseWriter, r *http.Request, clusterScoped bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxReviewBytes))
	if err != nil {
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}
	var review AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
		http.Error(w, "invalid admission review", http.StatusBadRequest)
		return
	}
	response := evaluate(review, clusterScoped)
	apiVersion := review.APIVersion
	if apiVersion == "" {
		apiVersion = APIVersionV1
	}
	out, err := json.Marshal(AdmissionReview{
		APIVersion: apiVersion,
		Kind:       KindReview,
		Response:   response,
	})
	if err != nil {
		http.Error(w, "encode admission response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func evaluate(review AdmissionReview, clusterScoped bool) *AdmissionResponse {
	req := review.Request
	resp := &AdmissionResponse{UID: req.UID}
	switch req.Operation {
	case "CREATE", "UPDATE":
	default:
		// The webhook is only registered for CREATE/UPDATE; allow any other
		// operation defensively rather than blocking unrelated verbs.
		resp.Allowed = true
		return resp
	}

	var cr controller.WarmorPolicy
	if len(req.Object) == 0 {
		resp.Status = denyStatus("WarmorPolicy object is required")
		return resp
	}
	if err := json.Unmarshal(req.Object, &cr); err != nil {
		resp.Status = denyStatus("WarmorPolicy object is not valid JSON")
		return resp
	}
	namespace := cr.Metadata.Namespace
	if namespace == "" {
		namespace = req.Namespace
	}
	name := cr.Metadata.Name
	if name == "" {
		name = req.Name
	}
	var err error
	if clusterScoped {
		err = controller.ValidateClusterPolicySpec(name, cr.Metadata.UID, cr.Spec)
	} else {
		err = controller.ValidatePolicySpec(namespace, name, cr.Metadata.UID, cr.Spec)
	}
	if err != nil {
		resp.Status = denyStatus(err.Error())
		return resp
	}
	resp.Allowed = true
	if cr.Spec.Selector != nil {
		resp.Warnings = append(resp.Warnings, selectorWarning)
	}
	return resp
}

func denyStatus(message string) *Status {
	if message == "" {
		message = "invalid WarmorPolicy"
	}
	// 422 Unprocessable Entity matches Kubernetes validation semantics.
	return &Status{Code: 422, Message: message}
}

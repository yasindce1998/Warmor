package controller

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/policymerge"
)

// ValidatePolicySpec validates a desired WarmorPolicy spec with the same
// renderer and compiler parser the controller and daemon use. It does not
// write status, publish, or evaluate spec.selector (selectors remain Pending
// and are reported separately by the admission handler). Returned errors are
// safe for admission responses: they name structural fields but do not echo
// condition operands or parser diagnostics.
func ValidatePolicySpec(namespace, name, uid string, spec WarmorPolicySpec) error {
	if namespace == "" || name == "" {
		return errors.New("policy namespace and name are required")
	}
	if uid == "" {
		// CREATE admission requests have no UID yet; the identity is only used
		// to namespace rendered variables/rule names, which never affect
		// semantic validation.
		uid = "pending"
	}
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return errors.New("policy spec is not valid JSON")
	}
	if len(specBytes) > maxSourceBytes || len(spec.Rules) > maxSourceRules {
		return fmt.Errorf("policy spec exceeds the source budget (maximum %d bytes and %d rules)", maxSourceBytes, maxSourceRules)
	}
	cr := &WarmorPolicy{
		Metadata: ObjectMeta{Namespace: namespace, Name: name, UID: uid},
		Spec:     spec,
	}
	rendered, err := renderPolicy(cr)
	if err != nil {
		// renderPolicy only reports structural field errors, never condition
		// operands.
		return err
	}
	yamlBytes, err := policymerge.Marshal(rendered)
	if err != nil {
		return errors.New("policy spec could not be rendered")
	}
	if _, err := compiler.Parse(yamlBytes); err != nil {
		// Parser diagnostics can contain policy operands or variable values;
		// keep admission messages value-free.
		return errors.New("policy spec failed validation: invalid conditions, operators, variables or temporal constraints")
	}
	return nil
}

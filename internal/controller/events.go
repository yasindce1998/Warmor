package controller

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"time"
)

type kubeEvent struct {
	APIVersion     string         `json:"apiVersion"`
	Kind           string         `json:"kind"`
	Metadata       ObjectMeta     `json:"metadata"`
	InvolvedObject eventObjectRef `json:"involvedObject"`
	Reason         string         `json:"reason"`
	Message        string         `json:"message"`
	Type           string         `json:"type"`
	Source         eventSource    `json:"source"`
	FirstTimestamp string         `json:"firstTimestamp"`
	LastTimestamp  string         `json:"lastTimestamp"`
	Count          int32          `json:"count"`
}

type eventObjectRef struct {
	APIVersion      string `json:"apiVersion"`
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

type eventSource struct {
	Component string `json:"component"`
}

// eventForStatusTransition derives a sanitized core/v1 Event from a status
// update. It uses only the controller's own sanitized condition reasons and
// messages, never raw policy operands or compiler stderr.
func eventForStatusTransition(cr *WarmorPolicy, eventNamespace string, desired *WarmorPolicyStatus, now time.Time) *kubeEvent {
	if cr == nil || desired == nil || cr.Metadata.Name == "" {
		return nil
	}
	clusterScoped := isClusterScoped(cr)
	if !clusterScoped && cr.Metadata.Namespace == "" {
		return nil
	}
	if eventNamespace == "" {
		eventNamespace = cr.Metadata.Namespace
	}
	if eventNamespace == "" {
		return nil
	}
	kind := KindWarmorPolicy
	if clusterScoped {
		kind = KindClusterWarmorPolicy
	}
	typ := "Normal"
	reason := desired.Phase
	message := fmt.Sprintf("%s phase transitioned to %s", kind, desired.Phase)

	findCond := func(condType string) (PolicyCondition, bool) {
		for _, cond := range desired.Conditions {
			if cond.Type == condType {
				return cond, true
			}
		}
		return PolicyCondition{}, false
	}

	switch desired.Phase {
	case PhaseActive:
		if cond, ok := findCond("Applied"); ok && cond.Reason != "" {
			reason = cond.Reason
			message = cond.Message
		}
	case PhasePublished:
		if cond, ok := findCond("Published"); ok && cond.Reason != "" {
			reason = cond.Reason
			message = cond.Message
		}
	case PhasePending:
		if cond, ok := findCond("Validated"); ok && cond.Reason == "SelectorNotSupported" {
			typ = "Warning"
			reason = cond.Reason
			message = cond.Message
		} else if cond, ok := findCond("Ready"); ok && cond.Reason != "" {
			reason = cond.Reason
			message = cond.Message
		}
	case PhaseError:
		typ = "Warning"
		for _, condType := range []string{"Validated", "Compiled", "Published", "Ready"} {
			if cond, ok := findCond(condType); ok && cond.Status == "False" && cond.Reason != "" {
				reason = cond.Reason
				message = cond.Message
				break
			}
		}
	default:
		return nil
	}

	ts := now.UTC().Format(time.RFC3339)
	eventName := fmt.Sprintf("%s.%d", cr.Metadata.Name, now.UTC().UnixNano())
	if len(eventName) > 253 {
		eventName = eventName[len(eventName)-253:]
	}
	return &kubeEvent{
		APIVersion: "v1",
		Kind:       "Event",
		Metadata: ObjectMeta{
			Name:      eventName,
			Namespace: eventNamespace,
		},
		InvolvedObject: eventObjectRef{
			APIVersion:      "warmor.io/v1alpha1",
			Kind:            kind,
			Namespace:       cr.Metadata.Namespace,
			Name:            cr.Metadata.Name,
			UID:             cr.Metadata.UID,
			ResourceVersion: cr.Metadata.ResourceVersion,
		},
		Reason:         reason,
		Message:        message,
		Type:           typ,
		Source:         eventSource{Component: "warmor-controller"},
		FirstTimestamp: ts,
		LastTimestamp:  ts,
		Count:          1,
	}
}

// emitStatusEvent posts a best-effort Kubernetes Event after a status change.
// Failures are logged and never fail policy reconciliation.
func (c *Controller) emitStatusEvent(ctx context.Context, cr *WarmorPolicy, desired *WarmorPolicyStatus) {
	if !c.opts.EmitEvents || c.kube == nil {
		return
	}
	evNS := cr.Metadata.Namespace
	if isClusterScoped(cr) {
		evNS = c.opts.ConfigMapNamespace
	}
	ev := eventForStatusTransition(cr, evNS, desired, c.now())
	if ev == nil {
		return
	}
	path := "/api/v1/namespaces/" + url.PathEscape(ev.Metadata.Namespace) + "/events"
	if err := c.kube.Create(ctx, path, ev, nil); err != nil {
		log.Printf("emit event for %s (%s): %v", sourceDisplayName(cr), ev.Reason, err)
	}
}

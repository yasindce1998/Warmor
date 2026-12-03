package deploy_test

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestDaemonPodDisruptionBudget(t *testing.T) {
	for _, doc := range renderChart(t, "controller.enabled=true") {
		if doc["kind"] == "PodDisruptionBudget" {
			t.Fatal("default chart should not install a daemon disruption budget")
		}
	}
	var budget, selector map[string]any
	for _, doc := range renderChart(t, "controller.enabled=true", "podDisruptionBudget.enabled=true", "podDisruptionBudget.minAvailable=2") {
		switch doc["kind"] {
		case "DaemonSet":
			selector = object(doc, "spec", "template", "metadata", "labels")
		case "PodDisruptionBudget":
			budget = object(doc, "spec")
		}
	}
	if budget["minAvailable"] != 2 || budget["maxUnavailable"] != nil {
		t.Fatalf("expected an absolute minimum of two daemon pods, got %v", budget)
	}
	if selector["component"] != "daemon" || !reflect.DeepEqual(object(budget, "selector", "matchLabels"), selector) {
		t.Fatalf("budget does not target exactly the release's daemon pods: %v", budget["selector"])
	}
	for _, legacy := range []string{"maxUnavailable=1", "minAvailable=50%"} {
		out, err := exec.Command("helm", "template", "invalid", "helm/warmor", "--set",
			"podDisruptionBudget.enabled=true", "--set", "podDisruptionBudget."+legacy).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "podDisruptionBudget") {
			t.Fatalf("expected rejection of %s: %v\n%s", legacy, err, out)
		}
	}
}

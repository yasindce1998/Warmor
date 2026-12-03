package deploy_test

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestNodeReceiptsDisabledByDefaultAndTrustGated(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	for _, doc := range renderChart(t, "controller.enabled=true") {
		encoded, _ := json.Marshal(doc)
		for _, forbidden := range []string{"tokenreviews", "receipt-token", "receipts-https", "--node-receipts"} {
			if strings.Contains(string(encoded), forbidden) {
				t.Fatalf("disabled receipts grant/mount/serve %s", forbidden)
			}
		}
	}
	for _, set := range []string{"controller.nodeReceipts.enabled=true", "controller.enabled=true,controller.nodeReceipts.enabled=true"} {
		if out, err := exec.Command("helm", "template", "invalid", "helm/warmor", "--set", set).CombinedOutput(); err == nil {
			t.Fatalf("untrusted receipts enabled:\n%s", out)
		}
	}
}

func TestNodeReceiptsLeastPrivilegeAndBoundTokenWiring(t *testing.T) {
	docs := renderChart(t, "controller.enabled=true", "controller.nodeReceipts.enabled=true", "controller.nodeReceipts.audience=warmor-receipts", "controller.nodeReceipts.tlsSecretName=receipt-tls", "controller.nodeReceipts.caConfigMapName=receipt-ca", "controller.nodeReceipts.requiredNodes[0]=node-a")
	reviewGrant, daemon, controller, service := false, false, false, false
	for _, doc := range docs {
		name, _ := object(doc, "metadata")["name"].(string)
		switch doc["kind"] {
		case "ClusterRole":
			if !strings.HasSuffix(name, "-node-receipts") {
				continue
			}
			rules := contractValue[[]interface{}](t, "receipt cluster rules", doc["rules"])
			if len(rules) != 2 {
				t.Fatal("unexpected cluster grant", rules)
			}
			for _, rule := range rules {
				r := contractValue[map[string]interface{}](t, "rule", rule)
				resources := fmtArgs(t, contractValue[[]interface{}](t, "resources", r["resources"]))
				verbs := fmtArgs(t, contractValue[[]interface{}](t, "verbs", r["verbs"]))
				if resources == "tokenreviews" && verbs == "create" {
					reviewGrant = true
				} else if resources == "nodes" && verbs == "get" && fmtArgs(t, contractValue[[]interface{}](t, "resourceNames", r["resourceNames"])) == "node-a" {
				} else {
					t.Fatalf("excess cluster permission %+v", r)
				}
			}
		case "ClusterRoleBinding":
			if object(doc, "roleRef")["name"] == "cluster-admin" || object(doc, "roleRef")["name"] == "system:auth-delegator" {
				t.Fatal("blanket auth delegation")
			}
		case "DaemonSet":
			spec := object(doc, "spec", "template", "spec")
			if spec["automountServiceAccountToken"] != false {
				t.Fatal("default API token mounted")
			}
			volumes := contractValue[[]interface{}](t, "daemon volumes", spec["volumes"])
			for _, raw := range volumes {
				v := contractValue[map[string]interface{}](t, "volume", raw)
				if v["name"] != "receipt-token" {
					continue
				}
				sources := contractValue[[]interface{}](t, "token projection", object(v, "projected")["sources"])
				projection := object(contractValue[map[string]interface{}](t, "projection", sources[0]), "serviceAccountToken")
				if projection["audience"] != "warmor-receipts" || projection["expirationSeconds"] != 600 {
					t.Fatal(projection)
				}
				daemon = true
			}
		case "Deployment":
			containers := contractValue[[]interface{}](t, "controller containers", object(doc, "spec", "template", "spec")["containers"])
			args := fmtArgs(t, contractValue[[]interface{}](t, "args", contractValue[map[string]interface{}](t, "container", containers[0])["args"]))
			for _, required := range []string{"--node-receipts", "--receipts-required-nodes=node-a", "--receipts-audience=warmor-receipts", "--receipts-tls-cert="} {
				if !strings.Contains(args, required) {
					t.Fatal("missing", required)
				}
			}
			controller = true
		case "Service":
			if strings.HasSuffix(name, "-controller-receipts") {
				if object(doc, "spec", "selector")["component"] != "controller" {
					t.Fatal("receipt service selects wrong pods")
				}
				service = true
			}
		}
	}
	if !reviewGrant || !daemon || !controller || !service {
		t.Fatalf("incomplete opt-in wiring review=%t daemon=%t controller=%t service=%t", reviewGrant, daemon, controller, service)
	}
}

func TestNodeReceiptsHostNetworkIngress(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	const source = "10.42.0.0/32"
	trust := []string{"controller.enabled=true", "controller.nodeReceipts.audience=warmor-receipts",
		"controller.nodeReceipts.tlsSecretName=receipt-tls", "controller.nodeReceipts.caConfigMapName=receipt-ca",
		"controller.nodeReceipts.requiredNodes[0]=node-a"}
	for _, tc := range []struct {
		name     string
		receipts bool
		sources  string
		want     []string
	}{
		{"default", true, "", nil},
		{"configured", true, "{" + source + ",fd00::42/128}", []string{source, "fd00::42/128"}},
		{"disabled", false, "{" + source + "}", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{}, trust...)
			if tc.receipts {
				args = append(args, "controller.nodeReceipts.enabled=true")
			}
			if tc.sources != "" {
				args = append(args, "controller.nodeReceipts.hostNetworkSourceCIDRs="+tc.sources)
			}
			var sources []string
			foundController, foundReceiptPort := false, false
			for _, doc := range renderChart(t, args...) {
				if doc["kind"] != "NetworkPolicy" {
					continue
				}
				component := object(doc, "spec", "podSelector", "matchLabels")["component"]
				foundController = foundController || component == "controller"
				for _, raw := range contractValue[[]any](t, "ingress", object(doc, "spec")["ingress"]) {
					rule := contractValue[map[string]any](t, "ingress rule", raw)
					ports := contractValue[[]any](t, "ports", rule["ports"])
					isReceiptPort := len(ports) == 1 && contractValue[map[string]any](t, "port", ports[0])["port"] == 9443
					if component == "controller" && isReceiptPort {
						foundReceiptPort = true
					}
					peers, _ := rule["from"].([]any)
					for _, rawPeer := range peers {
						peer := contractValue[map[string]any](t, "peer", rawPeer)
						if peer["ipBlock"] == nil {
							continue
						}
						if component != "controller" || !isReceiptPort {
							t.Fatalf("host-network source affected unrelated ingress: %v", rule)
						}
						sources = append(sources, contractValue[string](t, "source CIDR", object(peer, "ipBlock")["cidr"]))
					}
				}
			}
			if !foundController || foundReceiptPort != tc.receipts || strings.Join(sources, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("controller=%t, receipt port=%t, sources=%v; want sources=%v", foundController, foundReceiptPort, sources, tc.want)
			}
		})
	}
	args := []string{"template", "invalid", "helm/warmor"}
	for _, value := range append(trust, "controller.nodeReceipts.enabled=true", "controller.nodeReceipts.hostNetworkSourceCIDRs[0]=0.0.0.0/0") {
		args = append(args, "--set", value)
	}
	if out, err := exec.Command("helm", args...).CombinedOutput(); err == nil || !strings.Contains(string(out), "hostNetworkSourceCIDRs") {
		t.Fatalf("expected rejection of a broad receipt ingress range: %v\n%s", err, out)
	}
}

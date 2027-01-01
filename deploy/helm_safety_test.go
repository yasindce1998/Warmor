package deploy_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestHelmDefaultsToAudit(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is unavailable")
	}
	for _, tc := range []struct {
		name  string
		args  []string
		audit bool
	}{
		{"default", nil, true},
		{"controller", []string{"--set", "controller.enabled=true"}, true},
		{"explicit enforcement", []string{"--set", "daemon.auditMode=false,daemon.lsmEnforce=true,daemon.requireLSM=true,daemon.confirmNodeWidePolicy=true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"template", "safety", "helm/warmor"}, tc.args...)
			out, err := exec.Command("helm", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("helm: %v\n%s", err, out)
			}
			if got := strings.Contains(string(out), `- "-audit"`); got != tc.audit {
				t.Fatalf("rendered audit = %v, want %v", got, tc.audit)
			}
		})
	}
}

func renderChart(t *testing.T, sets ...string) []map[string]interface{} {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	args := []string{"template", "safety", "helm/warmor"}
	for _, set := range sets {
		args = append(args, "--set", set)
	}
	out, err := exec.Command("helm", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm: %v\n%s", err, out)
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	var docs []map[string]interface{}
	for {
		var doc map[string]interface{}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	return docs
}
func object(m map[string]interface{}, path ...string) map[string]interface{} {
	for _, key := range path {
		m, _ = m[key].(map[string]interface{})
	}
	return m
}
func fmtArgs(t *testing.T, args []interface{}) string {
	t.Helper()
	var out []string
	for _, a := range args {
		out = append(out, contractValue[string](t, "argument", a))
	}
	return strings.Join(out, " ")
}
func TestHelmScopedRuntimeAndMetrics(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, enforcing := range []bool{false, true} {
		sets := []string{"controller.enabled=true", "image.digest=" + digest, "controller.image.digest=" + digest, "hostPaths.cgroup=/node/cgroups", "hostPaths.cgroupMount=/host/cgroups"}
		if enforcing {
			sets = append(sets, "daemon.auditMode=false,daemon.lsmEnforce=true,daemon.requireLSM=true,daemon.confirmNodeWidePolicy=true")
		}
		for _, doc := range renderChart(t, sets...) {
			switch doc["kind"] {
			case "Service":
				if object(doc, "spec", "selector")["component"] != "daemon" {
					t.Fatal("metrics selects controller")
				}
			case "DaemonSet", "Deployment":
				spec := object(doc, "spec", "template", "spec")
				nodes := object(spec, "nodeSelector")
				if nodes["kubernetes.io/os"] != "linux" || nodes["kubernetes.io/arch"] != "amd64" {
					t.Fatal(nodes)
				}
				for _, item := range contractValue[[]interface{}](t, "containers", spec["containers"]) {
					c := contractValue[map[string]interface{}](t, "container", item)
					if !strings.HasSuffix(contractValue[string](t, "container image", c["image"]), "@"+digest) {
						t.Fatal(c["image"])
					}
					if doc["kind"] != "DaemonSet" {
						continue
					}
					if spec["automountServiceAccountToken"] != false {
						t.Fatal("agent gets API token")
					}
					text := fmtArgs(t, contractValue[[]interface{}](t, "container args", c["args"]))
					if !strings.Contains(text, "-cgroup-filter auto") || !strings.Contains(text, "-cgroup-root /host/cgroups") {
						t.Fatal(text)
					}
					caps := fmtArgs(t, contractValue[[]interface{}](t, "container capabilities", object(c, "securityContext", "capabilities")["add"]))
					if strings.Contains(caps, "KILL") != enforcing || strings.Contains(caps, "NET_ADMIN") {
						t.Fatal(caps)
					}
					mounted := false
					for _, item := range contractValue[[]interface{}](t, "container volumeMounts", c["volumeMounts"]) {
						m := contractValue[map[string]interface{}](t, "volume mount", item)
						if m["name"] == "host-cgroup" {
							mounted = m["mountPath"] == "/host/cgroups" && m["readOnly"] == true
						}
					}
					if !mounted {
						t.Fatal("discovery path differs from mount")
					}
				}
			}
		}
	}
}
func TestHelmNoUnusedAgentRBACAndDigestValidator(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	for _, doc := range renderChart(t, "image.digest="+digest) {
		if strings.Contains(contractValue[string](t, "kind", doc["kind"]), "Role") {
			t.Fatal("unused agent API permissions")
		}
		if doc["kind"] == "DaemonSet" {
			for _, item := range contractValue[[]interface{}](t, "initContainers", object(doc, "spec", "template", "spec")["initContainers"]) {
				if contractValue[map[string]interface{}](t, "init container", item)["image"] != "ghcr.io/yasindce1998/warmor@"+digest {
					t.Fatal("validator not pinned")
				}
			}
		}
	}
}
func TestHelmServerDeployment(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	sets := []string{
		"server.enabled=true", "server.tlsSecretName=server-tls", "server.jwtSecretName=server-jwt",
		"server.agentTLSSecretName=agent-tls", "server.image.digest=" + digest,
	}
	var foundDeployment, foundService, foundPVC, foundServerPolicy bool
	for _, doc := range renderChart(t, sets...) {
		switch doc["kind"] {
		case "Deployment":
			if object(doc, "metadata")["name"] != "safety-warmor-server" {
				t.Fatal(doc["metadata"])
			}
			foundDeployment = true
			if object(doc, "spec", "strategy")["type"] != "Recreate" || object(doc, "spec")["replicas"] != 1 {
				t.Fatal("server must be a single writer with Recreate strategy")
			}
			pod := object(doc, "spec", "template", "spec")
			if pod["automountServiceAccountToken"] != false {
				t.Fatal("server gets an API token")
			}
			containers := contractValue[[]interface{}](t, "containers", pod["containers"])
			c := contractValue[map[string]interface{}](t, "container", containers[0])
			if c["image"] != "ghcr.io/yasindce1998/warmor-server@"+digest {
				t.Fatalf("server image not pinned: %v", c["image"])
			}
			args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"]))
			for _, want := range []string{"-tls-cert", "-tls-key", "-ca-cert", "-state-file /var/lib/warmor-server/state.json", "-health-address :9090", "-metrics-port 9091"} {
				if !strings.Contains(args, want) {
					t.Fatalf("server args missing %q: %s", want, args)
				}
			}
			if strings.Contains(args, "-insecure") {
				t.Fatalf("server rendered insecure mode: %s", args)
			}
		case "Service":
			if object(doc, "metadata")["name"] == "safety-warmor-server" {
				foundService = true
				if object(doc, "spec", "selector")["component"] != "server" {
					t.Fatal("server Service selects the wrong pods")
				}
			}
		case "PersistentVolumeClaim":
			foundPVC = true
		case "NetworkPolicy":
			if object(doc, "metadata")["name"] == "safety-warmor-server" {
				foundServerPolicy = true
			}
		case "DaemonSet":
			pod := object(doc, "spec", "template", "spec")
			containers := contractValue[[]interface{}](t, "containers", pod["containers"])
			c := contractValue[map[string]interface{}](t, "container", containers[0])
			args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"]))
			for _, want := range []string{
				"-server https://safety-warmor-server.default.svc:8443", "-tls-ca /etc/warmor-server-tls/ca.crt",
				"-agent-id $(NODE_NAME)", "-policy /var/lib/warmor/policy.wasm", "-policy-fallback /etc/warmor/policy.wasm",
			} {
				if !strings.Contains(args, want) {
					t.Fatalf("daemon server args missing %q: %s", want, args)
				}
			}
		}
	}
	if !foundDeployment || !foundService || !foundPVC || !foundServerPolicy {
		t.Fatalf("server resources missing: deployment=%v service=%v pvc=%v networkpolicy=%v",
			foundDeployment, foundService, foundPVC, foundServerPolicy)
	}

	// Existing claim mode must not create a chart-owned PVC.
	for _, doc := range renderChart(t, append(sets, "server.state.existingClaim=preprovisioned")...) {
		if doc["kind"] == "PersistentVolumeClaim" {
			t.Fatal("chart created a PVC despite server.state.existingClaim")
		}
	}

	// Disabling metrics removes the server scrape annotation, arg and port.
	for _, doc := range renderChart(t, append(sets, "server.metricsPort=0")...) {
		if doc["kind"] != "Deployment" {
			continue
		}
		tmpl := object(doc, "spec", "template")
		meta := object(tmpl, "metadata")
		if ann, present := meta["annotations"]; present {
			t.Fatalf("metrics annotations present with metricsPort=0: %v", ann)
		}
		containers := contractValue[[]interface{}](t, "containers", object(tmpl, "spec")["containers"])
		c := contractValue[map[string]interface{}](t, "container", containers[0])
		if args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"])); strings.Contains(args, "-metrics-port") {
			t.Fatalf("metrics arg rendered with metricsPort=0: %s", args)
		}
	}

	// Pull secrets configured at the chart level apply to the server pod too.
	for _, doc := range renderChart(t, append(sets, "imagePullSecrets[0].name=regcred")...) {
		if doc["kind"] != "Deployment" {
			continue
		}
		pod := object(doc, "spec", "template", "spec")
		secrets := contractValue[[]interface{}](t, "imagePullSecrets", pod["imagePullSecrets"])
		if len(secrets) != 1 || contractValue[map[string]interface{}](t, "pull secret", secrets[0])["name"] != "regcred" {
			t.Fatalf("server imagePullSecrets not rendered: %v", pod["imagePullSecrets"])
		}
	}
}

func TestHelmLongNamesStayWithinDNSLabelLimit(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	longName := strings.Repeat("a", 63)
	controllerSets := []string{
		"fullnameOverride=" + longName,
		"controller.enabled=true",
		"controller.nodeReceipts.enabled=true",
		"controller.nodeReceipts.audience=fixture.test",
		"controller.nodeReceipts.tlsSecretName=receipt-tls",
		"controller.nodeReceipts.caConfigMapName=receipt-ca",
		"controller.nodeReceipts.requiredNodes={node-a}",
		"webhook.enabled=true",
		"webhook.port=9444",
		"webhook.existingSecret=webhook-tls",
		"webhook.caBundle=dGVzdC1jYQ==",
	}
	var receiptService, webhookService, daemonArgs string
	for _, doc := range renderChart(t, controllerSets...) {
		kind, _ := doc["kind"].(string)
		name := fmt.Sprint(object(doc, "metadata")["name"])
		if len(name) > 63 {
			t.Fatalf("%s name %q is %d chars, want <= 63", kind, name, len(name))
		}
		if kind == "Service" {
			switch {
			case strings.HasSuffix(name, "-controller-receipts"):
				receiptService = name
			case strings.HasSuffix(name, "-webhook"):
				webhookService = name
			}
		}
		if kind == "DaemonSet" {
			containers := contractValue[[]interface{}](t, "containers", object(doc, "spec", "template", "spec")["containers"])
			daemonArgs = fmtArgs(t, contractValue[[]interface{}](t, "args", contractValue[map[string]interface{}](t, "container", containers[0])["args"]))
		}
	}
	if receiptService == "" || webhookService == "" {
		t.Fatalf("suffixed Services missing: receipt=%q webhook=%q", receiptService, webhookService)
	}
	if !strings.Contains(daemonArgs, "--receipt-controller=https://"+receiptService+".default.svc:9443") {
		t.Fatalf("daemon receipt endpoint does not match rendered Service %q: %s", receiptService, daemonArgs)
	}

	serverSets := []string{
		"fullnameOverride=" + longName,
		"server.enabled=true",
		"server.tlsSecretName=server-tls",
		"server.jwtSecretName=server-jwt",
		"server.agentTLSSecretName=agent-tls",
	}
	var serverService, serverDaemonArgs string
	for _, doc := range renderChart(t, serverSets...) {
		kind, _ := doc["kind"].(string)
		name := fmt.Sprint(object(doc, "metadata")["name"])
		if len(name) > 63 {
			t.Fatalf("%s name %q is %d chars, want <= 63", kind, name, len(name))
		}
		if kind == "Service" && strings.HasSuffix(name, "-server") {
			serverService = name
		}
		if kind == "DaemonSet" {
			containers := contractValue[[]interface{}](t, "containers", object(doc, "spec", "template", "spec")["containers"])
			serverDaemonArgs = fmtArgs(t, contractValue[[]interface{}](t, "args", contractValue[map[string]interface{}](t, "container", containers[0])["args"]))
		}
	}
	if serverService == "" {
		t.Fatal("server Service missing")
	}
	if !strings.Contains(serverDaemonArgs, "-server https://"+serverService+".default.svc:8443") {
		t.Fatalf("daemon server endpoint does not match rendered Service %q: %s", serverService, serverDaemonArgs)
	}
}

func TestHelmAdmissionWebhook(t *testing.T) {
	base := []string{
		"controller.enabled=true", "webhook.enabled=true",
		"webhook.existingSecret=webhook-tls", "webhook.caBundle=dGVzdC1jYQ==",
	}
	var foundService, foundConfig, foundWebhookIngress bool
	for _, doc := range renderChart(t, base...) {
		switch doc["kind"] {
		case "Service":
			if object(doc, "metadata")["name"] == "safety-warmor-webhook" {
				foundService = true
				if object(doc, "spec", "selector")["component"] != "controller" {
					t.Fatal("webhook Service selects the wrong pods")
				}
			}
		case "NetworkPolicy":
			if object(doc, "metadata")["name"] != "safety-warmor-controller" {
				break
			}
			for _, item := range contractValue[[]interface{}](t, "ingress rules", object(doc, "spec")["ingress"]) {
				rule := contractValue[map[string]interface{}](t, "ingress rule", item)
				for _, portItem := range contractValue[[]interface{}](t, "ingress ports", rule["ports"]) {
					port := contractValue[map[string]interface{}](t, "ingress port", portItem)
					if fmt.Sprint(port["port"]) == "9443" {
						foundWebhookIngress = true
					}
				}
			}
		case "ValidatingWebhookConfiguration":
			foundConfig = true
			hooks := contractValue[[]interface{}](t, "webhooks", doc["webhooks"])
			hook := contractValue[map[string]interface{}](t, "webhook", hooks[0])
			if hook["failurePolicy"] != "Ignore" || hook["sideEffects"] != "None" {
				t.Fatalf("unexpected webhook defaults: %v", hook)
			}
			cc := object(hook, "clientConfig")
			if fmt.Sprint(object(cc, "service")["path"]) != "/validate-warmor-io-v1alpha1-warmorpolicies" {
				t.Fatalf("unexpected webhook path: %v", cc)
			}
			if cc["caBundle"] != "dGVzdC1jYQ==" {
				t.Fatalf("caBundle not rendered: %v", cc["caBundle"])
			}
		case "Deployment":
			pod := object(doc, "spec", "template", "spec")
			containers := contractValue[[]interface{}](t, "containers", pod["containers"])
			c := contractValue[map[string]interface{}](t, "container", containers[0])
			args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"]))
			if !strings.Contains(args, "--webhook") || !strings.Contains(args, "--webhook-tls-cert=/etc/warmor-webhook/tls.crt") {
				t.Fatalf("controller missing webhook args: %s", args)
			}
		}
	}
	if !foundService || !foundConfig || !foundWebhookIngress {
		t.Fatalf("webhook resources missing: service=%v config=%v networkPolicyIngress=%v", foundService, foundConfig, foundWebhookIngress)
	}

	var foundCertificate, foundAnnotation bool
	for _, doc := range renderChart(t, "controller.enabled=true", "webhook.enabled=true",
		"webhook.certManager.enabled=true", "webhook.certManager.issuerRef.name=internal-ca") {
		switch doc["kind"] {
		case "Certificate":
			foundCertificate = true
		case "ValidatingWebhookConfiguration":
			if fmt.Sprint(object(doc, "metadata", "annotations")["cert-manager.io/inject-ca-from"]) != "default/safety-warmor-webhook" {
				t.Fatalf("missing inject-ca-from annotation: %v", doc["metadata"])
			}
			foundAnnotation = true
		}
	}
	if !foundCertificate || !foundAnnotation {
		t.Fatalf("cert-manager webhook rendering incomplete: certificate=%v annotation=%v", foundCertificate, foundAnnotation)
	}
}

func TestHelmRejectsUnsafeAndInvalidValues(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	for _, set := range []string{
		"daemon.auditMode=false", "daemon.auditMode=false,daemon.confirmNodeWidePolicy=true,daemon.lsmEnforce=true",
		"daemon.lsmEnforce=true", "daemon.defaultDeny=true", "webhook.enabled=true", "image.digest=sha256:nope",
		"daemon.metricsPort=65536", "daemon.auditMode=not-a-bool", "daemon.cgroupReconcileInterval=0s",
		"daemon.cgroupFilter=autoo", "daemon.unusedOption=true", "policy.yaml=ignored",
		"controller.enabled=true,policy.existingConfigMap=external", "controller.watchAllNamespaces=true",
		"nodeSelector.kubernetes\\.io/os=windows", "nodeSelector.kubernetes\\.io/arch=arm64", "hostPaths.cgroupMount=relative",
		"server.enabled=true",
		"server.enabled=true,server.tlsSecretName=tls,server.jwtSecretName=jwt,server.agentTLSSecretName=agent,controller.enabled=true",
		"server.enabled=true,server.tlsSecretName=tls,server.jwtSecretName=jwt,server.agentTLSSecretName=agent,policy.existingConfigMap=external",
		"server.enabled=true,server.tlsSecretName=tls,server.jwtSecretName=jwt,server.agentTLSSecretName=agent,server.metricsPort=9090",
		"controller.enabled=true,webhook.enabled=true",
		"controller.enabled=true,webhook.enabled=true,webhook.existingSecret=tls",
		"controller.enabled=true,webhook.enabled=true,webhook.certManager.enabled=true",
		"controller.enabled=true,webhook.enabled=true,webhook.certManager.enabled=true,webhook.certManager.issuerRef.name=internal-ca,webhook.existingSecret=tls",
		"controller.enabled=true,webhook.enabled=true,webhook.existingSecret=tls,webhook.caBundle=dGVzdC1jYQ==,webhook.port=9091",
		"controller.enabled=true,webhook.enabled=true,webhook.existingSecret=tls,webhook.caBundle=dGVzdC1jYQ==,controller.nodeReceipts.enabled=true,controller.nodeReceipts.audience=fixture.test,controller.nodeReceipts.tlsSecretName=receipt-tls,controller.nodeReceipts.caConfigMapName=receipt-ca,controller.nodeReceipts.requiredNodes={node-a}",
	} {
		t.Run(set, func(t *testing.T) {
			out, err := exec.Command("helm", "template", "invalid", "helm/warmor", "--set", set).CombinedOutput()
			if err == nil {
				t.Fatalf("accepted %s\n%s", set, out)
			}
		})
	}
}

func TestHelmRenderedAgentArgumentsExist(t *testing.T) {
	flags := daemonFlags(t)
	for _, doc := range renderChart(t) {
		if doc["kind"] != "DaemonSet" {
			continue
		}
		spec := object(doc, "spec", "template", "spec")
		for _, kind := range []string{"containers", "initContainers"} {
			for _, item := range contractValue[[]interface{}](t, kind, spec[kind]) {
				c := contractValue[map[string]interface{}](t, kind+" entry", item)
				for _, value := range contractValue[[]interface{}](t, kind+" args", c["args"]) {
					arg := contractValue[string](t, "argument", value)
					if !strings.HasPrefix(arg, "-") {
						continue
					}
					name := strings.SplitN(strings.TrimLeft(arg, "-"), "=", 2)[0]
					if !flags[name] {
						t.Fatalf("rendered unknown daemon argument: %q", arg)
					}
				}
			}
		}
	}
}

func TestHelmSignedPublicationSeparatesSignerAndProjection(t *testing.T) {
	sets := []string{
		"controller.enabled=true", "controller.signedPublication.enabled=true",
		"controller.signedPublication.installationID=fixture", "controller.signedPublication.keyID=old",
		"controller.signedPublication.signingSecretName=fixture-key", "controller.signedPublication.controllerNode=writer",
		"controller.signedPublication.controllerHostPath=/var/lib/fixture-ledger", "controller.signedPublication.daemonHostPath=/var/lib/fixture-state",
		"controller.signedPublication.writerIdentity=assignment-a", "controller.signedPublication.configMapUID=fixture-cm-uid",
		"controller.nodeReceipts.enabled=true", "controller.nodeReceipts.audience=fixture.test",
		"controller.nodeReceipts.tlsSecretName=receipt-tls", "controller.nodeReceipts.caConfigMapName=receipt-ca",
		"controller.nodeReceipts.requiredNodes={writer,worker}",
	}
	foundFencedRole := false
	for _, doc := range renderChart(t, sets...) {
		kind := doc["kind"]
		if kind == "Role" && object(doc, "metadata")["name"] == "safety-warmor-controller" {
			for _, item := range contractValue[[]interface{}](t, "rules", doc["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				if fmt.Sprint(rule["resources"]) == "[configmaps]" {
					if fmt.Sprint(rule["resourceNames"]) != "[safety-warmor-signed-policy]" || fmt.Sprint(rule["verbs"]) != "[get update]" {
						t.Fatalf("fenced writer permission is too broad: %v", rule)
					}
					foundFencedRole = true
				}
			}
		}
		if kind != "DaemonSet" && kind != "Deployment" {
			continue
		}
		pod := object(doc, "spec", "template", "spec")
		containers := contractValue[[]interface{}](t, "containers", pod["containers"])
		c := contractValue[map[string]interface{}](t, "container", containers[0])
		args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"]))
		volumes := map[string]map[string]interface{}{}
		for _, item := range contractValue[[]interface{}](t, "volumes", pod["volumes"]) {
			v := contractValue[map[string]interface{}](t, "volume", item)
			volumes[contractValue[string](t, "volume name", v["name"])] = v
		}
		if kind == "Deployment" {
			if !strings.Contains(args, "--publication-writer=assignment-a") || !strings.Contains(args, "--publication-configmap-uid=fixture-cm-uid") {
				t.Fatalf("missing writer fence: %s", args)
			}
			if object(doc, "spec", "strategy")["type"] != "Recreate" || object(pod, "nodeSelector")["kubernetes.io/hostname"] != "writer" || !strings.Contains(args, "--configmap-name safety-warmor-signed-policy") || object(volumes["signing-key"], "secret")["secretName"] != "fixture-key" || object(volumes["signed-ledger"], "hostPath")["type"] != "Directory" {
				t.Fatalf("wrong signed writer contract: %s / %v", args, volumes)
			}
			continue
		}
		if volumes["signing-key"] != nil || volumes["signed-ledger"] != nil || volumes["receipt-token"] == nil || volumes["receipt-ca"] == nil || strings.Contains(args, "--receipt-manifest") || strings.Contains(" "+args+" ", " -policy ") || !strings.Contains(args, "--controller-publication-name=safety-warmor-signed-policy") {
			t.Fatalf("wrong signed daemon contract: %s / %v", args, volumes)
		}
		projection := object(volumes["effective-policy"], "configMap")
		items := contractValue[[]interface{}](t, "projection items", projection["items"])
		if projection["name"] != "safety-warmor-signed-policy" || len(items) != 2 || contractValue[map[string]interface{}](t, "WASM projection", items[0])["key"] != "policy.wasm" || contractValue[map[string]interface{}](t, "envelope projection", items[1])["key"] != "signed-publication.json" {
			t.Fatalf("unexpected signed projection: %v", projection)
		}
	}
	if !foundFencedRole {
		t.Fatal("missing fenced ConfigMap role")
	}
}

func TestHelmNetworkPolicySelectors(t *testing.T) {
	sets := []string{
		"controller.enabled=true",
		"webhook.enabled=true",
		"webhook.existingSecret=webhook-tls",
		"webhook.caBundle=dGVzdC1jYQ==",
		"networkPolicy.metricsFrom[0].namespaceSelector.matchLabels.name=monitoring",
		"networkPolicy.webhookFrom[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=kube-system",
		"networkPolicy.apiServerCIDRs[0]=10.96.0.1/32",
		"networkPolicy.daemonEgressCIDRs[0]=10.96.0.1/32",
	}
	var foundDaemon, foundController bool
	for _, doc := range renderChart(t, sets...) {
		if doc["kind"] != "NetworkPolicy" {
			continue
		}
		name := fmt.Sprint(object(doc, "metadata")["name"])
		spec := object(doc, "spec")
		switch name {
		case "safety-warmor":
			foundDaemon = true
			ingress := contractValue[[]interface{}](t, "daemon ingress", spec["ingress"])
			inRule := contractValue[map[string]interface{}](t, "daemon ingress[0]", ingress[0])
			if _, ok := inRule["from"]; !ok {
				t.Fatalf("daemon metrics ingress missing from selector: %v", inRule)
			}
			egress := contractValue[[]interface{}](t, "daemon egress", spec["egress"])
			foundCIDR := false
			for _, item := range egress {
				rule := contractValue[map[string]interface{}](t, "daemon egress rule", item)
				if _, ok := rule["to"]; ok && strings.Contains(fmt.Sprint(rule["to"]), "10.96.0.1/32") {
					foundCIDR = true
				}
			}
			if !foundCIDR {
				t.Fatalf("daemon egress missing daemonEgressCIDRs restriction: %v", egress)
			}
		case "safety-warmor-controller":
			foundController = true
			ingress := contractValue[[]interface{}](t, "controller ingress", spec["ingress"])
			if len(ingress) < 2 {
				t.Fatalf("expected metrics and webhook ingress rules, got %d", len(ingress))
			}
			metricsRule := contractValue[map[string]interface{}](t, "controller metrics rule", ingress[0])
			if !strings.Contains(fmt.Sprint(metricsRule["from"]), "monitoring") {
				t.Fatalf("controller metrics ingress missing metricsFrom: %v", metricsRule)
			}
			webhookRule := contractValue[map[string]interface{}](t, "controller webhook rule", ingress[1])
			if !strings.Contains(fmt.Sprint(webhookRule["from"]), "kube-system") {
				t.Fatalf("controller webhook ingress missing webhookFrom: %v", webhookRule)
			}
			egress := contractValue[[]interface{}](t, "controller egress", spec["egress"])
			foundCIDR := false
			for _, item := range egress {
				rule := contractValue[map[string]interface{}](t, "controller egress rule", item)
				if _, ok := rule["to"]; ok && strings.Contains(fmt.Sprint(rule["to"]), "10.96.0.1/32") {
					foundCIDR = true
				}
			}
			if !foundCIDR {
				t.Fatalf("controller egress missing apiServerCIDRs restriction: %v", egress)
			}
		}
	}
	if !foundDaemon || !foundController {
		t.Fatalf("missing NetworkPolicies: daemon=%v controller=%v", foundDaemon, foundController)
	}
}

func TestHelmControllerAlertRules(t *testing.T) {
	extractAlerts := func(docs []map[string]interface{}) map[string]bool {
		alerts := map[string]bool{}
		for _, doc := range docs {
			if doc["kind"] != "PrometheusRule" {
				continue
			}
			groups := contractValue[[]interface{}](t, "groups", object(doc, "spec")["groups"])
			group := contractValue[map[string]interface{}](t, "group", groups[0])
			for _, item := range contractValue[[]interface{}](t, "rules", group["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				alerts[fmt.Sprint(rule["alert"])] = true
			}
		}
		return alerts
	}

	standalone := extractAlerts(renderChart(t, "alerting.enabled=true"))
	if standalone["WarmorControllerNotReady"] || standalone["WarmorControllerReconcileErrors"] || standalone["WarmorControllerReconcileStale"] {
		t.Fatalf("controller alerts should not render when controller is disabled: %v", standalone)
	}
	if !standalone["WarmorDaemonDown"] {
		t.Fatalf("expected daemon alerts when alerting.enabled=true: %v", standalone)
	}

	withController := extractAlerts(renderChart(t, "alerting.enabled=true", "controller.enabled=true"))
	for _, want := range []string{"WarmorControllerNotReady", "WarmorControllerReconcileErrors", "WarmorControllerReconcileStale"} {
		if !withController[want] {
			t.Fatalf("missing controller alert %s: %v", want, withController)
		}
	}
}

func TestChartMetadataAndCRDCELRules(t *testing.T) {
	chartRaw, err := os.ReadFile("helm/warmor/Chart.yaml")
	if err != nil {
		t.Fatalf("read Chart.yaml: %v", err)
	}
	chartText := string(chartRaw)
	for _, want := range []string{`appVersion: "0.4.2"`, "artifacthub.io/category: security", "artifacthub.io/license: Apache-2.0"} {
		if !strings.Contains(chartText, want) {
			t.Fatalf("Chart.yaml missing %q", want)
		}
	}
	crdRaw, err := os.ReadFile("helm/warmor/crds/warmorpolicy-crd.yaml")
	if err != nil {
		t.Fatalf("read warmorpolicy-crd.yaml: %v", err)
	}
	crdText := string(crdRaw)
	for _, want := range []string{"x-kubernetes-validations:", "size(self.name) > 0", "self.rules.all(r, size(r.name) > 0)"} {
		if !strings.Contains(crdText, want) {
			t.Fatalf("CRD missing CEL validation %q", want)
		}
	}
}

func TestHelmControllerLeaderElection(t *testing.T) {
	sets := []string{
		"controller.enabled=true",
		"controller.replicas=2",
		"controller.leaderElection.enabled=true",
		"controller.leaderElection.leaseDuration=20s",
		"controller.leaderElection.renewDeadline=12s",
		"controller.leaderElection.retryPeriod=3s",
	}
	var foundLeaseRBAC, foundDeployment bool
	for _, doc := range renderChart(t, sets...) {
		switch doc["kind"] {
		case "Role":
			if object(doc, "metadata")["name"] != "safety-warmor-controller" {
				continue
			}
			for _, item := range contractValue[[]interface{}](t, "rules", doc["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				if fmt.Sprint(rule["apiGroups"]) == "[coordination.k8s.io]" && fmt.Sprint(rule["resources"]) == "[leases]" {
					foundLeaseRBAC = fmt.Sprint(rule["verbs"]) == "[get create update]"
				}
			}
		case "Deployment":
			foundDeployment = true
			spec := object(doc, "spec")
			if spec["replicas"] != 2 || object(spec, "strategy")["type"] != "RollingUpdate" {
				t.Fatalf("unexpected HA deployment spec: replicas=%v strategy=%v", spec["replicas"], spec["strategy"])
			}
			pod := object(spec, "template", "spec")
			c := contractValue[map[string]interface{}](t, "container", contractValue[[]interface{}](t, "containers", pod["containers"])[0])
			args := fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"]))
			for _, want := range []string{
				"--leader-election",
				"--leader-election-namespace=default",
				"--leader-election-name=safety-warmor-leader",
				"--leader-election-lease-duration=20s",
				"--leader-election-renew-deadline=12s",
				"--leader-election-retry-period=3s",
			} {
				if !strings.Contains(args, want) {
					t.Fatalf("controller args missing %q: %s", want, args)
				}
			}
		}
	}
	if !foundLeaseRBAC || !foundDeployment {
		t.Fatalf("missing HA resources: leaseRBAC=%v deployment=%v", foundLeaseRBAC, foundDeployment)
	}

	// Default single-writer mode must not grant Lease RBAC.
	for _, doc := range renderChart(t, "controller.enabled=true") {
		if doc["kind"] == "Role" && object(doc, "metadata")["name"] == "safety-warmor-controller" {
			for _, item := range contractValue[[]interface{}](t, "rules", doc["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				if fmt.Sprint(rule["resources"]) == "[leases]" {
					t.Fatalf("default single-writer Role should not grant leases: %v", rule)
				}
			}
		}
	}

	// Invalid combinations must fail template rendering.
	for _, bad := range []struct {
		name string
		sets []string
	}{
		{"replicas without leader election", []string{"controller.enabled=true", "controller.replicas=2"}},
		{"leader election with signed publication", []string{
			"controller.enabled=true", "controller.leaderElection.enabled=true",
			"controller.signedPublication.enabled=true",
			"controller.signedPublication.installationID=inst",
			"controller.signedPublication.keyID=k1",
			"controller.signedPublication.signingSecretName=sk",
			"controller.signedPublication.controllerNode=node-a",
			"controller.signedPublication.controllerHostPath=/var/lib/warmor/c",
			"controller.signedPublication.daemonHostPath=/var/lib/warmor/d",
		}},
		{"multiple replicas with node receipts", []string{
			"controller.enabled=true", "controller.replicas=2", "controller.leaderElection.enabled=true",
			"controller.nodeReceipts.enabled=true", "controller.nodeReceipts.audience=a",
			"controller.nodeReceipts.tlsSecretName=t", "controller.nodeReceipts.caConfigMapName=c",
			"controller.nodeReceipts.requiredNodes[0]=n1",
		}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			args := append([]string{"template", "safety", "helm/warmor"}, func() []string {
				var out []string
				for _, s := range bad.sets {
					out = append(out, "--set", s)
				}
				return out
			}()...)
			if out, err := exec.Command("helm", args...).CombinedOutput(); err == nil {
				t.Fatalf("expected helm template failure for %s, got success:\n%s", bad.name, out)
			}
		})
	}
}

func TestHelmControllerEmitEvents(t *testing.T) {
	var foundRole, foundClusterRole, foundArg bool
	for _, doc := range renderChart(t,
		"controller.enabled=true",
		"controller.emitEvents=true",
		"controller.watchAllNamespaces=true",
		"daemon.confirmNodeWidePolicy=true",
	) {
		switch doc["kind"] {
		case "Role", "ClusterRole":
			for _, item := range contractValue[[]interface{}](t, "rules", doc["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				if fmt.Sprint(rule["resources"]) == "[events]" && fmt.Sprint(rule["verbs"]) == "[create]" {
					if doc["kind"] == "Role" {
						foundRole = true
					} else {
						foundClusterRole = true
					}
				}
			}
		case "Deployment":
			pod := object(doc, "spec", "template", "spec")
			c := contractValue[map[string]interface{}](t, "container", contractValue[[]interface{}](t, "containers", pod["containers"])[0])
			if strings.Contains(fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"])), "--emit-events") {
				foundArg = true
			}
		}
	}
	if !foundRole || !foundClusterRole || !foundArg {
		t.Fatalf("missing emitEvents wiring: role=%v clusterRole=%v arg=%v", foundRole, foundClusterRole, foundArg)
	}
}

func TestHelmDropSysAdmin(t *testing.T) {
	capsFor := func(sets ...string) []string {
		for _, doc := range renderChart(t, sets...) {
			if doc["kind"] != "DaemonSet" {
				continue
			}
			pod := object(doc, "spec", "template", "spec")
			c := contractValue[map[string]interface{}](t, "container", contractValue[[]interface{}](t, "containers", pod["containers"])[0])
			raw := contractValue[[]interface{}](t, "caps", object(c, "securityContext", "capabilities")["add"])
			out := make([]string, len(raw))
			for i, v := range raw {
				out[i] = fmt.Sprint(v)
			}
			return out
		}
		t.Fatal("DaemonSet not rendered")
		return nil
	}

	def := strings.Join(capsFor(), ",")
	if !strings.Contains(def, "SYS_ADMIN") || !strings.Contains(def, "BPF") || !strings.Contains(def, "PERFMON") {
		t.Fatalf("default caps unexpected: %s", def)
	}
	minimal := strings.Join(capsFor("daemon.dropSysAdmin=true", "daemon.auditMode=false", "daemon.confirmNodeWidePolicy=true"), ",")
	if strings.Contains(minimal, "SYS_ADMIN") {
		t.Fatalf("SYS_ADMIN should be dropped when dropSysAdmin=true: %s", minimal)
	}
	for _, want := range []string{"BPF", "PERFMON", "KILL"} {
		if !strings.Contains(minimal, want) {
			t.Fatalf("minimal enforce caps missing %s: %s", want, minimal)
		}
	}
}

func TestHelmClusterPolicies(t *testing.T) {
	clusterRoleCount := 0
	foundCWP, foundWP, foundArg, foundWebhookRule := false, false, false, false
	for _, doc := range renderChart(t,
		"controller.enabled=true",
		"controller.clusterPolicies.enabled=true",
		"controller.watchAllNamespaces=true",
		"daemon.confirmNodeWidePolicy=true",
		"webhook.enabled=true",
		"webhook.existingSecret=webhook-tls",
		"webhook.caBundle=dGVzdC1jYQ==",
	) {
		switch doc["kind"] {
		case "ClusterRole":
			clusterRoleCount++
			for _, item := range contractValue[[]interface{}](t, "rules", doc["rules"]) {
				rule := contractValue[map[string]interface{}](t, "rule", item)
				if fmt.Sprint(rule["resources"]) == "[clusterwarmorpolicies]" {
					foundCWP = true
				}
				if fmt.Sprint(rule["resources"]) == "[warmorpolicies]" {
					foundWP = true
				}
			}
		case "Deployment":
			pod := object(doc, "spec", "template", "spec")
			c := contractValue[map[string]interface{}](t, "container", contractValue[[]interface{}](t, "containers", pod["containers"])[0])
			if strings.Contains(fmtArgs(t, contractValue[[]interface{}](t, "args", c["args"])), "--cluster-policies") {
				foundArg = true
			}
		case "ValidatingWebhookConfiguration":
			hooks := contractValue[[]interface{}](t, "webhooks", doc["webhooks"])
			for _, h := range hooks {
				hm := contractValue[map[string]interface{}](t, "webhook", h)
				if fmt.Sprint(hm["name"]) == "clusterwarmorpolicies.warmor.io" {
					foundWebhookRule = true
				}
			}
		}
	}
	if clusterRoleCount != 1 || !foundCWP || !foundWP || !foundArg || !foundWebhookRule {
		t.Fatalf("unexpected clusterPolicies rendering: clusterRoles=%d cwp=%v wp=%v arg=%v webhook=%v",
			clusterRoleCount, foundCWP, foundWP, foundArg, foundWebhookRule)
	}

	for _, bad := range []struct {
		name string
		sets []string
	}{
		{"without controller", []string{"controller.clusterPolicies.enabled=true"}},
		{"with nodeReceipts", []string{
			"controller.enabled=true", "controller.clusterPolicies.enabled=true",
			"controller.nodeReceipts.enabled=true", "controller.nodeReceipts.audience=a",
			"controller.nodeReceipts.tlsSecretName=t", "controller.nodeReceipts.caConfigMapName=c",
			"controller.nodeReceipts.requiredNodes[0]=n1",
		}},
		{"with signedPublication", []string{
			"controller.enabled=true", "controller.clusterPolicies.enabled=true",
			"controller.signedPublication.enabled=true",
			"controller.signedPublication.installationID=inst",
			"controller.signedPublication.keyID=k1",
			"controller.signedPublication.signingSecretName=sk",
			"controller.signedPublication.controllerNode=node-a",
			"controller.signedPublication.controllerHostPath=/var/lib/warmor/c",
			"controller.signedPublication.daemonHostPath=/var/lib/warmor/d",
		}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			args := []string{"template", "safety", "helm/warmor"}
			for _, s := range bad.sets {
				args = append(args, "--set", s)
			}
			if out, err := exec.Command("helm", args...).CombinedOutput(); err == nil {
				t.Fatalf("expected helm template failure for %s, got success:\n%s", bad.name, out)
			}
		})
	}
}

func TestHelmControllerPodDisruptionBudget(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm unavailable")
	}
	foundPDB := false
	for _, doc := range renderChart(t,
		"controller.enabled=true",
		"controller.replicas=2",
		"controller.leaderElection.enabled=true",
		"controller.podDisruptionBudget.enabled=true",
	) {
		if doc["kind"] == "PodDisruptionBudget" && object(doc, "metadata")["name"] == "safety-warmor-controller" {
			spec := object(doc, "spec")
			sel := object(spec, "selector", "matchLabels")
			if fmt.Sprint(spec["minAvailable"]) != "1" || sel["component"] != "controller" {
				t.Fatalf("unexpected controller PDB spec: %+v", spec)
			}
			foundPDB = true
		}
	}
	if !foundPDB {
		t.Fatal("expected controller PodDisruptionBudget when controller.podDisruptionBudget.enabled=true and replicas=2")
	}

	for _, bad := range []struct {
		name string
		sets []string
	}{
		{"without controller", []string{"controller.podDisruptionBudget.enabled=true"}},
		{"single replica", []string{"controller.enabled=true", "controller.replicas=1", "controller.podDisruptionBudget.enabled=true"}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			args := []string{"template", "safety", "helm/warmor"}
			for _, s := range bad.sets {
				args = append(args, "--set", s)
			}
			if out, err := exec.Command("helm", args...).CombinedOutput(); err == nil {
				t.Fatalf("expected helm template failure for %s, got success:\n%s", bad.name, out)
			}
		})
	}
}

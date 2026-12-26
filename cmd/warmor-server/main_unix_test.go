//go:build !windows

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/crypto"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// freeAddr reserves an ephemeral loopback port and releases it for the server.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// runServer runs main() in-process, calls probe once the server is listening,
// then sends SIGTERM to this process (which main's handler intercepts) and
// waits for main to return. It returns the captured log output.
func runServer(t *testing.T, probe func(addr string), extraArgs ...string) string {
	t.Helper()
	addr := freeAddr(t)
	logs := &syncBuffer{}

	oldArgs := os.Args
	os.Args = append([]string{"warmor-server", "-addr", addr}, extraArgs...)
	resetFlags()
	log.SetOutput(logs)
	defer func() {
		os.Args = oldArgs
		log.SetOutput(os.Stderr)
		resetFlags()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		main()
	}()

	// "listening" is logged after main has installed its signal handler,
	// so SIGTERM below is guaranteed to be intercepted.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "policy server listening on "+addr) {
		if time.Now().After(deadline) {
			t.Fatalf("server did not start; logs:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait for the socket to accept connections.
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server not accepting on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if probe != nil {
		probe(addr)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("main did not return after SIGTERM; logs:\n%s", logs.String())
	}
	return logs.String()
}

func TestServer_PlainHTTPWithJWT(t *testing.T) {
	logs := runServer(t, func(addr string) {
		for _, path := range []string{"/api/v1/admin/agents", "/api/v1/policy?agent_id=a", "/api/v1/policy/wasm?policy_id=p"} {
			resp, err := http.Get("http://" + addr + path)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("GET %s without token: status %d, want 401", path, resp.StatusCode)
			}
		}
	}, "-insecure", "-jwt-secret", "s3cret")

	assertContains(t, "logs", logs, "JWT auth enabled", "shutting down policy server")
	if strings.Contains(logs, "mTLS enabled") {
		t.Errorf("mTLS should be off:\n%s", logs)
	}
}

func TestServer_JWTSecretFromEnv(t *testing.T) {
	t.Setenv("WARMOR_JWT_SECRET", "from-env")
	logs := runServer(t, func(addr string) {
		resp, err := http.Get("http://" + addr + "/api/v1/admin/agents")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", resp.StatusCode)
		}
	}, "-insecure")
	assertContains(t, "logs", logs, "JWT auth enabled")
}

// With neither JWT nor mTLS the server must not start unless --insecure.
func TestServer_InsecureFlag(t *testing.T) {
	logs := runServer(t, func(addr string) {
		resp, err := http.Get("http://" + addr + "/api/v1/admin/agents")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status %d, want 200", resp.StatusCode)
		}
	}, "-insecure")
	assertContains(t, "logs", logs, "INSECURE MODE")
}

func TestServer_StateFileSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	logs := runServer(t, func(addr string) {
		resp, err := http.Post("http://"+addr+"/api/v1/register", "application/json", strings.NewReader(`{"id":"persisted-node","labels":{"env":"prod"}}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("registration status: %d", resp.StatusCode)
		}
		req, err := http.NewRequest(http.MethodPut, "http://"+addr+"/api/v1/admin/agents/persisted-node/labels", strings.NewReader(`{"labels":{"role":"edge"}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("set labels status: %d", resp.StatusCode)
		}
	}, "-insecure", "-state-file", path)
	assertContains(t, "logs", logs, "durable policy state")
	runServer(t, func(addr string) {
		resp, err := http.Get("http://" + addr + "/api/v1/admin/agents")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var agents []struct {
			ID             string            `json:"id"`
			Labels         map[string]string `json:"labels"`
			ReportedLabels map[string]string `json:"reported_labels"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&agents); err != nil {
			t.Fatal(err)
		}
		if len(agents) != 1 || agents[0].ID != "persisted-node" || agents[0].Labels["role"] != "edge" || agents[0].Labels["env"] != "" || agents[0].ReportedLabels["env"] != "prod" {
			t.Fatalf("state not restored: %+v", agents)
		}
	}, "-insecure", "-state-file", path)
}

func TestServer_VerifyKey(t *testing.T) {
	sk, err := crypto.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := sk.MarshalPublicKey()
	dir := t.TempDir()
	pubFile := filepath.Join(dir, "signing.pub")
	policyDir := filepath.Join(dir, "policies")
	if err := os.Mkdir(policyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		pubFile: pubPEM,
		filepath.Join(policyDir, "unsigned.wasm"):   []byte("u"),
		filepath.Join(policyDir, "signed.wasm"):     []byte("s"),
		filepath.Join(policyDir, "signed.wasm.sig"): sk.SignPolicyFile([]byte("s")),
	} {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	post := func(addr, body string) int {
		resp, err := http.Post("http://"+addr+"/api/v1/admin/policies", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	logs := runServer(t, func(addr string) {
		if got := post(addr, `{"id":"u","wasm_path":"unsigned.wasm"}`); got != http.StatusUnprocessableEntity {
			t.Errorf("unsigned upload: status %d, want 422", got)
		}
		if got := post(addr, `{"id":"s","wasm_path":"signed.wasm"}`); got != http.StatusCreated {
			t.Errorf("signed upload: status %d, want 201", got)
		}
	}, "-insecure", "-policy-dir", policyDir, "-verify-key", pubFile)
	assertContains(t, "logs", logs, "policy uploads must be signed")
}

type pki struct {
	caCert, serverCert, serverKey      string
	caPEM, clientCertPEM, clientKeyPEM []byte
}

func writePKI(t *testing.T) pki {
	t.Helper()
	dir := t.TempDir()
	ca, err := crypto.GenerateCA(crypto.CertConfig{CommonName: "test-ca"})
	if err != nil {
		t.Fatal(err)
	}
	sCert, sKey, err := ca.IssueCert(crypto.CertConfig{CommonName: "server", IPs: []net.IP{net.ParseIP("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	cCert, cKey, err := ca.IssueCert(crypto.CertConfig{CommonName: "client"})
	if err != nil {
		t.Fatal(err)
	}
	p := pki{
		caCert:     filepath.Join(dir, "ca.crt"),
		serverCert: filepath.Join(dir, "server.crt"),
		serverKey:  filepath.Join(dir, "server.key"),
		caPEM:      ca.CertPEM, clientCertPEM: cCert, clientKeyPEM: cKey,
	}
	for path, data := range map[string][]byte{p.caCert: ca.CertPEM, p.serverCert: sCert, p.serverKey: sKey} {
		if err := crypto.WritePEM(path, data); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestServer_MTLS(t *testing.T) {
	p := writePKI(t)
	logs := runServer(t, func(addr string) {
		cfg, err := crypto.NewClientTLSConfig(p.clientCertPEM, p.clientKeyPEM, p.caPEM)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
		resp, err := client.Post("https://"+addr+"/api/v1/register", "application/json", strings.NewReader(`{"id":"client"}`))
		if err != nil {
			t.Fatalf("mTLS register: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("mTLS register status %d, want 200", resp.StatusCode)
		}
		// A client cert alone does not grant admin access.
		resp, err = client.Get("https://" + addr + "/api/v1/admin/agents")
		if err != nil {
			t.Fatalf("mTLS GET: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("admin over mTLS without JWT: status %d, want 401", resp.StatusCode)
		}

		// A client without a certificate must be rejected.
		noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs}}, Timeout: 5 * time.Second}
		if resp, err := noCert.Get("https://" + addr + "/api/v1/admin/agents"); err == nil {
			resp.Body.Close()
			t.Error("request without client cert should fail")
		}
	}, "-ca-cert", p.caCert, "-tls-cert", p.serverCert, "-tls-key", p.serverKey, "-state-file", filepath.Join(t.TempDir(), "state.json"))

	assertContains(t, "logs", logs, "mTLS enabled", "(mTLS)")
}

// --tls-cert/--tls-key without --ca-cert serves TLS without client auth, so
// a JWT secret is required.
func TestServer_TLSWithoutClientAuth(t *testing.T) {
	p := writePKI(t)
	logs := runServer(t, func(addr string) {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(p.caPEM)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 5 * time.Second}
		resp, err := client.Post("https://"+addr+"/api/v1/register", "application/json", strings.NewReader(`{"id":"a1"}`))
		if err != nil {
			t.Fatalf("TLS register: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("register without token: status %d, want 401", resp.StatusCode)
		}
		// Plaintext must not be served on the TLS port (Go answers it with 400).
		if resp, err := http.Get("http://" + addr + "/api/v1/admin/agents"); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("plaintext request on TLS port: status %d, want 400", resp.StatusCode)
			}
		}
	}, "-tls-cert", p.serverCert, "-tls-key", p.serverKey, "-jwt-secret", "s3cret", "-state-file", filepath.Join(t.TempDir(), "state.json"))
	assertContains(t, "logs", logs, "TLS enabled", "(TLS)")
}

// SIGTERM must wait for an in-flight request to finish draining before main
// returns and the caller closes the store.
func TestServer_ShutdownWaitsForInflightRequest(t *testing.T) {
	addr := freeAddr(t)
	logs := &syncBuffer{}
	oldArgs := os.Args
	os.Args = append([]string{"warmor-server", "-addr", addr}, "-insecure")
	resetFlags()
	log.SetOutput(logs)
	defer func() {
		os.Args = oldArgs
		log.SetOutput(os.Stderr)
		resetFlags()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		main()
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "policy server listening on "+addr) {
		if time.Now().After(deadline) {
			t.Fatalf("server did not start; logs:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()
	body := `{"id":"inflight"}` + strings.Repeat(" ", 100-len(`{"id":"inflight"}`))
	req := "POST /api/v1/register HTTP/1.1\r\nHost: " + addr +
		"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n" + body[:5]
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	// Let the server accept the connection and enter the handler, which is
	// now waiting for the rest of the request body.
	time.Sleep(100 * time.Millisecond)

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitForLog := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "shutting down policy server...") {
		if time.Now().After(waitForLog) {
			t.Fatalf("shutdown did not start; logs:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatalf("main exited before in-flight request drained; logs:\n%s", logs.String())
	case <-time.After(100 * time.Millisecond):
	}

	if _, err := conn.Write([]byte(body[5:])); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("main did not drain and exit; logs:\n%s", logs.String())
	}
}

func TestServer_Failures(t *testing.T) {
	p := writePKI(t)
	missing := filepath.Join(t.TempDir(), "missing.pem")
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing tls cert", []string{"-ca-cert", p.caCert, "-tls-cert", missing, "-tls-key", p.serverKey}, "read tls cert"},
		{"missing tls key", []string{"-ca-cert", p.caCert, "-tls-cert", p.serverCert, "-tls-key", missing}, "read tls key"},
		{"missing ca", []string{"-ca-cert", missing, "-tls-cert", p.serverCert, "-tls-key", p.serverKey}, "read ca cert"},
		{"bad keypair", []string{"-ca-cert", p.caCert, "-tls-cert", garbage, "-tls-key", p.serverKey}, "configure mTLS"},
		{"bad addr", []string{"-addr", "127.0.0.1:notaport", "-insecure"}, "policy server:"},
		{"no auth", nil, "refusing to start without authentication"},
		{"jwt plaintext", []string{"-jwt-secret", "x"}, "refusing plaintext transport"},
		{"missing state", []string{"-tls-cert", p.serverCert, "-tls-key", p.serverKey, "-jwt-secret", "x"}, "--state-file is required"},
		{"bad state directory", []string{"-insecure", "-state-file", filepath.Join(missing, "state.json")}, "open policy state"},
		{"bad state limit", []string{"-insecure", "-state-max-agents", "-1"}, "state resource limits must be positive"},
		{"tls without ca or jwt", []string{"-tls-cert", p.serverCert, "-tls-key", p.serverKey}, "refusing to start without authentication"},
		{"only tls cert", []string{"-tls-cert", p.serverCert, "-jwt-secret", "x"}, "--tls-cert and --tls-key must be given together"},
		{"only tls key", []string{"-tls-key", p.serverKey, "-jwt-secret", "x"}, "--tls-cert and --tls-key must be given together"},
		{"only ca", []string{"-ca-cert", p.caCert}, "--tls-cert and --tls-key must be given together"},
		{"ca and cert without key", []string{"-ca-cert", p.caCert, "-tls-cert", p.serverCert}, "--tls-cert and --tls-key must be given together"},
		{"tls-only bad keypair", []string{"-tls-cert", garbage, "-tls-key", p.serverKey, "-jwt-secret", "x"}, "configure TLS"},
		{"policy dir missing", []string{"-insecure", "-policy-dir", missing}, "is not a directory"},
		{"verify key missing", []string{"-insecure", "-verify-key", missing}, "--verify-key"},
		{"verify key garbage", []string{"-insecure", "-verify-key", garbage}, "--verify-key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := runChild(t, nil, tt.args...)
			if r.code != 1 {
				t.Errorf("exit = %d, want 1 (stderr: %s)", r.code, r.stderr)
			}
			assertContains(t, "stderr", r.stderr, tt.want)
		})
	}
}

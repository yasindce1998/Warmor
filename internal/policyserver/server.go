package policyserver

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yasindce1998/warmor/internal/crypto"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/drift"
	"github.com/yasindce1998/warmor/internal/metrics"
	"github.com/yasindce1998/warmor/pkg/controlplane"
)

// Server is the central policy management HTTP server.
type Server struct {
	store           *Store
	rollouts        *RolloutManager
	containers      *containerStore
	drift           *drift.Detector
	httpServer      *http.Server
	addr            string
	staleCheck      time.Duration
	tlsConfig       *tls.Config
	jwtSecret       []byte
	jwt             *jwtIssuer
	insecure        bool
	policyDir       string
	assignmentTrust assignment.Trust
	telemetry       *TelemetryStore
	healthAddr      string
	healthServer    *http.Server

	// ready is local process readiness for the optional health listener:
	// Start succeeded and the server has not begun shutting down. It is not
	// fleet health, policy activation, or a durability guarantee.
	ready atomic.Bool

	// Background loop lifecycle; stopped by Shutdown.
	staleInterval time.Duration
	loopMu        sync.Mutex
	stopped       bool
	stop          chan struct{}
	loops         sync.WaitGroup
}

// ServerConfig configures the policy management server.
type ServerConfig struct {
	// AssignmentTrust enables the externally signed deployment relay/upload
	// API. Only PUBLIC assignment grants are configured, separate from VerifyKey.
	AssignmentTrust assignment.Trust
	Addr            string
	StaleThreshold  time.Duration
	// TLSConfig enables TLS. If it verifies client certificates (mTLS), a
	// verified certificate authenticates agent and container runtime calls.
	TLSConfig *tls.Config
	// JWTSecret enables bearer-token authentication. Admin endpoints are
	// only reachable with an admin token.
	JWTSecret []byte
	// Insecure allows serving without any authentication when neither
	// JWTSecret nor mTLS is configured. Development only.
	Insecure bool
	// PolicyDir is the only directory admin requests may load WASM from.
	// If empty, policies cannot be created or updated over the API.
	PolicyDir string
	// VerifyKey, if set, makes the server refuse policy uploads without a
	// detached signature that verifies against it. Signatures are always
	// served to agents when present; agents verify them independently.
	VerifyKey ed25519.PublicKey
	// DriftThreshold is the z-score threshold for fleet drift anomalies
	// computed from fingerprints in agent heartbeats (0 = library default).
	DriftThreshold float64
	// Store injects an already-opened store; the caller owns its lifecycle.
	Store *Store
	// Telemetry enables opt-in, report-only acknowledged aggregate collection.
	// The caller owns its lifecycle; nil leaves the existing protocol unchanged.
	// AssignmentTrust disables telemetry attribution/report verdicts: the legacy
	// assignment domain does not prove authorization for signed deployments.
	Telemetry *TelemetryStore
	// HealthAddr optionally enables a plain-HTTP listener serving /health and
	// /ready for Kubernetes probes. Empty disables it. It serves no policy or
	// admin data and must still be protected by network policy.
	HealthAddr string
}

// NewServer creates a policy management server.
func NewServer(cfg ServerConfig) *Server {
	if cfg.Addr == "" {
		cfg.Addr = ":8443"
	}
	if cfg.StaleThreshold <= 0 {
		cfg.StaleThreshold = 90 * time.Second
	}

	store := cfg.Store
	if store == nil {
		store = NewStore()
	}
	if cfg.VerifyKey != nil {
		store.SetVerifyKey(cfg.VerifyKey)
	}
	s := &Server{
		store:           store,
		telemetry:       cfg.Telemetry,
		rollouts:        NewRolloutManager(store),
		addr:            cfg.Addr,
		staleCheck:      cfg.StaleThreshold,
		containers:      newContainerStore(store),
		drift:           drift.NewDetector(drift.DetectorConfig{Threshold: cfg.DriftThreshold}),
		tlsConfig:       cfg.TLSConfig,
		jwtSecret:       cfg.JWTSecret,
		insecure:        cfg.Insecure,
		policyDir:       cfg.PolicyDir,
		assignmentTrust: cloneAssignmentTrust(cfg.AssignmentTrust),
		healthAddr:      cfg.HealthAddr,

		staleInterval: 30 * time.Second,
		stop:          make(chan struct{}),
	}
	if len(cfg.JWTSecret) > 0 {
		s.jwt = newJWTIssuerFromSecret(cfg.JWTSecret)
	}

	mux := http.NewServeMux()

	// Agent-facing endpoints (mTLS client cert or agent token). Every response
	// advertises the protocol version so an agent can detect a control plane
	// that speaks an incompatible contract.
	mux.HandleFunc(controlplane.RouteRegister, advertiseProtocol(s.requireAgent(s.handleRegister)))
	mux.HandleFunc(controlplane.RouteHeartbeat, advertiseProtocol(s.requireAgent(s.handleHeartbeat)))
	mux.HandleFunc(controlplane.RoutePolicy, advertiseProtocol(s.requireAgent(s.handleGetPolicy)))
	mux.HandleFunc(controlplane.RoutePolicyWASM, advertiseProtocol(s.requireAgent(s.handleGetWASM)))
	mux.HandleFunc(controlplane.RouteTelemetrySession, advertiseProtocol(s.requireAgent(s.handleTelemetrySession)))
	mux.HandleFunc(controlplane.RouteAdminTelemetry, s.requireJWT(s.handleTelemetryReport))
	mux.HandleFunc(controlplane.RouteDeployment, advertiseProtocol(s.requireAgent(s.handleGetDeployment)))

	// Container runtime endpoints (mTLS client cert or runtime token)
	mux.HandleFunc(controlplane.RouteContainersBind, advertiseProtocol(s.requireRuntime(s.handleContainerBind)))
	mux.HandleFunc(controlplane.RouteContainersPrefix, advertiseProtocol(s.requireRuntime(s.handleContainerDelete)))

	// Admin endpoints (admin token)
	mux.HandleFunc(controlplane.RouteAdminPolicies, s.requireJWT(s.handleAdminPolicies))
	mux.HandleFunc(controlplane.RouteAdminDeployments, s.requireJWT(s.handleAdminDeployment))
	mux.HandleFunc(controlplane.RouteAdminPolicyPrefix, s.requireJWT(s.handleAdminPolicy))
	mux.HandleFunc(controlplane.RouteAdminAgents, s.requireJWT(s.handleAdminAgents))
	mux.HandleFunc(controlplane.RouteAdminAgentPrefix, s.requireJWT(s.handleAdminAgent))
	mux.HandleFunc(controlplane.RouteAdminRollouts, s.requireJWT(s.handleAdminRollouts))
	mux.HandleFunc(controlplane.RouteAdminRolloutPrefix, s.requireJWT(s.handleAdminRollout))
	mux.HandleFunc(controlplane.RouteAdminDrift, s.requireJWT(s.handleAdminDrift))

	s.httpServer = &http.Server{
		Addr:         cfg.Addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	return s
}

// Store returns the underlying store for direct manipulation in tests.
func (s *Server) Store() *Store {
	return s.store
}

// Handler returns the server's HTTP handler, including authentication.
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// advertiseProtocol marks agent-facing responses with the version of the
// wire contract they implement. The value is informational: agents must keep
// working when they do not recognise it, and servers must not gate requests
// on the agent's declared version.
func advertiseProtocol(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(controlplane.HeaderProtocolVersion, controlplane.ProtocolVersionString)
		next(w, r)
	}
}

// Rollouts returns the rollout manager.
func (s *Server) Rollouts() *RolloutManager {
	return s.rollouts
}

// healthMux serves unauthenticated local liveness and readiness probes. It
// exposes no fleet, policy or admin state.
func (s *Server) healthMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !s.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}

// Start begins listening and serving. Blocks until shutdown. It refuses to
// serve without authentication unless the server is in insecure mode.
func (s *Server) Start() error {
	if err := s.checkAuthConfig(); err != nil {
		return err
	}
	if len(s.jwtSecret) == 0 {
		if s.mtlsEnabled() {
			log.Printf("WARNING: no JWT secret configured; admin API is disabled")
		} else {
			log.Printf("WARNING: INSECURE MODE: policy server API is unauthenticated; do not use in production")
		}
	}

	s.loopMu.Lock()
	if s.stopped {
		s.loopMu.Unlock()
		return nil
	}
	var healthListener net.Listener
	if s.healthAddr != "" {
		ln, err := net.Listen("tcp", s.healthAddr)
		if err != nil {
			s.loopMu.Unlock()
			return fmt.Errorf("listen health: %w", err)
		}
		healthListener = ln
		s.healthServer = &http.Server{
			Handler:           s.healthMux(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       time.Minute,
		}
	}
	healthServer := s.healthServer
	s.loops.Add(1)
	s.loopMu.Unlock()
	if healthServer != nil {
		go func() {
			if err := healthServer.Serve(healthListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("policy server health listener: %v", err)
			}
		}()
	}
	s.ready.Store(true)
	defer func() {
		s.ready.Store(false)
		if healthServer != nil {
			_ = healthServer.Close()
		}
	}()
	go s.staleLoop()

	if s.tlsConfig != nil {
		s.httpServer.TLSConfig = s.tlsConfig
		mode := "TLS"
		if s.mtlsEnabled() {
			mode = "mTLS"
		}
		log.Printf("policy server listening on %s (%s)", s.addr, mode)
		if err := s.httpServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			return err
		}
	} else {
		log.Printf("policy server listening on %s", s.addr)
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			return err
		}
	}
	return nil
}

// Shutdown gracefully stops the server and its background loops.
func (s *Server) Shutdown(ctx context.Context) error {
	s.ready.Store(false)
	s.loopMu.Lock()
	if !s.stopped {
		s.stopped = true
		close(s.stop)
	}
	healthServer := s.healthServer
	s.loopMu.Unlock()

	err := s.httpServer.Shutdown(ctx)
	if healthServer != nil {
		if herr := healthServer.Shutdown(ctx); herr != nil && err == nil {
			err = herr
		}
	}
	s.loops.Wait()
	return err
}

func (s *Server) staleLoop() {
	defer s.loops.Done()
	ticker := time.NewTicker(s.staleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.store.MarkStaleAgents(s.staleCheck)
			// Fingerprints of agents that stopped reporting expire twice as
			// slowly as the agent itself goes stale, so a briefly flaky
			// agent is not dropped from the fleet comparison.
			s.drift.PruneStale(time.Now().Add(-2 * s.staleCheck))
			s.updateDriftMetrics()
		}
	}
}

// updateDriftMetrics republishes the drift gauges from the detector's
// current state. Called from the stale loop, not per heartbeat, so the
// cost is bounded regardless of fleet size or heartbeat rate.
func (s *Server) updateDriftMetrics() {
	status := s.drift.Status()
	anomalies := 0
	for _, st := range status {
		anomalies += st.Anomalies
	}
	metrics.SetDrift(len(status), anomalies)
}

// --- Agent endpoints ---

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, controlplane.MaxAgentRequestBodyBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.ID == "" {
		http.Error(w, "id is required", http.StatusBadRequest)
		return
	}
	if !authorizeAgent(w, r, req.ID) {
		return
	}

	agent, err := s.store.RegisterAgentChecked(&req)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, ErrInvalidLabels) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req HeartbeatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, controlplane.MaxAgentRequestBodyBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !authorizeAgent(w, r, req.AgentID) {
		return
	}

	// The fingerprint (if any) is validated before the heartbeat is
	// recorded, so a malformed one fails loudly instead of poisoning the
	// fleet comparison.
	if req.Fingerprint != nil {
		// Validate the authenticated identity, not the untrusted body identity.
		req.Fingerprint.AgentID = req.AgentID
		if err := s.drift.Validate(req.Fingerprint); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	if err := s.store.HeartbeatRevision(req); err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, errAgentNotRegistered) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	// A telemetry failure never fabricates, rolls back or replaces the durable
	// revision acknowledgement. Retrying an already committed snapshot is safe.
	if s.telemetry != nil {
		if err := s.telemetry.observeAcknowledgement(req); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	if req.Telemetry != nil {
		if err := s.ingestHeartbeatTelemetry(r, req); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}

	if req.Fingerprint != nil {
		if err := s.drift.Submit(req.Fingerprint); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	// Return the agent's current policy assignment via rollout-aware resolution
	agent, _ := s.store.GetAgent(req.AgentID)
	assignment := s.rollouts.ResolvePolicy(req.AgentID, agent.Labels)
	if assignment == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "policy": "none"})
		return
	}
	writeJSON(w, http.StatusOK, assignment)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	agentID := r.URL.Query().Get(controlplane.QueryAgentID)
	if agentID == "" {
		http.Error(w, "agent_id required", http.StatusBadRequest)
		return
	}
	if !authorizeAgent(w, r, agentID) {
		return
	}

	agent, ok := s.store.GetAgent(agentID)
	if !ok {
		http.Error(w, "agent not registered", http.StatusNotFound)
		return
	}

	assignment := s.rollouts.ResolvePolicy(agentID, agent.Labels)
	if assignment == nil {
		http.Error(w, "no matching policy", http.StatusNotFound)
		return
	}
	if err := s.attachTelemetryAssignment(r, agentID, assignment); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}

	w.Header().Set(RevisionIdentityHeader, "1")
	// A version alone is ambiguous across policies. Legacy clients receive
	// 200 rather than a potentially incorrect not-modified response.
	ifVersion := r.URL.Query().Get(controlplane.QueryIfVersion)
	if ifVersion != "" {
		v, err := strconv.ParseInt(ifVersion, 10, 64)
		if err == nil && assignment.Telemetry == nil && v == assignment.Version &&
			r.URL.Query().Get(controlplane.QueryIfPolicyID) == assignment.PolicyID &&
			r.URL.Query().Get(controlplane.QueryIfHash) == assignment.WASMHash {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	writeJSON(w, http.StatusOK, assignment)
}

func (s *Server) handleGetWASM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	policyID := r.URL.Query().Get(controlplane.QueryPolicyID)
	if policyID == "" {
		http.Error(w, "policy_id required", http.StatusBadRequest)
		return
	}

	// Without a version the active one is served; agents pass the version
	// from their assignment so rollout cohorts get the right binary.
	var version int64
	if vs := r.URL.Query().Get(controlplane.QueryVersion); vs != "" {
		v, err := strconv.ParseInt(vs, 10, 64)
		if err != nil || v <= 0 {
			http.Error(w, "invalid version", http.StatusBadRequest)
			return
		}
		version = v
	}
	// An agent may only download its current assignment. Admins and
	// explicit insecure development servers retain revision inspection.
	p, authenticated := r.Context().Value(principalKey{}).(authenticatedPrincipal)
	if !authenticated {
		unauthorized(w, "authenticated agent identity required")
		return
	}
	if !p.admin {
		agent, found := s.store.GetAgent(p.subject)
		if !found {
			http.Error(w, "agent not registered", http.StatusForbidden)
			return
		}
		a := s.rollouts.ResolvePolicy(p.subject, agent.Labels)
		if a == nil || a.PolicyID != policyID || (version != 0 && version != a.Version) {
			http.Error(w, "policy revision is not assigned to this agent", http.StatusForbidden)
			return
		}
		version = a.Version
	}
	data, sig, ok := s.store.GetSignedWASM(policyID, version)
	if !ok {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}

	// The signature travels with the module it covers so an agent can never
	// pair bytes and signature from different versions.
	if sig != nil {
		w.Header().Set(SignatureHeader, base64.StdEncoding.EncodeToString(sig))
	}
	w.Header().Set("Content-Type", "application/wasm")
	_, _ = w.Write(data)
}

// --- Admin endpoints ---

func (s *Server) handleAdminPolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policies := s.store.ListPolicies()
		writeJSON(w, http.StatusOK, policies)

	case http.MethodPost:
		var req struct {
			Policy
			// Signature is an optional detached signature (base64) for
			// the WASM; otherwise <wasm_path>.sig is used if present.
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		p := req.Policy
		if p.ID == "" || p.WASMPath == "" {
			http.Error(w, "id and wasm_path required", http.StatusBadRequest)
			return
		}
		path, err := s.resolveWASMPath(p.WASMPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sig, err := s.uploadSignature(path, req.Signature)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.CreateSignedPolicy(&p, path, sig); err != nil {
			http.Error(w, err.Error(), uploadErrorStatus(err, http.StatusConflict))
			return
		}
		writeJSON(w, http.StatusCreated, &p)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, controlplane.RouteAdminPolicyPrefix)
	if id == "" {
		http.Error(w, "policy id required", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		p, ok := s.store.GetPolicy(id)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, p)

	case http.MethodPut:
		var req struct {
			WASMPath string `json:"wasm_path"`
			// Stage uploads the version without activating it, for use as
			// a rollout target.
			Stage bool `json:"stage"`
			// Signature is an optional detached signature (base64); see
			// the POST handler.
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if _, ok := s.store.GetPolicy(id); !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		path, err := s.resolveWASMPath(req.WASMPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sig, err := s.uploadSignature(path, req.Signature)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.AddVersion(id, path, sig, !req.Stage); err != nil {
			http.Error(w, err.Error(), uploadErrorStatus(err, http.StatusNotFound))
			return
		}
		p, _ := s.store.GetPolicy(id)
		writeJSON(w, http.StatusOK, p)

	case http.MethodDelete:
		if err := s.store.DeletePolicy(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	agents := s.store.ListAgents()
	writeJSON(w, http.StatusOK, agents)
}

func (s *Server) handleAdminAgent(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, controlplane.RouteAdminAgentPrefix)
	id, ok := strings.CutSuffix(rest, "/labels")
	if !ok || id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Labels map[string]string `json:"labels"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, controlplane.MaxAgentRequestBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	agent, err := s.store.SetAgentLabels(id, req.Labels)
	if err != nil {
		status := http.StatusServiceUnavailable
		switch {
		case errors.Is(err, ErrAgentNotFound):
			status = http.StatusNotFound
		case errors.Is(err, ErrInvalidLabels):
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleAdminRollouts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rollouts := s.rollouts.ListRollouts()
		writeJSON(w, http.StatusOK, rollouts)

	case http.MethodPost:
		var cfg RolloutConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if cfg.ID == "" || cfg.PolicyID == "" {
			http.Error(w, "id and policy_id required", http.StatusBadRequest)
			return
		}
		state, err := s.rollouts.CreateRollout(cfg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusCreated, state)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminRollout(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, controlplane.RouteAdminRolloutPrefix)
	if id == "" {
		http.Error(w, "rollout id required", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		state, ok := s.rollouts.GetRollout(id)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, state)

	case http.MethodPut:
		var req struct {
			Percentage int `json:"percentage"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := s.rollouts.UpdatePercentage(id, req.Percentage); err != nil {
			http.Error(w, err.Error(), rolloutErrorStatus(err))
			return
		}
		state, _ := s.rollouts.GetRollout(id)
		writeJSON(w, http.StatusOK, state)

	case http.MethodDelete:
		if err := s.rollouts.AbortRollout(id); err != nil {
			http.Error(w, err.Error(), rolloutErrorStatus(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// uploadSignature returns the detached signature for an uploaded policy:
// the request's base64 signature if given, else the contents of
// <wasm>.sig next to the resolved WASM file (confined to the policy
// directory like the WASM itself), else nil.
func (s *Server) uploadSignature(wasmPath, inline string) ([]byte, error) {
	if inline != "" {
		return crypto.DecodePolicySignature([]byte(inline))
	}
	sigPath, err := s.resolveWASMPath(crypto.PolicySignaturePath(wasmPath))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("signature: %w", err)
	}
	data, err := crypto.ReadFileLimited(sigPath, crypto.MaxPolicySignatureFileSize)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return data, nil
}

// uploadErrorStatus maps a policy upload error to an HTTP status:
// signature problems are the client's fault (422), anything else gets
// fallback.
func uploadErrorStatus(err error, fallback int) int {
	if errors.Is(err, crypto.ErrPolicyUnsigned) || errors.Is(err, crypto.ErrPolicySignatureInvalid) {
		return http.StatusUnprocessableEntity
	}
	return fallback
}

func rolloutErrorStatus(err error) int {
	if errors.Is(err, ErrRolloutNotActive) {
		return http.StatusConflict
	}
	return http.StatusNotFound
}

// resolveWASMPath confines an admin-supplied wasm_path to the configured
// policy directory. Relative paths are taken relative to that directory;
// symlinks are resolved before the containment check.
func (s *Server) resolveWASMPath(p string) (string, error) {
	if s.policyDir == "" {
		return "", errors.New("server has no policy directory configured")
	}
	root, err := filepath.EvalSymlinks(s.policyDir)
	if err != nil {
		return "", fmt.Errorf("policy directory: %w", err)
	}
	if root, err = filepath.Abs(root); err != nil {
		return "", fmt.Errorf("policy directory: %w", err)
	}

	candidate := p
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("wasm_path: %w", err)
	}
	if resolved, err = filepath.Abs(resolved); err != nil {
		return "", fmt.Errorf("wasm_path: %w", err)
	}

	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("wasm_path %q is outside the policy directory", p)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("wasm_path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("wasm_path %q is not a regular file", p)
	}
	return resolved, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

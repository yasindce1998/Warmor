package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"time"

	"github.com/yasindce1998/warmor/internal/kube"
)

const (
	// k8sMicroTimeFormat matches Kubernetes metav1.MicroTime JSON encoding.
	k8sMicroTimeFormat = "2006-01-02T15:04:05.000000Z07:00"

	DefaultLeaseName     = "warmor-controller-leader"
	DefaultLeaseDuration = 15 * time.Second
	DefaultRenewDeadline = 10 * time.Second
	DefaultRetryPeriod   = 2 * time.Second
)

// LeaderElectionConfig configures coordination.k8s.io/v1 Lease leader election
// using the repository's minimal HTTP Kubernetes client.
type LeaderElectionConfig struct {
	Namespace     string
	Name          string
	Identity      string
	LeaseDuration time.Duration
	RenewDeadline time.Duration
	RetryPeriod   time.Duration

	// OnStartedLeading is called when leadership is acquired or lost (with false).
	OnLeadingChanged func(isLeader bool)
	// now is stubbed in tests.
	now func() time.Time
}

// Validate checks leader election identity, object names, and timing bounds.
func (c LeaderElectionConfig) Validate() error {
	if c.Namespace == "" {
		return errors.New("leader election namespace is required")
	}
	if c.Name == "" {
		return errors.New("leader election lease name is required")
	}
	if c.Identity == "" {
		return errors.New("leader election identity is required")
	}
	if c.LeaseDuration <= 0 || c.RenewDeadline <= 0 || c.RetryPeriod <= 0 {
		return errors.New("leader election durations must be positive")
	}
	if c.RenewDeadline >= c.LeaseDuration {
		return fmt.Errorf("leader election renew deadline (%s) must be less than lease duration (%s)", c.RenewDeadline, c.LeaseDuration)
	}
	if c.RetryPeriod >= c.RenewDeadline {
		return fmt.Errorf("leader election retry period (%s) must be less than renew deadline (%s)", c.RetryPeriod, c.RenewDeadline)
	}
	return nil
}

type leaseObject struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   ObjectMeta `json:"metadata"`
	Spec       leaseSpec  `json:"spec"`
}

type leaseSpec struct {
	HolderIdentity       string `json:"holderIdentity,omitempty"`
	LeaseDurationSeconds int32  `json:"leaseDurationSeconds,omitempty"`
	AcquireTime          string `json:"acquireTime,omitempty"`
	RenewTime            string `json:"renewTime,omitempty"`
	LeaseTransitions     int32  `json:"leaseTransitions,omitempty"`
}

func leasePath(namespace, name string) string {
	return "/apis/coordination.k8s.io/v1/namespaces/" + url.PathEscape(namespace) + "/leases/" + url.PathEscape(name)
}

func leaseCollectionPath(namespace string) string {
	return "/apis/coordination.k8s.io/v1/namespaces/" + url.PathEscape(namespace) + "/leases"
}

func formatMicroTime(t time.Time) string {
	return t.UTC().Format(k8sMicroTimeFormat)
}

func parseMicroTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func leaseExpired(l *leaseObject, now time.Time) bool {
	if l.Spec.HolderIdentity == "" {
		return true
	}
	renew, ok := parseMicroTime(l.Spec.RenewTime)
	if !ok {
		return true
	}
	dur := time.Duration(l.Spec.LeaseDurationSeconds) * time.Second
	if dur <= 0 {
		return true
	}
	return !now.Before(renew.Add(dur))
}

func (c LeaderElectionConfig) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c LeaderElectionConfig) notify(isLeader bool) {
	if c.OnLeadingChanged != nil {
		c.OnLeadingChanged(isLeader)
	}
}

// RunWithLeaderElection acquires a Kubernetes Lease and invokes run with a
// context that is canceled immediately if leadership is lost or ctx ends.
// If leadership is lost while ctx is still live, RunWithLeaderElection returns
// an error so the process can exit cleanly (or let Kubernetes restart it) rather
// than risking concurrent writes from stale state.
func RunWithLeaderElection(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig, run func(context.Context) error) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if client == nil {
		return errors.New("leader election requires a Kubernetes client")
	}
	cfg.notify(false)

	lease, err := acquireLease(ctx, client, cfg)
	if err != nil {
		return err
	}
	log.Printf("acquired leader lease %s/%s as %s", cfg.Namespace, cfg.Name, cfg.Identity)
	cfg.notify(true)

	leaderCtx, cancelLeader := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() {
		runDone <- run(leaderCtx)
	}()

	lostErr := renewLeaseLoop(ctx, client, cfg, lease)
	cfg.notify(false)
	cancelLeader()
	runErr := <-runDone

	if ctx.Err() != nil {
		// Graceful shutdown: release the lease immediately so a standby can
		// take over without waiting for leaseDurationSeconds.
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := releaseLease(releaseCtx, client, cfg, lease); err != nil {
			log.Printf("release leader lease %s/%s: %v", cfg.Namespace, cfg.Name, err)
		}
		return ctx.Err()
	}
	if lostErr != nil {
		return lostErr
	}
	return runErr
}

func acquireLease(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig) (*leaseObject, error) {
	for {
		lease, err := tryAcquireOrCreate(ctx, client, cfg)
		if err == nil {
			return lease, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		timer := time.NewTimer(cfg.RetryPeriod)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

var errLeaseHeld = errors.New("leader lease held by another replica")

func tryAcquireOrCreate(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig) (*leaseObject, error) {
	reqCtx, cancel := context.WithTimeout(ctx, cfg.RetryPeriod)
	defer cancel()

	var current leaseObject
	err := client.Get(reqCtx, leasePath(cfg.Namespace, cfg.Name), &current)
	now := cfg.clock()
	if kube.IsNotFound(err) {
		ts := formatMicroTime(now)
		created := &leaseObject{
			APIVersion: "coordination.k8s.io/v1",
			Kind:       "Lease",
			Metadata: ObjectMeta{
				Name:      cfg.Name,
				Namespace: cfg.Namespace,
			},
			Spec: leaseSpec{
				HolderIdentity:       cfg.Identity,
				LeaseDurationSeconds: int32(cfg.LeaseDuration.Seconds()),
				AcquireTime:          ts,
				RenewTime:            ts,
				LeaseTransitions:     0,
			},
		}
		var out leaseObject
		if err := client.Create(reqCtx, leaseCollectionPath(cfg.Namespace), created, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	if err != nil {
		return nil, err
	}

	isSelf := current.Spec.HolderIdentity == cfg.Identity
	if !isSelf && !leaseExpired(&current, now) {
		return nil, errLeaseHeld
	}
	ts := formatMicroTime(now)
	updated := current
	updated.APIVersion = "coordination.k8s.io/v1"
	updated.Kind = "Lease"
	if !isSelf {
		updated.Spec.AcquireTime = ts
		if current.Spec.HolderIdentity != "" {
			updated.Spec.LeaseTransitions = current.Spec.LeaseTransitions + 1
		}
	}
	updated.Spec.HolderIdentity = cfg.Identity
	updated.Spec.LeaseDurationSeconds = int32(cfg.LeaseDuration.Seconds())
	updated.Spec.RenewTime = ts

	var out leaseObject
	if err := client.Update(reqCtx, leasePath(cfg.Namespace, cfg.Name), &updated, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func renewLeaseLoop(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig, lease *leaseObject) error {
	lastOK := cfg.clock()
	ticker := time.NewTicker(cfg.RetryPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			updated, err := renewOnce(ctx, client, cfg, lease)
			if err == nil {
				*lease = *updated
				lastOK = cfg.clock()
				continue
			}
			if kube.IsConflict(err) || errors.Is(err, errLeaseLost) {
				return fmt.Errorf("lost leader lease %s/%s: %w", cfg.Namespace, cfg.Name, err)
			}
			if cfg.clock().Sub(lastOK) >= cfg.RenewDeadline {
				return fmt.Errorf("failed to renew leader lease %s/%s within %s: %w", cfg.Namespace, cfg.Name, cfg.RenewDeadline, err)
			}
			log.Printf("leader lease %s/%s renew failed (will retry): %v", cfg.Namespace, cfg.Name, err)
		}
	}
}

var errLeaseLost = errors.New("lease holder changed")

func renewOnce(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig, lease *leaseObject) (*leaseObject, error) {
	reqCtx, cancel := context.WithTimeout(ctx, cfg.RetryPeriod)
	defer cancel()

	// Refresh if needed on conflict? No: a 409 means another writer modified
	// the Lease, so we must fail fast and yield leadership.
	updated := *lease
	updated.APIVersion = "coordination.k8s.io/v1"
	updated.Kind = "Lease"
	if updated.Spec.HolderIdentity != cfg.Identity {
		return nil, errLeaseLost
	}
	updated.Spec.LeaseDurationSeconds = int32(cfg.LeaseDuration.Seconds())
	updated.Spec.RenewTime = formatMicroTime(cfg.clock())

	var out leaseObject
	if err := client.Update(reqCtx, leasePath(cfg.Namespace, cfg.Name), &updated, &out); err != nil {
		return nil, err
	}
	if out.Spec.HolderIdentity != cfg.Identity {
		return nil, errLeaseLost
	}
	return &out, nil
}

func releaseLease(ctx context.Context, client *kube.Client, cfg LeaderElectionConfig, lease *leaseObject) error {
	target := *lease
	for attempt := 0; attempt < 3; attempt++ {
		updated := target
		updated.APIVersion = "coordination.k8s.io/v1"
		updated.Kind = "Lease"
		updated.Spec.HolderIdentity = ""
		updated.Spec.LeaseDurationSeconds = 1
		updated.Spec.AcquireTime = ""
		updated.Spec.RenewTime = ""
		err := client.Update(ctx, leasePath(cfg.Namespace, cfg.Name), &updated, nil)
		if err == nil || kube.IsNotFound(err) {
			return nil
		}
		if !kube.IsConflict(err) {
			return err
		}
		// A canceled in-flight renewOnce PUT may have committed server-side,
		// advancing resourceVersion without returning the updated Lease. Re-read
		// and release only if we still own it.
		var current leaseObject
		if getErr := client.Get(ctx, leasePath(cfg.Namespace, cfg.Name), &current); getErr != nil {
			if kube.IsNotFound(getErr) {
				return nil
			}
			return getErr
		}
		if current.Spec.HolderIdentity != cfg.Identity {
			return nil
		}
		target = current
	}
	return fmt.Errorf("release leader lease %s/%s: exhausted conflict retries", cfg.Namespace, cfg.Name)
}

package nodereceipt

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type ClientConfig struct {
	URL, TokenPath, ManifestPath string
	TLS                          *tls.Config
	Active                       func() (Activation, error)
	// SignedActivation snapshots the manifest and evaluator identity from
	// one committed activation. It replaces ManifestPath and Active.
	SignedActivation func() (Manifest, Activation, error)
}

// Client is owned by one daemon process/loop. Never persist or reuse its epoch,
// challenge or sequence across restarts. The token file is re-read per request.
type Client struct {
	cfg       ClientConfig
	http      *http.Client
	epoch     string
	challenge *Challenge
	sequence  uint64
}

func NewClient(cfg ClientConfig) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || cfg.TokenPath == "" {
		return nil, fmt.Errorf("receipts require HTTPS origin and token file")
	}
	if cfg.SignedActivation == nil && (cfg.ManifestPath == "" || cfg.Active == nil) ||
		cfg.SignedActivation != nil && (cfg.ManifestPath != "" || cfg.Active != nil) {
		return nil, fmt.Errorf("receipts require exactly one activation source")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLS != nil {
		tlsCfg = cfg.TLS.Clone()
		if tlsCfg.InsecureSkipVerify || tlsCfg.VerifyConnection != nil || tlsCfg.VerifyPeerCertificate != nil {
			return nil, fmt.Errorf("receipt TLS verification cannot be bypassed")
		}
		tlsCfg.MinVersion = max(tlsCfg.MinVersion, tls.VersionTLS12)
	}
	epoch, err := RandomEpoch()
	if err != nil {
		return nil, err
	}
	cfg.URL = strings.TrimRight(cfg.URL, "/")
	return &Client{cfg: cfg, epoch: epoch, http: &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("receipt redirects refused") }}}, nil
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	token, err := os.ReadFile(c.cfg.TokenPath)
	if err != nil {
		return fmt.Errorf("read receipt token: %w", err)
	}
	if len(token) > 16384 || strings.TrimSpace(string(token)) == "" {
		return fmt.Errorf("invalid receipt token file")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("receipt endpoint HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(out)
	}
	return nil
}

// Report never treats download, file presence or pool preparation as activation.
// The local manifest must match the challenge and the actual active runtime
// identity. Signed mode uses the committed manifest, not the mounted file.
// Any failure after registration attempts an authenticated
// increasing-sequence withdrawal before forgetting the session. If the endpoint
// cannot be reached/authenticated, earlier evidence is bounded only by expiry.
func (c *Client) Report(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			if c.challenge != nil {
				c.sequence++
				withdrawErr := c.post(ctx, "/v1/node-receipts", Receipt{Challenge: c.challenge.Nonce, BootEpoch: c.epoch, Sequence: c.sequence, MeasuredAt: time.Now().UTC(), Withdrawn: true}, nil)
				if withdrawErr != nil {
					err = errors.Join(err, fmt.Errorf("previous receipt withdrawal unconfirmed (expiry bound only): %w", withdrawErr))
				}
			}
			c.challenge = nil
		}
	}()
	if c.challenge == nil || !time.Now().Before(c.challenge.ExpiresAt.Add(-5*time.Second)) {
		var challenge Challenge
		if err := c.post(ctx, "/v1/node-receipts/register", Registration{BootEpoch: c.epoch}, &challenge); err != nil {
			return err
		}
		if challenge.BootEpoch != c.epoch || len(challenge.Nonce) != 64 || challenge.Manifest.Validate() != nil || !time.Now().Before(challenge.ExpiresAt) {
			return fmt.Errorf("invalid receipt challenge")
		}
		c.challenge, c.sequence = &challenge, 0
	}
	observed, active, err := c.observeActivation()
	if err != nil {
		return err
	}
	m := c.challenge.Manifest
	if observed.ID() != m.ID() || !active.matches(m) {
		return fmt.Errorf("desired manifest is not the active evaluator identity")
	}
	c.sequence++
	return c.post(ctx, "/v1/node-receipts", Receipt{Challenge: c.challenge.Nonce, BootEpoch: c.epoch, Sequence: c.sequence, MeasuredAt: time.Now().UTC(), Manifest: observed, Active: active}, nil)
}

// NextReportDelay returns how long the caller should wait before the next
// Report call so active challenges renew ahead of expiry (with a 5s margin)
// even when the controller uses the minimum 10s MaxAge.
func (c *Client) NextReportDelay() time.Duration {
	if c.challenge == nil {
		return 2 * time.Second
	}
	remaining := time.Until(c.challenge.ExpiresAt.Add(-5 * time.Second))
	if remaining < time.Second {
		return time.Second
	}
	if remaining > 10*time.Second {
		return 10 * time.Second
	}
	return remaining
}

func (c *Client) observeActivation() (Manifest, Activation, error) {
	if c.cfg.SignedActivation != nil {
		manifest, active, err := c.cfg.SignedActivation()
		if err == nil && manifest.Version != ManifestVersionSigned {
			err = fmt.Errorf("signed receipts require a committed signed manifest")
		}
		return manifest, active, err
	}
	f, err := os.Open(c.cfg.ManifestPath)
	if err != nil {
		return Manifest{}, Activation{}, err
	}
	var mounted Manifest
	err = json.NewDecoder(io.LimitReader(f, 128<<10)).Decode(&mounted)
	_ = f.Close()
	if err != nil {
		return Manifest{}, Activation{}, err
	}
	if mounted.Version != ManifestVersionLegacy {
		return Manifest{}, Activation{}, fmt.Errorf("signed receipt manifests require a committed activation source")
	}
	active, err := c.cfg.Active()
	return mounted, active, err
}

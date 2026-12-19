//go:build darwin && cgo

package platform

import (
	"context"
	"fmt"
	"log"
	"sync"

	"github.com/yasindce1998/warmor/internal/platform/esf"
	"github.com/yasindce1998/warmor/pkg/api"
)

// DarwinPlatform implements Platform for macOS using Endpoint Security Framework
type DarwinPlatform struct {
	esfClient *esf.Client
	eventChan chan<- *api.Event
	stopChan  chan struct{}
	stopOnce  sync.Once
}

// NewDarwinPlatform creates a new macOS platform
func NewDarwinPlatform() (Platform, error) {
	return &DarwinPlatform{
		stopChan: make(chan struct{}),
	}, nil
}

func (p *DarwinPlatform) Name() string {
	return "darwin"
}

func (p *DarwinPlatform) Load(ctx context.Context) error {
	log.Println("macOS platform: Initializing Endpoint Security Framework")
	log.Println("Note: macOS support is EXPERIMENTAL/BETA")
	log.Println("Note: Requires Full Disk Access and System Extension approval")

	// Create ESF client
	client, err := esf.NewClient()
	if err != nil {
		return fmt.Errorf("create ESF client: %w", err)
	}
	p.esfClient = client

	log.Println("✓ macOS platform loaded (ESF mode)")
	return nil
}

func (p *DarwinPlatform) Start(ctx context.Context, eventChan chan<- *api.Event) error {
	if p.esfClient == nil {
		return fmt.Errorf("platform not loaded")
	}

	p.eventChan = eventChan

	// Start ESF client
	if err := p.esfClient.Start(ctx, eventChan); err != nil {
		return fmt.Errorf("start ESF client: %w", err)
	}

	subscriptions := []struct {
		name      string
		subscribe func() error
	}{
		{"process", p.esfClient.SubscribeToProcessEvents},
		{"file", p.esfClient.SubscribeToFileEvents},
		// ESF has no IP socket events; this covers UNIX-socket connects only.
		{"UNIX-socket connect", p.esfClient.SubscribeToNetworkEvents},
	}
	for _, sub := range subscriptions {
		log.Printf("Subscribing to %s events...", sub.name)
		if err := sub.subscribe(); err != nil {
			_ = p.esfClient.Stop()
			return fmt.Errorf("subscribe to %s events: %w", sub.name, err)
		}
	}

	log.Println("✓ macOS platform started successfully")
	log.Println("⚠️  Make sure to grant Full Disk Access in System Preferences")
	return nil
}

func (p *DarwinPlatform) Stop() error {
	p.stopOnce.Do(func() { close(p.stopChan) })
	if p.esfClient != nil {
		return p.esfClient.Stop()
	}
	return nil
}

func (p *DarwinPlatform) Close() error {
	if p.esfClient != nil {
		return p.esfClient.Stop()
	}
	return nil
}

func (p *DarwinPlatform) Capabilities() Capabilities {
	return Capabilities{
		ProcessMonitoring: true, // ESF AUTH_EXEC events
		FileMonitoring:    true, // ESF open/create/write/unlink events
		// ESF reports UNIX-domain socket connects only; there are no TCP or
		// UDP events, so IP network monitoring is not available.
		NetworkMonitoring: false,
		// The enforcer terminates the offending process. ESF AUTH events are
		// still answered ALLOW; the daemon does not deny in the kernel path.
		Enforcement: true,
	}
}

// PolicyMap returns nil — macOS does not support LSM-BPF.
func (p *DarwinPlatform) PolicyMap() any {
	return nil
}

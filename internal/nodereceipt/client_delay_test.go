package nodereceipt

import (
	"testing"
	"time"
)

func TestClientNextReportDelay(t *testing.T) {
	c := &Client{}
	if got := c.NextReportDelay(); got != 2*time.Second {
		t.Fatalf("without challenge delay = %v, want 2s", got)
	}
	// Minimum 10s MaxAge must schedule renewal ~5s ahead of expiry.
	c.challenge = &Challenge{ExpiresAt: time.Now().Add(10 * time.Second)}
	if got := c.NextReportDelay(); got < 4*time.Second || got > 6*time.Second {
		t.Fatalf("10s challenge delay = %v, want ~5s", got)
	}
	// Longer MaxAge caps polling at 10s.
	c.challenge = &Challenge{ExpiresAt: time.Now().Add(time.Minute)}
	if got := c.NextReportDelay(); got != 10*time.Second {
		t.Fatalf("60s challenge delay = %v, want 10s", got)
	}
	// Already near expiry clamps to 1s.
	c.challenge = &Challenge{ExpiresAt: time.Now().Add(2 * time.Second)}
	if got := c.NextReportDelay(); got != time.Second {
		t.Fatalf("near-expiry delay = %v, want 1s", got)
	}
}

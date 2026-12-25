package enforcer

import (
	"fmt"

	"github.com/yasindce1998/warmor/pkg/api"
)

// ReadinessPosture is an observability view of local readiness. KernelSyncHealthy
// is reported next to the readiness gate but is explicitly not part of it.
type ReadinessPosture struct {
	Ready             bool
	KernelSyncHealthy bool
}

// ReadinessReport returns the current readiness posture for reporting. Its
// Ready field comes from the unchanged Ready() gate; the kernel-sync signal is
// informational so dashboards can spot degrading fast-path coverage.
func (e *Enforcer) ReadinessReport() ReadinessPosture {
	return ReadinessPosture{
		Ready:             e.Ready() == nil,
		KernelSyncHealthy: e.KernelSyncHealthy(),
	}
}

// GetStats returns current statistics
func (e *Enforcer) GetStats() api.EnforcementStats {
	actionStats := e.actionHandler.GetStats()
	cacheStats := e.currentDecisionCache().Stats()

	return api.EnforcementStats{
		Allowed:              actionStats.Allowed,
		Denied:               actionStats.Denied,
		Logged:               actionStats.Logged,
		AuditDenied:          actionStats.AuditDenied,
		EnforcementAttempted: actionStats.EnforcementAttempted,
		EnforcementSucceeded: actionStats.EnforcementSucceeded,
		EnforcementFailed:    actionStats.EnforcementFailed,
		EnforcementRefused:   actionStats.EnforcementRefused,
		CacheHits:            cacheStats.TotalHits,
		CacheMisses:          e.cacheMisses.Load(),
	}
}

// PrintStats prints current statistics
func (e *Enforcer) PrintStats() {
	stats := e.GetStats()
	cacheStats := e.currentDecisionCache().Stats()

	// Log structured stats
	e.logger.LogStats(&stats)

	// Print human-readable stats
	total := stats.Allowed + stats.Denied + stats.Logged
	if total == 0 {
		fmt.Println("\n=== Warmor Statistics ===")
		fmt.Println("No events processed yet")
		fmt.Println("========================")
		return
	}

	allowedPct := float64(stats.Allowed) / float64(total) * 100
	deniedPct := float64(stats.Denied) / float64(total) * 100
	loggedPct := float64(stats.Logged) / float64(total) * 100

	cacheHitRate := float64(0)
	if stats.CacheHits+stats.CacheMisses > 0 {
		cacheHitRate = float64(stats.CacheHits) / float64(stats.CacheHits+stats.CacheMisses) * 100
	}

	fmt.Println("\n=== Warmor Statistics ===")
	fmt.Printf("Total Events: %d\n", total)
	fmt.Printf("Allowed: %d (%.1f%%)\n", stats.Allowed, allowedPct)
	fmt.Printf("Denied: %d (%.1f%%)\n", stats.Denied, deniedPct)
	fmt.Printf("Logged: %d (%.1f%%)\n", stats.Logged, loggedPct)
	if stats.AuditDenied > 0 {
		fmt.Printf("Audit Denied: %d (would-be denials logged)\n", stats.AuditDenied)
	}
	fmt.Printf("Cache Hits: %d\n", stats.CacheHits)
	fmt.Printf("Cache Misses: %d\n", stats.CacheMisses)
	fmt.Printf("Cache Hit Rate: %.2f%%\n", cacheHitRate)
	fmt.Printf("Cache Size: %d/%d\n", cacheStats.Size, cacheStats.MaxSize)
	fmt.Println("========================")
}

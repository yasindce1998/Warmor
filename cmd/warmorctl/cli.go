package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/yasindce1998/warmor/internal/version"
)

func runCLI(args []string, stdout, stderr io.Writer, baseURL, token string, probeFn func() ProbeReport) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")

	switch cmd {
	case "version":
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		if *asJSON {
			return true, writeJSON(stdout, map[string]string{"version": version.Version})
		}
		_, err := fmt.Fprintf(stdout, "warmorctl %s\n", version.Version)
		return true, err

	case "probe":
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		report := probeFn()
		if *asJSON {
			return true, writeJSON(stdout, report)
		}
		return true, printProbeReport(stdout, report)

	case "agents":
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		var agents []agentInfo
		if err := newAPIClient(baseURL, token).get(routeAdminAgents, &agents); err != nil {
			return true, err
		}
		if *asJSON {
			return true, writeJSON(stdout, agents)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tHOSTNAME\tSTATUS\tVERSION\tLABELS\tREPORTED_LABELS")
		for _, a := range agents {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
				a.ID, a.Hostname, a.Status, a.PolicyVersion, formatLabelMap(a.Labels), formatLabelMap(a.ReportedLabels))
		}
		return true, tw.Flush()

	case "policies":
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		var policies []policyInfo
		if err := newAPIClient(baseURL, token).get(routeAdminPolicies, &policies); err != nil {
			return true, err
		}
		if *asJSON {
			return true, writeJSON(stdout, policies)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tVERSION")
		for _, p := range policies {
			fmt.Fprintf(tw, "%s\t%d\n", p.ID, p.Version)
		}
		return true, tw.Flush()

	case "rollouts":
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		var rollouts []rolloutInfo
		if err := newAPIClient(baseURL, token).get(routeAdminRollouts, &rollouts); err != nil {
			return true, err
		}
		if *asJSON {
			return true, writeJSON(stdout, rollouts)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tPOLICY\tSTATUS\tPERCENTAGE")
		for _, r := range rollouts {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d%%\n", r.ID, r.PolicyID, r.Status, r.Percentage)
		}
		return true, tw.Flush()

	default:
		return true, fmt.Errorf("unknown subcommand %q (supported: version, probe, agents, policies, rollouts)", cmd)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func formatLabelMap(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	return strings.Join(parts, ",")
}

func printProbeReport(w io.Writer, r ProbeReport) error {
	check := func(ok bool) string {
		if ok {
			return "yes"
		}
		return "no"
	}
	fmt.Fprintf(w, "Platform:            %s/%s\n", r.OS, r.Arch)
	if r.KernelRelease != "" {
		fmt.Fprintf(w, "Kernel:              %s\n", r.KernelRelease)
	}
	fmt.Fprintf(w, "cgroup v2:           %s\n", check(r.CgroupV2))
	fmt.Fprintf(w, "BTF (CO-RE):         %s\n", check(r.BTFAvailable))
	fmt.Fprintf(w, "BPF-LSM active:      %s", check(r.BPFLSMEnabled))
	if len(r.LSMList) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(r.LSMList, ","))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "IMA available:       %s\n", check(r.IMAAvailable))
	fmt.Fprintf(w, "Ready (audit):       %s\n", check(r.ReadyForAudit))
	fmt.Fprintf(w, "Ready (lsm-enforce): %s\n", check(r.ReadyForLSMEnforce))
	for _, note := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", note)
	}
	return nil
}

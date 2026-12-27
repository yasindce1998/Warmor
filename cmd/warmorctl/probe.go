package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

type probePaths struct {
	lsmList           string
	cgroupControllers string
	btfVmlinux        string
	imaDir            string
	kernelRelease     string
}

func defaultProbePaths() probePaths {
	return probePaths{
		lsmList:           "/sys/kernel/security/lsm",
		cgroupControllers: "/sys/fs/cgroup/cgroup.controllers",
		btfVmlinux:        "/sys/kernel/btf/vmlinux",
		imaDir:            "/sys/kernel/security/ima",
		kernelRelease:     "/proc/sys/kernel/osrelease",
	}
}

// ProbeReport summarizes local host readiness for running the Warmor daemon.
type ProbeReport struct {
	OS                 string   `json:"os"`
	Arch               string   `json:"arch"`
	KernelRelease      string   `json:"kernel_release,omitempty"`
	BPFLSMEnabled      bool     `json:"bpf_lsm_enabled"`
	LSMList            []string `json:"lsm_list,omitempty"`
	CgroupV2           bool     `json:"cgroup_v2"`
	BTFAvailable       bool     `json:"btf_available"`
	IMAAvailable       bool     `json:"ima_available"`
	ReadyForAudit      bool     `json:"ready_for_audit"`
	ReadyForLSMEnforce bool     `json:"ready_for_lsm_enforce"`
	Notes              []string `json:"notes,omitempty"`
}

func collectProbe(goos, goarch string, paths probePaths) ProbeReport {
	report := ProbeReport{
		OS:   goos,
		Arch: goarch,
	}
	if goos != "linux" {
		report.Notes = append(report.Notes, fmt.Sprintf("BPF-LSM probes are Linux-only (running on %s/%s)", goos, goarch))
		return report
	}
	if data, err := os.ReadFile(paths.kernelRelease); err == nil {
		report.KernelRelease = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(paths.lsmList); err == nil {
		raw := strings.TrimSpace(string(data))
		if raw != "" {
			for _, item := range strings.Split(raw, ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				report.LSMList = append(report.LSMList, item)
				if item == "bpf" {
					report.BPFLSMEnabled = true
				}
			}
		}
	} else {
		report.Notes = append(report.Notes, "cannot read "+paths.lsmList+" (check mount/permissions)")
	}
	if _, err := os.Stat(paths.cgroupControllers); err == nil {
		report.CgroupV2 = true
	} else {
		report.Notes = append(report.Notes, "cgroup v2 unified hierarchy not detected at "+paths.cgroupControllers)
	}
	if _, err := os.Stat(paths.btfVmlinux); err == nil {
		report.BTFAvailable = true
	} else {
		report.Notes = append(report.Notes, "kernel BTF not found at "+paths.btfVmlinux+" (CO-RE eBPF requires CONFIG_DEBUG_INFO_BTF=y)")
	}
	if info, err := os.Stat(paths.imaDir); err == nil && info.IsDir() {
		report.IMAAvailable = true
	}
	if !report.BPFLSMEnabled {
		report.Notes = append(report.Notes, "BPF-LSM not active in lsm= boot parameter (enable CONFIG_BPF_LSM=y and include bpf in lsm=)")
	}
	report.ReadyForAudit = report.BTFAvailable && report.CgroupV2
	report.ReadyForLSMEnforce = report.ReadyForAudit && report.BPFLSMEnabled
	return report
}

func runDefaultProbe() ProbeReport {
	return collectProbe(runtime.GOOS, runtime.GOARCH, defaultProbePaths())
}

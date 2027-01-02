package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase3VMGatePassOracle(t *testing.T) {
	script := filepath.Join(".", "run-phase3-vm.sh")
	listOut, err := exec.Command("bash", script, "--list-tests").Output()
	if err != nil {
		t.Fatalf("list-tests failed: %v", err)
	}
	var b strings.Builder
	for _, name := range strings.Fields(string(listOut)) {
		b.WriteString("--- PASS: " + name + " (0.12s)\n")
		if name == "TestPhase3VM_SupervisedSignedAssignment" {
			b.WriteString("    --- PASS: TestPhase3VM_SupervisedSignedAssignment/legacy (0.05s)\n")
			b.WriteString("    --- PASS: TestPhase3VM_SupervisedSignedAssignment/atomic (0.07s)\n")
		}
	}
	b.WriteString("PASS\n")
	valid := b.String()

	cases := []struct {
		name string
		log  string
		ok   bool
	}{
		{"valid", valid, true},
		{"empty", "", false},
		{"skip", valid + "--- SKIP: TestPhase3VM_Requirements (0.00s)\n", false},
		{"fail", strings.Replace(valid, "--- PASS: TestPhase3VM_Requirements", "--- FAIL: TestPhase3VM_Requirements", 1), false},
		{"missing subtest", strings.Replace(valid, "    --- PASS: TestPhase3VM_SupervisedSignedAssignment/atomic (0.07s)\n", "", 1), false},
		{"missing final pass", strings.TrimSuffix(valid, "PASS\n"), false},
		{"duplicate test", valid + "--- PASS: TestPhase3VM_Requirements (0.12s)\n", false},
	}
	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(dir, tc.name+".log")
			if err := os.WriteFile(logPath, []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}
			err := exec.Command("bash", script, "--check-log", logPath).Run()
			if tc.ok && err != nil {
				t.Fatalf("expected valid log to pass, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("expected invalid log %q to be rejected", tc.name)
			}
		})
	}
}

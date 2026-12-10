# Getting Started with Warmor

Welcome! This guide walks you through setting up and running Warmor for the first time. No prior eBPF or WebAssembly experience needed.

> **Status:** This guide covers what current `main` actually does. Linux is the only platform that enforces. With `--lsm-enforce`, the kernel refuses operations that already have a deny entry (eligible exec, connect, bind, listen, ptrace and mount decisions can be written back); a userspace deny can additionally request `SIGKILL` after the event. See [Feature Status](docs/STATUS.md).

---

## What You'll Achieve

By the end of this guide, you'll have:
- Warmor running on your machine
- A security policy that denies suspicious activity (audited first, then enforced)
- Real-time visibility into what's executing on your system

---

## Before You Begin

You need a **Linux machine** (or VM/WSL2) with kernel 5.8 or newer (5.7 minimum; see [BPF Compatibility](docs/BPF_COMPATIBILITY.md)), BTF enabled (`ls /sys/kernel/btf/vmlinux`), x86_64 or arm64, and root (required for eBPF). Check with:

```bash
uname -r
# Should show 5.8+ (e.g., 6.1.0, 5.15.0)
```

For kernel-level blocking you additionally need `CONFIG_BPF_LSM=y` and `bpf`
listed in `/sys/kernel/security/lsm`. Without it, warmor falls back to
tracepoint-only mode (detect, then kill).

> **Don't have Linux?** Use WSL2 on Windows, a VM, or a cloud instance (Ubuntu 22.04+ works great).

---

## Step 1: Install Dependencies

### Automatic (Recommended)

Run the installer script — it detects your distro and installs everything:

```bash
chmod +x scripts/install-prereqs.sh
sudo ./scripts/install-prereqs.sh
```

It will tell you exactly what got installed and what's still missing (with reasons why).

### Manual Install

If you prefer to install manually:

#### Ubuntu / Debian

```bash
# System packages
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev \
  linux-headers-$(uname -r) pkg-config

# Go (1.26+)
# Download from https://go.dev/dl/ or:
sudo snap install go --classic

# Rust (version pinned in rust-toolchain.toml; rustup selects it automatically)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
rustup target add wasm32-unknown-unknown
```

#### Fedora / RHEL

```bash
sudo dnf install -y clang llvm libbpf-devel kernel-devel pkg-config

# Go and Rust same as above
```

#### Arch Linux

```bash
sudo pacman -Syu --noconfirm clang llvm libbpf linux-headers pkg-config base-devel

# Go
sudo pacman -S go

# Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
rustup target add wasm32-unknown-unknown
```

#### Verify Everything is Installed

```bash
go version          # Should show 1.26+
rustc --version     # Should match rust-toolchain.toml inside the repo
clang --version     # Any recent version
```

If all three commands work, you're ready to go.

---

## Step 2: Get the Binaries

### From source (tracks `main`)

```bash
git clone https://github.com/yasindce1998/warmor.git
cd warmor
go build -o bin/ ./cmd/...
```

This builds every tool into `bin/`. The compiled BPF objects and their Go bindings are checked in, so you don't need clang for this step. If you change `bpf/*.c`, run `make build-bpf generate` to rebuild them.

`make all` does the same and also rebuilds the BPF programs, the Go bindings and the example Rust policy, so it needs clang and the Rust toolchain. See [BUILD.md](BUILD.md) for the full build guide.

### From a release

Releases ship one archive per platform containing all tools and a `SHA256SUMS` file. Release binaries are built from the tag, not from `main`.

```bash
VERSION=v0.4.2   # pick from https://github.com/yasindce1998/warmor/releases
curl -LO https://github.com/yasindce1998/warmor/releases/download/${VERSION}/warmor-${VERSION}-linux-amd64.tar.gz
tar -xzf warmor-${VERSION}-linux-amd64.tar.gz
cd warmor-${VERSION}-linux-amd64 && sha256sum -c SHA256SUMS
sudo install -m 0755 warmor-daemon warmor-compile /usr/local/bin/
```

Use `linux-arm64` for ARM64 hosts.

> **Build failing?** Jump to [Troubleshooting](#troubleshooting) below.

---

## Step 3: Write Your First Policy

> **Write your own policy rather than relying on the default.** `warmor-daemon` defaults to `--policy policies/example/policy.wasm`, a starter example. And start with `--audit`: without it, denied processes are SIGKILLed even if `--lsm-enforce` is off.

The easiest way to write a policy is YAML. Create a file called `my-policy.yaml`:

```yaml
name: my-first-policy
version: 1
description: "Block temp directory execution and network tools"

rules:
  - name: block-tmp-exec
    event: process
    conditions:
      all:
        - path: { glob: "/tmp/**" }
    action: deny
    reason: "No executing binaries from /tmp"

  - name: block-netcat
    event: process
    conditions:
      all:
        - path: { any_of: ["/usr/bin/nc", "/usr/bin/ncat"] }
    action: deny
    reason: "Network tools not permitted"

  - name: log-outbound-ssh
    event: network
    conditions:
      all:
        - remote_port: { any_of: [22] }
    action: log
    reason: "SSH connection logged"

default_action: allow
```

### Compile Your Policy

```bash
# Validate, then compile YAML → WASM (flags may appear before or after the file name)
./bin/warmor-compile --validate my-policy.yaml
./bin/warmor-compile -o my-policy.wasm my-policy.yaml
```

`warmor-compile` generates Rust and runs `cargo build --target wasm32-unknown-unknown`, so it needs the Rust toolchain from Step 1. Unknown YAML keys are rejected. Run `./bin/warmor-compile --rust-only my-policy.yaml` to see exactly what was generated.

---

## Step 4: Run Warmor

Start in **audit mode**. Denies are logged and nothing is killed:

```bash
sudo ./bin/warmor-daemon --policy my-policy.wasm --audit --event-sink stdout
```

At startup the daemon logs its configuration and a `Security posture:` line. That line says whether LSM-BPF is loaded (enforcing or audit-only) or whether it fell back to tracepoint-only observe mode. Each evaluated event is logged as a JSON `policy_evaluation` line with `action` `ALLOW`, `DENY` or `LOG`.

When the audit log looks right, enforce:

```bash
sudo ./bin/warmor-daemon --policy my-policy.wasm --lsm-enforce
```

**What enforcement means on `main`:**
- `ALLOW` — the operation proceeds.
- `LOG` — the operation proceeds and is flagged.
- `DENY` — the daemon kills the process with `SIGKILL` after the event arrives, so the operation may already have started. For eligible **exec, connect, bind, listen, ptrace and mount** decisions the result is also written into the kernel policy map (mount and ptrace are deny-only). With `--lsm-enforce`, later identical operations that match an entry are refused in the kernel with `EPERM`. File denies are not cached in the kernel, so they are only handled in userspace. Eligibility depends on the inputs the policy reads; see [Feature Status](docs/STATUS.md).

Press `Ctrl+C` to stop. Send `SIGHUP` to reload the policy file.

### Test It

In another terminal:

```bash
cp /usr/bin/echo /tmp/test-binary
/tmp/test-binary hello
# First run: usually "Killed" (detected, then SIGKILLed by the daemon)
/tmp/test-binary hello
# Later runs (with --lsm-enforce on a BPF-LSM kernel): "Permission denied" (blocked in the kernel)

ls /home
# → Works normally
```

---

## Step 5: Try Learning Mode (Optional)

Don't want to write rules by hand? Let Warmor watch your containers and auto-generate a policy:

```bash
# 1. Record events (audit mode, nothing is killed). The file name matches the
#    events-*.ndjson pattern that warmor-simulate reads.
sudo mkdir -p /var/lib/warmor/events
sudo ./bin/warmor-daemon --policy my-policy.wasm --audit \
  --event-sink file:/var/lib/warmor/events/events-current.ndjson

# 2. In another terminal, learn from the recording for 5 minutes
./bin/warmor-learn --events /var/lib/warmor/events/events-current.ndjson \
  --follow --duration 5m -o learned.yaml

# Review what it learned
cat learned.yaml

# 3. Test the learned policy against the recorded events (dry run)
./bin/warmor-simulate --policy learned.yaml --data /var/lib/warmor/events --since 1h
```

`warmor-learn` works offline from recorded events. There is no in-daemon learning mode flag.

---

## Common Workflows

### "I just want to monitor (not block)"

Use `--audit`:

```bash
sudo ./bin/warmor-daemon --policy my-policy.wasm --audit
# Denies are logged but nothing is killed or blocked
```

Leaving out `--lsm-enforce` alone is **not** observe-only. The kernel then only audits, but the daemon still `SIGKILL`s processes whose events the policy denies.

### "I want to test a policy before deploying"

```bash
./bin/warmor-simulate --policy candidate.yaml --data /var/lib/warmor/events --since 7d --format json -o report.json
# Shows what WOULD have been denied over the last 7 days
```

### "I want to validate my YAML without running anything"

```bash
./bin/warmor-compile --validate my-policy.yaml
# Reports errors without compiling
```

### "I want metrics in Prometheus/Grafana"

Warmor exposes metrics at `http://localhost:9090/metrics` by default. For the
bundled Prometheus + Grafana stack, see the
[Monitoring stack](docs/operations.md#monitoring-stack) section of the
operations guide.

---

## Project Layout (What's Where)

```
warmor/
├── cmd/                    # All CLI tools (warmor-daemon, warmor-compile, etc.)
├── internal/               # Core engine (eBPF, WASM runtime, enforcer, etc.)
├── policies/               # Example Rust WASM policies (10 crates, ABI 4) + yaml-example/
│   ├── container-escape/
│   ├── crypto-mining/
│   ├── lateral-movement/
│   ├── yaml-example/       #   53 categorized YAML policies
│   └── ...
├── examples/policies/      # 7 YAML examples
├── bpf/                    # Linux eBPF C source code
├── deploy/helm/warmor/     # Kubernetes Helm chart
└── docs/                   # Full documentation
```

---

## Kubernetes Deployment

> **Works on `main`, observe-only in most clusters.** The chart installs and
> the daemon runs (verified by a kind e2e test in CI), using a policy compiled
> into the image. Most hosted clusters and kind nodes lack `CONFIG_BPF_LSM`,
> so in-cluster the daemon runs tracepoint-only observe mode — kernel
> enforcement additionally needs `daemon.lsmEnforce: true` and BPF-LSM nodes.
> See the [chart README](deploy/helm/warmor/README.md) and
> [Feature Status](docs/STATUS.md#5-container-runtime-and-kubernetes).

---

## Troubleshooting

### "Permission denied"

eBPF requires root. Always run `warmor-daemon` with `sudo`.

### "Failed to load eBPF objects"

```bash
# Check kernel version (need 5.8+)
uname -r

# BTF must be available (CO-RE)
ls /sys/kernel/btf/vmlinux

# Rebuild BPF objects only if you changed bpf/*.c
make build-bpf generate && go build -o bin/ ./cmd/...
```

### "WASM policy failed to load"

```bash
# Verify the .wasm file exists and isn't empty
ls -la my-policy.wasm

# Test WASM evaluation standalone (no eBPF needed): replay a recorded
# events-*.ndjson directory through the policy
./bin/warmor-simulate --policy my-policy.wasm --data /var/lib/warmor/events
```

### Build errors with Go

```bash
# Make sure Go modules are downloaded
go mod download

# Try building just the daemon
go build -v ./cmd/warmor-daemon/
```

### "BTF not available"

Your kernel might not have BTF enabled. Check:

```bash
ls /sys/kernel/btf/vmlinux
# If missing, you need a kernel compiled with CONFIG_DEBUG_INFO_BTF=y
```

Ubuntu 22.04+, Fedora 36+, and Debian 12+ ship with BTF enabled by default.

---

## What's Next?

| Goal | Where to Go |
|------|------------|
| Browse the full documentation index | [docs/README.md](docs/README.md) |
| Understand the architecture | [docs/architecture.md](docs/architecture.md) |
| Run it as a service, manage a fleet, monitor it | [docs/operations.md](docs/operations.md) |
| Generate, merge, diff, simulate and distribute policies | [docs/policy-toolchain.md](docs/policy-toolchain.md) |
| Write advanced YAML policies | [docs/policy-authoring.md](docs/policy-authoring.md) |
| Write Rust WASM policies | [docs/rust-policy-examples.md](docs/rust-policy-examples.md) |
| Deploy on Windows or macOS | [docs/PLATFORM_WINDOWS.md](docs/PLATFORM_WINDOWS.md) / [docs/PLATFORM_MACOS.md](docs/PLATFORM_MACOS.md) |
| See what ships and what doesn't | [docs/STATUS.md](docs/STATUS.md) |
| Set up fleet management | [docs/canary-rollout.md](docs/canary-rollout.md) |

---

## Need Help?

- **Issues**: [github.com/yasindce1998/warmor/issues](https://github.com/yasindce1998/warmor/issues)
- **Docs**: Browse the `docs/` directory for deep dives on every feature
- **Quick reference**: Run any tool with `--help` (e.g., `warmor-compile --help`)

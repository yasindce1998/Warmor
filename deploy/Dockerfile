# Build the daemon (Go).
# Pinned multi-platform index digests; update deliberately with security scans.
FROM golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS builder
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X github.com/yasindce1998/warmor/internal/version.Version=${VERSION}" -o /warmor-daemon ./cmd/warmor-daemon \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /warmor-policy-host ./cmd/warmor-policy-host \
 && sha256sum /warmor-policy-host > /POLICY_HOST_SHA256SUMS \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /warmor-compile ./cmd/warmor-compile \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X github.com/yasindce1998/warmor/internal/version.Version=${VERSION}" -o /warmor-controller ./cmd/warmor-controller \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X github.com/yasindce1998/warmor/internal/version.Version=${VERSION}" -o /warmor-server ./cmd/warmor-server

# Compile the default policy YAML to WASM. warmor-compile generates Rust and
# runs cargo, so this stage needs the Rust toolchain and the wasm32 target.
# The distroless runtime image has neither, which is why the policy must be
# compiled here rather than on the node.
# Keep this pin in sync with rust-toolchain.toml and the release workflow: the
# rustc version is part of the compiled-policy identity (build metadata + cache key).
FROM rust:1.100.0-slim@sha256:e9d95b74296f7126a83ae3d041aeaba1ff4c478f13abc5cc034fcf7c131c3d4a AS rust-base
# The current immutable Rust base predates these Debian security fixes. Keep
# the compiler/Cargo runtime intact and upgrade only the affected packages to
# exact versions, using Debian's signed package indexes/checksums. Missing pins
# fail the build; never fall back to the vulnerable versions or skip scanning.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade --no-remove \
      libc6=2.41-12+deb13u6 \
      libc-bin=2.41-12+deb13u6 \
      libc6-dev=2.41-12+deb13u6 \
      libc-dev-bin=2.41-12+deb13u6 \
      linux-libc-dev=6.12.122-1 \
      passwd=1:4.17.5-0+deb13u1 \
      login.defs=1:4.17.5-0+deb13u1 \
      zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
      libzstd1=1.5.7+dfsg-1+deb13u1 \
      libssl3t64=3.5.10-1~deb13u1 \
      openssl=3.5.10-1~deb13u1 \
      openssl-provider-legacy=3.5.10-1~deb13u1 \
 && test "$(dpkg-query -W -f='${Version}' libc6)" = '2.41-12+deb13u6' \
 && test "$(dpkg-query -W -f='${Version}' libc-bin)" = '2.41-12+deb13u6' \
 && test "$(dpkg-query -W -f='${Version}' libc6-dev)" = '2.41-12+deb13u6' \
 && test "$(dpkg-query -W -f='${Version}' libc-dev-bin)" = '2.41-12+deb13u6' \
 && test "$(dpkg-query -W -f='${Version}' linux-libc-dev)" = '6.12.122-1' \
 && test "$(dpkg-query -W -f='${Version}' passwd)" = '1:4.17.5-0+deb13u1' \
 && test "$(dpkg-query -W -f='${Version}' login.defs)" = '1:4.17.5-0+deb13u1' \
 && test "$(dpkg-query -W -f='${Version}' zlib1g)" = '1:1.3.dfsg+really1.3.1-1+deb13u1' \
  && test "$(dpkg-query -W -f='${Version}' libzstd1)" = '1.5.7+dfsg-1+deb13u1' \
  && test "$(dpkg-query -W -f='${Version}' libssl3t64)" = '3.5.10-1~deb13u1' \
  && test "$(dpkg-query -W -f='${Version}' openssl)" = '3.5.10-1~deb13u1' \
  && test "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" = '3.5.10-1~deb13u1' \
 && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown
ENV CARGO_NET_OFFLINE=true

FROM rust-base AS policy
WORKDIR /src
COPY --from=builder /warmor-compile /usr/local/bin/warmor-compile
COPY deploy/default-policy.yaml /src/default-policy.yaml
# warmor-compile shells out to cargo and writes next to the source; keep the
# build writable and pass the source as an argument.
RUN mkdir -p /work && cd /work \
 && cp /src/default-policy.yaml . \
 && warmor-compile -o /work/policy.wasm default-policy.yaml
# Stage public, traversable parent directories for the baked policy files.
# A bare COPY of a file into a non-existent directory makes BuildKit apply the
# file's --chmod to the auto-created parent too, leaving it non-traversable for
# the non-root runtime. Pre-creating the parents at 0755 keeps --chmod=0644
# scoped to the file itself. Compiler output under /work stays private (0600).
RUN install -d -m 0755 /public/etc/warmor /public/etc/warmor-controller

# The WarmorPolicy controller. Unlike the agent image (distroless), this
# one needs the Rust toolchain at runtime: it compiles WarmorPolicy
# custom resources into WASM. The generated crates are dependency-free,
# so policy compiles are offline and take seconds, not minutes. It ships
# the same default policy the agent image bakes, so "no WarmorPolicy
# exists" syncs the cluster default rather than an empty policy.
# Build with: docker build --target controller -f deploy/Dockerfile .
FROM rust-base AS controller
COPY --from=builder /warmor-controller /warmor-controller
# The baked default is public image content. Compiler outputs intentionally
# default to 0600; grant the image's non-root runtime explicit read access here,
# not through a broader compiler publication mode.
COPY --from=policy --chmod=0755 /public/etc/warmor-controller /etc/warmor-controller
COPY --chmod=0644 --from=policy /work/policy.wasm /etc/warmor-controller/default-policy.wasm
EXPOSE 9090
ENTRYPOINT ["/warmor-controller"]

# The standalone policy server (warmor-server). It is a control-plane
# Deployment, not a node agent: single writer, local durable state and
# authenticated TLS. Run unprivileged.
# Build with: docker build --target server -f deploy/Dockerfile .
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2 AS server
COPY --from=builder /warmor-server /warmor-server
EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/warmor-server"]

FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2 AS daemon
COPY --from=builder /warmor-daemon /warmor-daemon
COPY --from=builder --chown=0:0 --chmod=0755 /warmor-policy-host /usr/local/libexec/warmor-policy-host
COPY --from=builder /POLICY_HOST_SHA256SUMS /usr/share/warmor/POLICY_HOST_SHA256SUMS
COPY --from=policy --chmod=0755 /public/etc/warmor /etc/warmor
COPY --chmod=0644 --from=policy /work/policy.wasm /etc/warmor/policy.wasm
EXPOSE 9090
ENTRYPOINT ["/warmor-daemon"]

# Build the gateway with its locked dependency graph; no SSH credentials are needed.
# Alpine/musl end to end: the runtime image is Alpine, so the build stage
# compiles against musl too — a glibc binary would not run on the Alpine base.
#
# The binaries link STATICALLY (issue #133): RUSTFLAGS carries
# +crt-static through the C/C++ parts (aws-lc-sys, zstd-sys, the g++
# deps), and the build FAILS if either binary has a NEEDED entry or an
# interpreter — a dynamic binary would not run on scratch, and a silent
# fallback to Alpine is exactly what the gate is for.
FROM rust:1.98-alpine AS build
WORKDIR /src
COPY . .
# binutils: readelf is the static-link gate. ca-certificates: the bundle
# ships in the runtime image (the build stage's copy is the source).
RUN apk add --no-cache binutils ca-certificates cmake g++ git make musl-dev perl zstd \
    && mkdir -p /etc/siros-verifier/circuits \
    && zstd -d -f /src/zkp/testdata/nymauth/mdoc-circuits.zst -o /etc/siros-verifier/circuits/nymauth-mdoc.bin
# The target-specific form, not RUSTFLAGS: RUSTFLAGS would carry
# +crt-static into the proc-macro and build-script compilations (host
# artifacts), where the proc-macro crate type refuses it. The
# CARGO_TARGET_<TRIPLE> form applies to the target artifacts only —
# and the EXPLICIT --target below is what separates them: without it
# the host triple equals the target triple and cargo applies the target
# flags to the host artifacts too (the proc-macro failure this note
# replaces).
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"
RUN cargo build --locked --release --target x86_64-unknown-linux-musl -p siros-verifier-service
# The static-link gate (issue #133): a NEEDED entry or an ELF interpreter
# means the binary is dynamically linked — it would not run on scratch.
# Refuse to produce such an image instead of shipping a binary that boots
# to "not found".
RUN for bin in /src/target/x86_64-unknown-linux-musl/release/siros-verifier-service /src/target/x86_64-unknown-linux-musl/release/vc-layout; do \
        if readelf -d "$bin" | grep -q NEEDED; then \
            echo "ERROR: $bin has NEEDED entries:" >&2; readelf -d "$bin" | grep NEEDED >&2; exit 1; \
        fi; \
        if readelf -l "$bin" | grep -q INTERP; then \
            echo "ERROR: $bin has an ELF interpreter:" >&2; readelf -l "$bin" | grep -A1 INTERP >&2; exit 1; \
        fi; \
    done

# The runtime image is scratch (issue #133): no libc, no shell, no
# package manager — the attack surface is the two binaries, the CA
# bundle, and the circuits artifact. The healthcheck story: deployments
# probe the service's own /ready endpoint (PR #103) from outside the
# container — k8s HTTP probes and Fly's checks never run inside the
# image, and scratch has no shell or wget for a Docker HEALTHCHECK.
FROM scratch
# The CA bundle: reqwest 0.13 verifies through rustls-platform-verifier,
# which reads the OS trust store — scratch has none, so the bundle ships
# (from the build stage's ca-certificates). SSL_CERT_FILE makes the
# native-certs load deterministic.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/siros-verifier-service /usr/local/bin/siros-verifier-service
# The vc-layout migration tool rides the same image: k8s deployments run
# it as an initContainer (config in, translated proxy.toml out) without
# needing a second artifact.
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/vc-layout /usr/local/bin/vc-layout
COPY --from=build /etc/siros-verifier/circuits/nymauth-mdoc.bin /etc/siros-verifier/circuits/nymauth-mdoc.bin
ENV TUNNELBANA_BIND=0.0.0.0:9001
# The image's own probe (issue #133): the service binary doubles as the
# healthcheck — scratch has no shell or curl, so a Docker HEALTHCHECK
# runs the binary itself, a plain HTTP/1.0 GET on /health. Compose
# services that define their own healthcheck override this; the
# conformance harness's compose does exactly that, and this repo's
# workflow passes an override file that restores the binary probe.
HEALTHCHECK --interval=5s --timeout=5s --start-period=10s --retries=20 \
  CMD ["/usr/local/bin/siros-verifier-service", "healthcheck"]
# Numeric UID/GID: the container runs unprivileged, and orchestrators can
# verify runAsNonRoot without name resolution — scratch has no /etc/passwd,
# so the numeric form is the only one. The service needs no writable path —
# flow state lives in the shared store, config and keys are mounted
# read-only — and 9001 is an unprivileged port.
USER 10001:10001
EXPOSE 9001
ENTRYPOINT ["/usr/local/bin/siros-verifier-service"]

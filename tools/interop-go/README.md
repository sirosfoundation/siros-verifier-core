# interop-go

The cross-implementation oracle for `siros_verifier_core` — Go on one
side (`go-jose` for ECDH-ES JWE, `SUNET/vc`'s `sdjwtvc` for SD-JWT VC),
Rust on the other, in both directions:

- **Go → Rust**: `scripts/interop.sh gen` — the harness writes
  `tests/vectors/*.json`; the committed vectors gate this direction
  through `cargo test --test interop` in the ordinary CI run.
- **Rust → Go**: `scripts/interop.sh` — the Rust side emits fresh
  vectors (`emit_vectors`) and the harness verifies them in Go. **This
  direction is a manual oracle** — no CI job runs it. Run it when
  touching the JWE/SD-JWT-VC cross-implementation surfaces, or when
  bumping the Go pins below.

The module is fetched from the Go module proxy (no sibling checkout is
needed — the old `replace` to a local `vc` layout is gone); `go mod
tidy` keeps it current.

## The pins

- `github.com/SUNET/vc v0.8.4` — the sdjwtvc cross-check. **Pending
  rename** (siros-vc#41, before v1.0.0): the module becomes
  `github.com/sirosfoundation/siros-vc`. When it lands, update the
  import in `main.go` and the `require` in `go.mod` — the package path
  `pkg/sdjwtvc` stays importable (siros-vc#42 keeps it public), so it is
  a path change, not a lost dependency. Then re-run both directions.
- `github.com/go-jose/go-jose/v4` — the JWE cross-check.

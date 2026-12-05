# The per-tenant deployment layouts (multi-tenant, the cheap shape)

The verifier is single-config: ONE `[deployment]`, one trust gate, one
backend. The multi-tenant shape that works TODAY is **one deployment
per tenant** — fronted by a shared ingress. This note pins the
operational layouts: the MongoDB instance's tenant keying, the k8s
Secret-per-tenant layout, and the ingress routing.

## The shape

```
                        ┌─ ingress (the shared edge)
                        │   tenant-a.siros.example → verifier-tenant-a
                        │   tenant-b.siros.example → verifier-tenant-b
                        │
  ┌─────────────────────┴─────────────────────┐
  │  namespace: tenant-a                       │
  │  ┌─────────────┐  ┌─────────────┐          │
  │  │ verifier-a  │→ │ mongodb-a    │  (or a shared instance) │
  │  └─────────────┘  └─────────────┘          │
  └─────────────────────────────────────────────┘
```

## The MongoDB layout (two options)

### Option A: one database per tenant (recommended for a shared instance)

The config's `[storage] database` is the tenant axis:

```toml
# tenant-a's proxy.toml
[storage]
backend = "mongodb"
uri_file = "/secrets/mongodb-uri"     # the connection string (credentials)
database = "tenant_a"                 # THE TENANT AXIS
collection = "presentation_flows"     # per-tenant TTLs follow
```

Every tenant's collections live in their own database: the retention
TTLs (`expires_at`/`retain_until`) are per-tenant; a backup/restore
names the tenant; the collections never collide. One instance, N
databases — MongoDB's own tenancy boundary.

### Option B: one instance per tenant

The heaviest isolation: the `uri` points at a tenant-dedicated
instance. Blast radius zero between tenants; cost linear. The right
shape when tenants' compliance postures demand instance-level
isolation.

**The anti-pattern**: shared `database` + shared `collection` across
tenants with the tenant distinguished only by flow-id prefixes — the
flow store has no tenant axis, so this silently mixes tenants'
presentation data. Do not.

## The k8s Secret-per-tenant layout

Each tenant's deployment carries its own Secret set (the three
channels — inline/env/file — resolve per-deployment):

```yaml
# One Secret per tenant, mounted into the tenant's deployment
apiVersion: v1
kind: Secret
metadata:
  name: verifier-tenant-a-secrets
  namespace: tenant-a
type: Opaque
stringData:
  state-encryption-key: "<32+ random bytes — PER TENANT>"
  mongodb-uri: "mongodb://...tenant-a..."
  pdp-bearer-token: "..."
---
# The deployment mounts the file channel; the env channel for the rest
spec:
  containers:
    - name: verifier
      env:
        - name: SIROS_VERIFIER_STATE_KEY
          valueFrom:
            secretKeyRef: { name: verifier-tenant-a-secrets, key: state-encryption-key }
        - name: SIROS_VERIFIER_MONGODB_URI
          valueFrom:
            secretKeyRef: { name: verifier-tenant-a-secrets, key: mongodb-uri }
```

**The state-encryption key is PER TENANT** — never shared across
tenant deployments (a shared key would let one tenant's state seal
open another's flows).

## The ingress routing

One ingress object per tenant (or one shared ingress with host-based
rules): the tenant's hostname routes to the tenant's service. The
`base_url` in each tenant's proxy.toml MUST carry the tenant's own
hostname (the request objects, the redirect URIs, and the §14.2
`redirect_uri` are built from it — a shared `base_url` would direct
one tenant's completions at another's deployment, where the cookie
and the response_code both miss).

## What this layout does NOT give you

- No shared warm-receipt cache: each tenant's PDP receipts warm
  independently (fine — each tenant's PDP endpoint may differ).
- No per-tenant rate limiting beyond the process boundary: a tenant's
  deployment's admission semaphores bound THAT tenant only — which is
  exactly the fairness property the shared shape would need added.
- The tenant-axis-in-one-process shape (a real multi-tenant service)
  is the architectural milestone issue #102's §6 names — this note
  is the cheap shape's operational doc, not that design.

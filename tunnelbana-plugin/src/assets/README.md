# @sirosfoundation/presentation-flow

Framework-free ES module for a DCQL-driven OpenID4VP presentation UI. The demo
page only supplies a catalog and backend binding; request signing, issuer trust,
and verification remain in the verifier backend.

## Install

```sh
npm install @sirosfoundation/presentation-flow
```

The package is an ES module and has no runtime dependencies.

## Host integration

```js
import { PresentationFlow } from "@sirosfoundation/presentation-flow";

const flow = new PresentationFlow({
  root: document.querySelector("#app"),
  presets: registryBackedPresets,
  invocations: ["qr", "dc-api", "link"],
  schemes: ["openid4vp", "haip", "haip-vp", "mdoc-openid4vp"],
  startPath: "/ui/start",
  onRequestHeaders: (headers) => {
    headers["x-tenant"] = "example-tenant";  // tenant routing via header
  },
  onResult: (result) => showVerifiedResult(result),
  onError: (error) => showError(error),
});

// start() also resolves/rejects directly:
const result = await flow.start("dc-api");
```

The invocation list controls which buttons appear. Scheme selection affects QR
and direct links only; it never changes DCQL or the DC API request. Only the QR
display is modal, and repeated launches replace its contents. A neutral spinner
is shown while work is pending. Success navigates to the backend's complete
page, which refreshes while pending and then renders the decoded verified
response or an error.

## Backend contract and tenancy

`startPath` binds the library to one verifier backend. Start calls are form POSTs
containing `dcql` and `scheme`. The `onRequestHeaders` callback runs before EVERY
outgoing request (the flow start, the wallet's direct_post answer, the status
poll) and may add or remove headers — a deployment routes tenants by `x-tenant`
header, attaches auth tokens, or sets tracing ids there. A header set to `null`
is removed. Backend-provided response, status, and completion URLs must be
same-origin (or listed explicitly in `backendOrigins`), which prevents one
tenant's start response redirecting the browser to another origin. The backend remains authoritative for tenant policy,
DCQL validation, request signing, trust, and result collection.

- `POST <startPath>/qr` → `{authorization_request, qr_code, status_uri}`
- `POST <startPath>/dc-api` → `{request, response_uri, status_uri, complete_uri}`
- `GET <status_uri>` → `{status, complete_uri}` where status is `pending`, `done`,
  `failed`, `expired`, or `unknown`.

`start()` resolves with `{status: "done", complete_uri}` or throws an error. A
host may use `onResult`/`onError` or handle the promise itself. Authentication of
verifier initiation is deliberately out of scope for this iteration.

## DC API adapters and shim support

The default adapter is the native `navigator.credentials.get`. A host can inject
an adapter (including the existing SIROS DC API shim) for other platforms:

```js
new PresentationFlow({
  ...options,
  dcApiAdapter: (request) => shimGetCredential(request),
});
```

Adapters receive the standard `{digital: {requests: [...]}}` argument and must
return a credential whose `data.response` contains the compact JWE.

## Registry-backed presets

A preset is `{id, label, dcql}`. The Rust TS11 adapter produces this shape from
`registry.siros.org/api/v1/schemas.json` and its referenced metadata. Other hosts
can generate the same shape from another TS11 deployment or static configuration;
the JS package has no registry-specific logic.

The optional `available_dcql` field supplies the full credential/claim catalog
for the multi-select attribute dropdown while `dcql` remains the requested
subset sent to the backend. If omitted, `dcql` supplies the available options.

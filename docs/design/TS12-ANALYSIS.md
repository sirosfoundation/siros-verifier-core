# TS12 (transaction data) support in siros-verifier-core — the analysis

## What TS12 / transaction data is

The OpenID4VP transaction-data mechanism (the spec's §/wallet-core's
P0.6-verified behavior): a verifier attaches transaction records to
the authorization request; the wallet validates them, shows them to
the user, and **binds them into the presentation** by hashing each
entry's base64url string into the key-binding JWT
(`transaction_data_hashes` in the KB claims). The canonical use case
is payment SCA (the TS12 shape): the transaction record describes the
payment, the user's KB signature over its hash is the cardholder
confirmation.

## The current state: zero support

The verifier has **no transaction-data code at all**:

| Surface | State |
|---|---|
| The request object (`create_request`) | No `transaction_data` array built or sent |
| The session (`Session`) | No transaction-data records stored |
| The KB verification (`sdjwt::verify`) | Checks `sd_hash`, `aud`, `nonce`, `iat` — **`transaction_data_hashes` is not read** |
| The plugin's request config | No transaction-data input |
| The vc-layout converter | TS12 appears only in the **known-unsupported** list |
| The OIDF conformance | No transaction-data test variant run |

The single mention of TS12 in the codebase is the vc-layout tool's
known-unsupported note (`service/src/vc_layout.rs`: `"verifier.ts12"`,
"TS12 payment SCA (transaction_data)") — the vc-stack's transaction
configuration is reported as having no equivalent here.

## What the wallet side already has (wallet-core)

wallet-core's engine has the full wallet half, P0.6-verified:

- The **`transaction_data` capability** negotiated at session create
  (`CAPABILITY_TRANSACTION_DATA`, version 1): the wallet declares it
  can validate, display, and bind transaction data; a wallet that
  does not offer it must not be sent any (an implementation that
  ignores it would sign without the hashes and without the user
  seeing the transaction).
- **`validate_transaction_data`**: base64url entries decode, JSON
  parse, the `type` against the allow-list (currently
  `owf_payment_initiation`), `credential_ids` must reference the DCQL
  query's credentials.
- The binding: the wallet hashes each entry's original base64url
  string into the KB JWT's `transaction_data_hashes`.

So the counterpart is ready — the verifier is the missing side.

## What implementing it takes (the increment)

1. **The request side**: the request object gains the
   `transaction_data` array (the base64url entries) and
   `transaction_data_hashes_alg` (sha-256). The plugin's config gains
   the deployment's transaction records (a payment-SCA deployment
   carries the transaction in its configured form), passed into
   `RequestConfig` and into the signed request object.

2. **The session**: `Session` records the transaction entries — the
   verifier must check at verification time that the wallet bound
   exactly these.

3. **The verification side** (`sdjwt.rs`): the KB check extends — if
   the session carried transaction data, `transaction_data_hashes`
   MUST be present in the KB and each hash must equal the digest of
   a served entry (the request's own entries). A wallet claiming the
   capability but omitting the hashes is refused; a presentation
   hashing entries the verifier never sent is refused.

4. **The trust story**: the transaction data rides the request
   object, which the verifier signs — the wallet's user-consent
   display is over the signed content. The verifier's own policy
   question: which transaction types this deployment may request
   (an allow-list like the wallet's).

5. **The mdoc side**: transaction data in the mdoc profile is the
   same hashing into the device-auth signature — the mdoc KB path
   would need the equivalent.

6. **Conformance**: the OIDF suite's transaction-data variants would
   exercise it once the verifier offers the surface.

## The bottom line

TS12 is **fully specified in the wallet counterpart, entirely absent
in the verifier**. A payment-SCA deployment (the TS12's purpose)
cannot be built on siros-verifier-core today. The increment is
well-scoped: three code sites (the request builder, the session, the
KB check), one config surface, and the conformance variants.

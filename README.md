# atto-security-conformance

Check Java grant compatibility and fail-closed tenant placement.

## Scope

grant.fixture contains a synthetic Java challenge, raw public key and signature as three hexadecimal lines from atto-source.java PR 3977. No private key is included. Cargo tests verify Java interoperability, Rust socket-pair revocation and denial cases. This does not test a live Java VM against a production issuer.

## Verification

Linux and Rust 1.96 were used for the initial tests. Check out the following sibling repositories under the same parent directory, using their security/tenant-admission-v1 branches until merged.

- https://github.com/atto-open-infra/atto-tenant-policy.rs
- https://github.com/atto-open-infra/atto-tenant-broker.rs
- https://github.com/atto-open-infra/atto-tenant-worker.rs
- https://github.com/atto-open-infra/atto-hardware-security.rs
- https://github.com/atto-open-infra/atto-secret-broker.rs

Run `cargo test --locked` from this directory. This is a reference implementation. Production multi-tenant isolation and Spectre protection remain unqualified.

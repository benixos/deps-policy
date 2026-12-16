# deps-policy

Allowlists, generated `cargo-deny` configuration and a checker for the third-party crates that ship in the BenixOS line.

## Status

Scaffold. There are no lists and no checker yet, and nothing here is enforced.

## What will live here

| Path | Purpose |
|---|---|
| `foundation.toml` | The crates we allow by default, each with a reason and an owner |
| `exceptions.toml` | Per-artifact exceptions, each with a reason and an expiry |
| `native.toml` | Crates that bring C or assembly, each with a reason |
| `deny/` | `cargo-deny` configuration generated from the lists above |
| `checker/` | A script that measures dependency closures and checks them against the lists |

## Scope

The policy covers crates that ship in BenixOS binaries and packages, including build-time code. It does not yet cover Dart packages, GitHub Actions or container images.

## AI assistance

AI tools help write the code and documents in this repository. A person reviews what is merged.

## License

Apache-2.0. See `LICENSE`.

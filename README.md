# opngw-storage

Object storage engine of opngw: S3-compatible API (SigV4, aws-chunked, multipart, conditional requests, versioning, lifecycle rules), AES-256-GCM encrypted blobs, SQLite metadata, quotas.

Part of [opngw](https://github.com/benouarets-dev/opngw), the open API gateway and hosting
platform. Design decisions are recorded as ADRs in the main repository (`docs/adr/`).

## Development

```sh
scripts/check.sh   # formatting, Clippy, tests, cargo deny, cargo audit, secret scan
```

Requires the Rust toolchain from `rust-toolchain.toml`, `cargo-deny`, `cargo-audit` and
`gitleaks`, plus `cargo-fuzz` with a nightly toolchain.

## License

[AGPL-3.0-only](LICENSE)

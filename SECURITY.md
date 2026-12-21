# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

`pe-lens` is designed to inspect untrusted PE binaries without unsafe memory access (`#![forbid(unsafe_code)]`). If you find a parser panic, denial-of-service vector, or misparsing bug on crafted inputs, report it privately to **lukas.seidl1304@icloud.com**.

Include:
- Minimal crafted input or hex reproducer
- `pe-lens` version and Rust toolchain version
- Observed crash or unexpected output

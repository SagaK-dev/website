# Java Web Defense Plugin

A separate Jakarta Servlet filter plugin for HTTP-layer DDoS detection and mitigation.

## Features

- Per-IP token-bucket rate limiting
- Generic rolling quota and cooldown control
- EWMA-based traffic surge detection
- Temporary strict protection mode
- IPv4/IPv6/CIDR allowlist and blacklist
- Trusted-proxy-aware client IP resolution
- Asynchronous JSONL logging
- Offline Markdown trend reports (the v1 analyzer source is not present in this snapshot; see v2)

See `README_JA.md` for Japanese setup instructions.

This project is defensive only. It contains no attack generator, scanner, exploit, or outbound load tool.

The v1 artifact is a Servlet library, not an executable JAR. The optional admin status endpoint is not implemented in this snapshot. Use only trusted proxies that append the actual peer address to the forwarded chain.

IP list reloads are atomic across all three lists. Malformed or unreadable files prevent initial startup, and a failed runtime reload retains the last valid rules. Missing optional files and intentionally empty files denote empty lists. Replace rule files atomically when editing them on a running server.

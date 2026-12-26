# Java DDoS Web Plugin v2

A defensive-only Java 21 library that can be embedded before your web request handler.

## Features
- Per-IP token-bucket rate limit
- Rolling usage quota and cooldown (similar in concept to free-tier usage controls; not a clone of any private service)
- EWMA/absolute traffic surge detection and temporary stricter limits
- Exact-IP allowlist and blacklist
- Repeated-violation temporary blocking
- JSONL audit logging and Markdown analysis report
- Framework-neutral `WebDefensePlugin` API

## Build
```bash
mvn clean package
```

## Core integration
```java
var plugin = new DefenseEngine(Path.of("config/webshield.properties"));
var decision = plugin.inspect(new WebRequest(clientIp, method, path, headers, Instant.now()));
if (!decision.allowed()) {
  // Return HTTP 429 and Retry-After: decision.retryAfterSeconds()
  return;
}
// Continue normal web processing.
```

## Commands
```bash
java -jar java-ddos-web-plugin-v2.jar self-test
java -jar java-ddos-web-plugin-v2.jar analyze logs/access.jsonl reports/analysis.md
```

## Client-state capacity
The default constructor tracks at most 10,000 non-allowlisted client identities. New untracked clients receive HTTP 429 (`CLIENT_CAPACITY`, Retry-After: 1) when the bound is reached. Existing clients retain their quota and block history. Idle states are reclaimed only after their configured history windows and active block have expired, their token bucket has fully refilled, and no request is using them. Reclamation runs at most once per second. A different positive bound may be set using `new DefenseEngine(configPath, maxTrackedClients)`.

This limits the count of tracked identities, not the absolute JVM heap usage. Choose a bound and rolling quota suitable for the deployment and monitor capacity denials; production sizing is unverified. The integration must supply a canonical numeric client IP from a trusted source. This library does not parse forwarded headers itself.

## Security scope
This is application-layer mitigation. Put a CDN/cloud DDoS service and TLS reverse proxy in front of public production systems. Do not trust `X-Forwarded-For` unless the request came from a configured trusted proxy. This project contains no attack, scanning, flooding, or exploitation capability.

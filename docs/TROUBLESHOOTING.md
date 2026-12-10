# Nero Wire — Troubleshooting Guide

## Common Issues & Resolutions

### 1. Real Network Mode returns `unsupported_platform`
- **Cause**: The current host does not grant `CAP_NET_ADMIN` or Linux network namespaces (`CLONE_NEWNET`), e.g. standard non-root user, Android sandbox, Windows native, or macOS native.
- **Fix**: Run `nerowire capabilities` to inspect exact host support. Use `mode: simulation` for full unprivileged operation, or run Real Network Mode on Linux with `wire-nethelper`, WSL2 (Windows), or a Linux VM (macOS).

### 2. Server refuses to start on `0.0.0.0:7878`
- **Cause**: Security invariant blocking unauthenticated network exposure.
- **Fix**: Provide `--token <strong-random-token>` or set `NEROWIRE_API_TOKEN`, or keep default loopback binding `127.0.0.1:7878`.

### 3. Packet dropped with `MtuExceeded`
- **Cause**: Frame payload (plus optional VPN encapsulation overhead) exceeds link or interface MTU.
- **Fix**: Run `nerowire doctor --source <A> --target <B>` to pinpoint the exact link, then increase link MTU or reduce payload size.

### 4. Packet dropped with `FirewallBlocked`
- **Cause**: A matching `deny` or `reject` rule matched on `inbound`, `outbound`, or `forward` chain.
- **Fix**: Network Doctor returns the exact `blocking_firewall_rule` ID and affected node. Inspect node firewall rules via `nerowire node inspect <node>` or `nerowire node exec <node> -- fw status`.

### 5. `SUBNET_MISMATCH` during `nerowire validate`
- **Cause**: Two directly wired Layer 3 interfaces belong to different IPv4/IPv6 CIDR subnets without a router or L2 switch mediating.
- **Fix**: Assign addresses within the same CIDR subnet on both ends of the point-to-point link.

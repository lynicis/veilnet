# Veilnet — experimental WireGuard client

Approved. Vocabulary: [Veilnet glossary](../../GLOSSARY.md). [Implementation plan](../../docs/superpowers/plans/2027-01-01-veilnet-client.md).

## Intent and release boundary

Build a WireGuard implementation in Blood for its own sake. The first user has a working remote WireGuard peer and a client configuration, not a server to provision. They must be able to carry real IP traffic without installing `wg`, `wg-quick` or `wireguard-go`. Individual users and administrators are both in scope; client and server are usage roles, not distinct protocols.

**First milestone:** on macOS, run `veilnet up ./home.conf --foreground` with the Blood engine, complete a handshake with an independently operated reference WireGuard implementation, send and receive real IP traffic, then stop and restore the prior network state. Use a controlled single-peer split route and verify both directions at the remote end. Interface creation, a handshake alone, two Veilnet peers, or a native-engine pass do not meet this gate. This is a vertical slice, not the release.

**First experimental release:** a Blood-only client, in platform order macOS, Linux, Windows, targeting ARM64 and x86_64. One active tunnel per machine, one peer per profile, multiple saved profiles. Routing, DNS and traffic protection apply to the whole machine, including other users and system services. The native engine belongs to a later release. Production is a later goal, not a claim: require independent security review and interoperability evidence before reconsidering experimental status. License original work under MIT; keep third-party terms separate.

Not in this release: server administration, multiple simultaneous tunnels or peers, server selection or failover, mobile platforms, FreeBSD, a public library, a GUI, a remote management API, or compatibility with old command names and scripts.

## Approaches and boundaries

- A wrapper is simple but delegates the very protocol the project exists to implement. Native-only control removes the command dependency but still cannot prove Blood interoperability. A userspace-only engine meets that goal but gives up system acceleration. Choose a **hybrid**, building Blood first. When both engines ship, `auto` prefers an available compatible system engine, otherwise Blood. Explicit `blood` or `native` must never switch engines. Do not mask authorization, configuration or setup failures by falling back. Report the engine in status. Never migrate a running tunnel between engines.
- One `veilnet` executable serves the interactive CLI and on-demand daemon roles. Separate executables or a standalone library add distribution boundaries not needed by this client. Keep control, protocol and OS integration separate inside the package. No permanently running manager or always-required privileged CLI.
- Use Blood standard facilities, not a vendored WireGuard or crypto implementation. Limit platform dependencies to necessary OS interfaces and the explicitly permitted [Wintun adapter](https://www.wintun.net/) on Windows. A virtual interface driver supplies IP packets, not the WireGuard protocol. Check driver distribution terms before packaging.

## User contract

```sh
veilnet import ./home.conf
veilnet list --json
veilnet up home --kill-switch --timeout 30
veilnet status --json
veilnet down
veilnet remove home
veilnet up ./home.conf --foreground
```

`import` saves a named copy independent of its source. Direct file use is transient. Use a name for saved profiles and a path for files. Do not alter the source. `up` starts the background mode by default; `--foreground` stays attached and Ctrl+C is deliberate shutdown. `down` ends the current session; an optional name must match. Refuse concurrent starts rather than replacing an active connection. `status` distinguishes starting, active, reconnecting, disconnected and residual protection after failure. Show last handshake and traffic totals when available; do not equate an idle peer with a dead one. `list` and `status` have human and stable JSON output. Use stable exit codes, errors on stderr and no secret-bearing output, including on malformed input.

**Builder defaults for review:** use the filename stem as the profile name, reject name collisions and removal of an in-use profile, and have `down` succeed harmlessly when nothing remains to clean up. Never expose keys in command arguments. Keep logs ephemeral by default. `--verbose` and `--debug` must never reveal private, preshared or session keys, raw configurations or packet contents.

### Configuration and secrets

Read the supported subset of [wg](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8) and [wg-quick](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8) configuration. Standard protocol compatibility does not imply executing arbitrary configuration scripts.

| Section | Required for this client | Optional |
| --- | --- | --- |
| One `[Interface]` | `PrivateKey`, `Address` | `DNS`, `MTU`, `ListenPort` |
| One `[Peer]` | `PublicKey`, `Endpoint`, `AllowedIPs` | `PresharedKey`, `PersistentKeepalive` |

Accept IPv4, bracketed IPv6 and hostname endpoints with a port. Support IPv4 and IPv6 addresses and prefixes, including repeated list fields. Validate syntax, key sizes, ports, ranges, singleton duplicates and peer count before changing the network. Reject unsupported fields with location and field name, never their values. This includes `Table`, `SaveConfig`, `PreUp`, `PostUp`, `PreDown` and `PostDown`. Never execute hooks or silently reinterpret a profile.

Store only nonsecret metadata and secret references in the user's configuration directory. Keep imported private and preshared keys in macOS Keychain, Linux Secret Service or Windows Credential Manager under the user's identity. If the store is locked or absent, fail the affected operation without plaintext fallback. Avoid half-imports and orphaned credentials; removal deletes only Veilnet-owned material. Direct mode reads the user's file without importing its keys. Minimize key lifetime and wipe owned buffers on release. The original `.conf` remains the user's responsibility.

Headless Linux must support direct `.conf` use without a desktop session or Secret Service. This does not relax key storage requirements for `import`. Installation may require an administrator to register services, install a driver or authorize networking privileges. Choose minimum OS versions from demonstrated capabilities and record them before release.

## Process and privilege model

The unprivileged CLI reads user files and obtains credentials. The same executable enters a privileged service role on demand through an authenticated OS mechanism. First use may require authorization. Do not require users to run every command with elevation. Use local Unix domain sockets on macOS/Linux and a named pipe on Windows. Authenticate both ends, check the calling OS identity on every request, bind tunnel ownership to that identity and reject unauthorized access. Do not trust a caller-supplied identity, executable path, shell command or privileged file path. Revalidate structured requests at the privilege boundary. Never persist secrets in IPC diagnostics or recovery records.

The daemon owns the tunnel, adapter and network changes. Serialize start, shutdown and recovery across users. Only the initiating user or an authenticated system administrator may control the session or remove its protection. Administrative recovery must not require the owner's credentials or unlock the owner's key store.

Foreground mode attaches a controller to the same service. Ctrl+C requests a deliberate stop. Losing the controller unexpectedly does not stop an established tunnel. The on-demand service exits after its session and cleanup. Register an OS-triggered recovery action for abnormal daemon termination; cleanup must not depend on a later CLI invocation. `status` and `down` must work even if only recovery state remains.

## Blood engine

Follow the [WireGuard protocol](https://www.wireguard.com/protocol/) without private extensions: Noise handshake, authenticated transport, session key rotation and rekeying, replay protection, cookie replies and DoS protection, persistent keepalives, authenticated endpoint roaming and optional preshared keys. The engine exchanges UDP datagrams and clear IP packets with the platform adapter. Use utun on macOS, TUN on Linux and Wintun on Windows. Support IPv4 and IPv6 independently for outer UDP and inner packets. Apply `AllowedIPs` both to outbound peer selection and authenticated inbound source validation. Keep timers, session state and replay state per peer even with the single-peer limit.

**Toolchain dependency:** the inspected `std.crypto` exports X25519, BLAKE2s and ChaCha20-Poly1305, but not ready-made HMAC-BLAKE2s, WireGuard-compatible BLAKE2s key derivation or XChaCha20-Poly1305. Verify exact APIs and test vectors against the chosen toolchain. Add missing facilities upstream in Blood's standard library, not as local crypto or third-party fallbacks. Record the required toolchain revision when available. This is a separate prerequisite, not work already completed in this repository. Blood documents its cryptography as early and unaudited.

**Milestone sequencing (builder's choice):** require the upstream facilities used by the initiating handshake and authenticated transport before the first controlled test. A short test with a reference peer not requiring cookies may demonstrate the first milestone before XChaCha20-Poly1305 is available. It is not a complete client. Cookie support, responder behavior, rekeying and the rest of the protocol remain release gates. Never bypass a peer's cookie requirement or extend a session beyond protocol limits.

## Connection and recovery

1. Validate the profile and credentials, acquire exclusive ownership, resolve the endpoint and determine its physical route before changing DNS or default routes. Reserve the required transport path so tunneled traffic cannot recursively carry its own UDP packets.
2. Record only recoverable, nonsecret state before mutations. Prepare adapter, addresses, port, MTU (automatic unless configured), routes, DNS and requested protection. Stage changes so protected traffic cannot escape during setup. Start the handshake proactively, even if no application has sent data.
3. `up` succeeds only after the first authenticated handshake **and** successful network setup. Wait 15 seconds for the first handshake by default; `--timeout` sets positive seconds. On failure before activation, undo owned changes, including provisional protection, and return a nonzero result. No public Internet probe is required.
4. After activation, preserve the session across transient packet loss, sleep and network changes. Refresh endpoint resolution and physical route as needed, honor authenticated roaming, and retry through the protocol's normal timers. The initial timeout does not terminate recovery. Do not change servers. Retain protection if enabled.
5. On `down` or foreground Ctrl+C, stop forwarding, reverse owned changes, release protection last, erase session material and exit. Preserve unrelated network changes made during the session. If cleanup fails, report it and retain enough state for another authorized `down` rather than claiming success.

### Traffic policy

- **Routing:** derive split routes from `AllowedIPs`; leave unrelated traffic alone. A default prefix selects full tunneling for that family. In full mode, block ordinary traffic the tunnel cannot carry, including IPv6 on an IPv4-only VPN. If the other family has only selected prefixes, tunnel those and block its remaining ordinary traffic. This rule applies while connected even without the optional kill switch.
- **Local networks:** full mode blocks direct LAN access by default. `veilnet up home --allow-lan` explicitly permits direct access to local networks, not a general bypass for other routes or DNS. Preserve the VPN transport path and essential link control traffic. Refuse activation if overlapping routes or existing network policies prevent safe enforcement. Never overwrite unrelated firewall rules.
- **DNS:** restore previous settings on shutdown. In split mode a configured DNS list handles all system queries; without it leave resolver settings unchanged. Domain-specific split DNS is deferred. In full mode or with the kill switch active, permit only tunnel-routed resolvers, even with `--allow-lan`. **Builder default:** if no safe resolver is usable, report the DNS limitation and block unsafe lookups rather than silently reverting to physical-network DNS.
- **Endpoint changes:** resolve the initial hostname before activation. On loss of contact, try known endpoint addresses first. While the kill switch is protecting a session, never issue an out-of-tunnel DNS request, including for the endpoint itself. If no address works and no safe resolver is reachable, surface the recovery failure and retain protection; the owner can stop and reconnect explicitly.
- **Kill switch:** off by default. `--kill-switch` protects VPN-bound traffic without capturing unrelated split traffic. Require OS enforcement independent of the daemon. If it cannot be installed, refuse activation. Keep an OS-protected, nonsecret recovery record distinguishing provisional setup from a committed session.

### Recovery contract

| Event | Required outcome |
| --- | --- |
| Setup interrupted before activation, including first-handshake timeout | Roll back provisional network changes and protection. |
| Active session loses connectivity or the foreground controller disappears | Keep the session and its policy; recover connectivity without changing servers. |
| Daemon dies without active protection | OS-triggered recovery restores owned routes, DNS and interface state automatically. |
| Daemon dies with active protection | OS-triggered recovery preserves blocking without a gap. Report residual protection and allow authorized cleanup. |
| Owner logs out | Keep active protection independent of the user session. An administrator can release it. |
| Authorized `down` or foreground Ctrl+C | Restore owned settings, then release protection. |
| Machine reboots | Protection expires. Reconcile stale owned state without reapplying the previous session's policy. |

## Verification and completion

- Use `blood check` and `blood test` for package checks. Test standard cryptographic vectors in the providing library, then independent protocol fixtures, invalid input, replay and tampering, rekey and cookie handling, parser fuzzing, injected setup failures and rollback. Use isolated keys; never require a user's VPN credentials.
- Prove the macOS milestone against a controlled remote reference peer with the Blood engine selected. Observe bidirectional IP traffic, not just counters, and compare routes, DNS and interface state before and after. Use isolated machines for privileged network tests, never silently replace a developer's default route.
- For release, exercise each supported OS and architecture, both inner and outer IP families, split/full routes, DNS and opposite-family leak checks, stored and direct profiles, privileges, JSON/exit behavior, foreground and daemon lifecycles. Include unreachable endpoints, network changes, recovery after daemon death, intentional disconnect, and inability to install protection. Verify leaks from outside the process and check that unrelated traffic and system changes survive. Test native selection separately when that engine ships.
- Verify every recovery row, including logout versus reboot, controller loss versus Ctrl+C, and automatic cleanup before any further CLI request. Verify system-wide traffic from a second account, refusal of unauthorized `down` and administrator recovery. Check direct LAN denial and `--allow-lan`, mixed-family routes, unsafe overlap rejection, split DNS with and without configured resolvers, and endpoint address changes without external DNS under protection. On headless Linux verify direct use and refusal to import when no safe key store exists.
- **Test matrix (builder's choice):** run the shared protocol conformance suite plus bidirectional reference-peer traffic on each OS/architecture for all four outer/inner IPv4 and IPv6 combinations. Record the exact OS, toolchain, driver and reference peer versions tested. Untested combinations are not passes.
- Measure throughput, latency and CPU from the first working slice under comparable conditions against `wireguard-go` as a test reference only. Correctness precedes optimization; no speed target blocks the first milestone.

**Left to the builder:** internal module boundaries, exact platform authorization and firewall mechanisms, IPC encoding, persistence layout, output schema and numeric exit codes, test harness and benchmark tooling. These choices must satisfy the observable constraints above. Prove platform feasibility before promising support; do not silently drop unsupported guarantees.

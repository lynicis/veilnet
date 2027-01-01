# Veilnet WireGuard Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Carry real IP traffic from macOS to an independent WireGuard peer using Blood, then ship the experimental client on all six target combinations.

**Architecture:** One executable, two roles: user CLI and on-demand privileged service. A per-peer Blood engine consumes IP packets, datagrams and timers; platform code owns the adapter, machine-wide policy and recovery. Test each boundary independently, then prove the entire path from outside the process.

**Tech Stack:** Blood, `std.crypto`, `std.sys`, narrowly scoped OS FFI; utun, Linux TUN, Windows Wintun.

**Spec:** [Approved client design](../../../.scratch/veilnet-client/spec.md) · [Glossary](../../../GLOSSARY.md). Read both before executing.

## Global Constraints

- Release order macOS → Linux → Windows; ARM64 and x86_64. Blood-only for this release. No runtime `wg`, `wg-quick`, `wireguard-go`, native engine, external crypto or local substitute for missing stdlib crypto.
- One machine-wide session, one peer per profile. Only its owner or an authenticated administrator controls it. No remote API, arbitrary shell commands, secret logging or plaintext credential fallback.
- First handshake timeout 15 seconds, positive `--timeout` override. Network setup AND authenticated contact are required. Preserve unrelated OS state. Keep network tests off the developer's live network.
- Experimental, MIT for original code. Audit and interoperability evidence precede any production claim. No speed threshold. Use the [WireGuard protocol](https://www.wireguard.com/protocol/) as the wire contract, not the behavior of two copies of Veilnet.

## Review Focus

1. A repeated list split over lines must not overwrite earlier routes; a second peer must never merge into the first (2).
2. A rejected or replayed packet must not update the endpoint or suppress a later valid packet (5).
3. Simultaneous `up` calls from different users must not race into two network owners (7).
4. A crashed service must not restore stale DNS over a newer user change or remove another firewall rule (8, 12).
5. A physical LAN route or alternate IP family must not bypass full mode, even when the endpoint hostname changes (11).

---

## Work boundaries and verification

- **Upstream Blood:** tasks 1 and 10 are separate stdlib deliveries. No Blood source checkout is part of this package. Work only in an authorized upstream checkout; do not patch the installed compiler. If unavailable, record the blocked gate and proceed with independent tasks 2, 3 and 6. Never invent a passing pin.
- **First tunnel:** 2 → 3 → 6 → 7 → 8 runs independently of 1 + 2 → 4 → 5. Both paths join at 9. The first milestone is task 9, not an experimental release.
- **Release:** 10–13 complete the engine, network policy, recovery and profile management. Port the same contracts in 14 and 15; task 16 is sign-off. Native selection is a separate future project.
- Keep source beside `main.blood` in namespace `veilnet`. Each **Files** entry names new files unless marked modify. Tests live in the named sibling `*_tests.blood`. Signatures below specify the application boundary; declare Blood `needs` on effectful implementations and propagate typed failures. No host I/O inside packet or policy functions.
- Each **Red** names a test and expected assertions. Run the listed command before the implementation: require the missing behavior to fail, not a missing fixture, unavailable runner or unmatched filter. **Green** reruns it with at least one selected test, no failures or refusals. For each completed package task run `blood check && blood test` after the last edit. Commit only the named changes via the selective commit tool. Privileged scenarios use separate opt-in lab scripts, never the default package tests.

## A. Toolchain and first macOS tunnel

### 1. Supply the prerequisite key-derivation API upstream

**Files:** Blood source tree `std/crypto/hmac.blood`, `std/crypto/hkdf.blood` (modify), `std/crypto/blake2s_kdf_tests.blood`; Veilnet `package.blood` (modify only after availability).

**Interfaces:** consume `std.crypto.Blake2s`; proposed upstream `hmac_blake2s(key: [u8], data: [u8]) -> [u8; 32]`, `hkdf_blake2s_extract(salt: [u8], ikm: [u8]) -> [u8; 32]`, `hkdf_blake2s_expand_into(prk: [u8], info: [u8], mut out: [u8]) fails { HkdfError }`. Reconcile actual upstream signatures before changing any consumer.

- [ ] **Red:** `blood map std.crypto --names --limit 1000` on the selected toolchain. On 0.0.25 no dedicated exports were found. In Blood add `blake2s_kdf_vectors`: assert exact bytes against independently generated fixed vectors for empty/nonempty input and 32/64/96-byte output, including a long HMAC key. Run `blood test -k blake2s_kdf_vectors` upstream.
- [ ] **Implement:** follow existing stdlib HMAC/HKDF contracts, including invalid lengths and wiping. Keyed BLAKE2s is not HMAC. Require upstream review; use the existing exports instead if already supplied.
- [ ] **Green:** rerun vectors and upstream checks, then verify the installed compiler with `blood show --sig std.crypto.hmac_blake2s std.crypto.hkdf_blake2s_extract std.crypto.hkdf_blake2s_expand_into`. Pin the first verified published version via `blood toolchain use` in Veilnet. A local compiler can exercise tests, not establish a distributable pin.
- [ ] **Commit separately:** `crypto: support BLAKE2s HMAC and HKDF` upstream; `build: pin verified Blood crypto support` here.

### 2. Parse a direct profile without touching the host

**Files:** `profile.blood`, `profile_tests.blood`. **Interfaces:** `parse_profile(text: [u8]) -> Profile fails { ConfigError }`; `Profile` owns addresses, DNS, optional MTU/listen port, private key and exactly one `Peer` with public key, optional PSK, endpoint, prefixes and keepalive. `ConfigError` carries line, recognized field and reason only.

- [ ] **Red:** `blood test -k profile_`. `profile_lists`: assert two repeated `AllowedIPs` lines containing three prefixes yield all three, including IPv6. `profile_invalid`: reject malformed base64, 31/33-byte keys, missing required fields, duplicate singleton or peer, invalid port/prefix, hooks, `SaveConfig`, `Table` and unknown fields without echoing input. Include a secret sentinel in a malformed line.
- [ ] **Implement:** use the spec's field table, `std.enc` base64 and `std.sys.SocketAddr` for literals. Keep hostnames unresolved. Accept CRLF, comments, comma lists, IPv4 and bracketed IPv6. Retain host bits for interface addresses, normalize network prefixes. Minimize copies and wipe owned secret buffers on failure and release.
- [ ] **Green:** rerun `blood test -k profile_`; include direct file parsing without access to a credential store.
- [ ] **Commit:** `feat: validate single-peer WireGuard profiles`.

### 3. Define the user command and rendering contract

**Files:** `cli.blood`, `cli_tests.blood`. **Interfaces:** `parse_command(args: [str]) -> Command fails { UsageError }`, `render_status(status: Status, json: bool) -> str`, `render_list(names: [str], json: bool) -> str`. `Command` carries `Up` options, optional `Down` name, `Status`, `List`, `Import` or `Remove`; `Status` carries phase, profile, engine, last handshake and byte counters, never keys.

- [ ] **Red:** `blood test -k cli_`. `cli_up` asserts `up home` means a saved profile, `up ./home.conf --foreground` a transient one; defaults `(timeout, kill_switch, allow_lan) == (15, false, false)`. Assert `--timeout 30` accepted, zero, overflow and conflicting arguments rejected. `cli_json` parses output and compares all public fields, including null last handshake. Test escaped names and stderr redaction with `--verbose` and `--debug`.
- [ ] **Implement:** support only the approved syntax. `Command.Up` holds an `Up` record with target, foreground, timeout in seconds, kill switch and LAN flags. Stable statuses: `disconnected`, `starting`, `active`, `reconnecting`, `protected`. Exit codes: 0 success, 1 operational failure, 2 usage/configuration, 3 authorization, 4 initial timeout, 5 session conflict. JSON only on stdout for `list`/`status`; never dump a `Profile`.
- [ ] **Green:** rerun `blood test -k cli_`. Wire only working operations into the executable in 9 and 13; reject unavailable options rather than pretending to apply them.
- [ ] **Commit:** `feat: define Veilnet commands and secret-free output`.

### 4. Authenticate a reference peer

**Files:** `handshake.blood`, `handshake_tests.blood`, `wire_fixtures_tests.blood`. **Interfaces:** consume task 1 and `Profile`; `initiate(profile: Profile, entropy: InitiatorInput) -> Pending fails { ProtocolError }`, `accept_response(mut pending: Pending, packet: [u8]) -> Session fails { ProtocolError }`. `Pending` owns the outbound initiation and transient state. `InitiatorInput` supplies fresh OS randomness, index and protocol timestamp; fixtures are test-only.

- [ ] **Red:** `blood test -k handshake_`. `handshake_reference` compares initiation bytes and resulting direction-specific keys with a fixed independent test transcript, with and without PSK. `handshake_reject` asserts wrong peer, index, length, tag and stale response cannot create a session. Record fixture provenance; no real credentials.
- [ ] **Implement:** use the standard WireGuard initiator transcript, `std.crypto.x25519_shared`, BLAKE2s, upstream KDF and authenticated encryption. Generate live inputs from OS randomness and time, never fixture constants. Wipe discarded state. Reject unsupported cookie challenges at this stage; never bypass them.
- [ ] **Green:** rerun `blood test -k handshake_`; confirm a rejected response does not invalidate a subsequent valid response for that attempt.
- [ ] **Commit:** `feat: authenticate a WireGuard responder using Blood`.

### 5. Move IP packets through an authenticated session

**Files:** `transport.blood`, `transport_tests.blood`. **Interfaces:** consume `Session` and `Peer`; `seal_ip(mut session: Session, peer: Peer, ip: [u8], mut out: [u8]) -> u64 fails { ProtocolError }`, `open_ip(mut session: Session, peer: Peer, packet: [u8], mut out: [u8]) -> u64 fails { ProtocolError }`. Return written length, zero for authenticated keepalive.

- [ ] **Red:** `blood test -k transport_`. Assert exact independent frame/plaintext pairs, dropped duplicate and stale counters, accepted reordered packets, unchanged receive state after forged high counter, dropped wrong source or destination, valid IPv4/IPv6 lengths, malformed padding/length rejection and no payload delivery for keepalives.
- [ ] **Implement:** authenticate before committing receive state; apply source and destination prefix policy, receiver identity and protocol lifetimes. Reserve send counters once, never reuse them. Use caller-owned packet buffers; report authenticated activity separately from dropped packets.
- [ ] **Green:** rerun `blood test -k transport_`; include truncated frames at each header boundary and near-limit counter tests without sending live traffic.
- [ ] **Commit:** `feat: carry authenticated IP traffic and enforce peer prefixes`.

### 6. Make connection ownership and rollback deterministic

**Files:** `lifecycle.blood`, `lifecycle_tests.blood`. **Interfaces:** `transition(mut state: Connection, event: Event) -> Vec<Action>`; consume `Up` options, produce `Status` and ordered effects. `Connection` tracks owner, attempt ID, first-contact and setup flags, deadline, phase and applied changes. Feed completion events back with their attempt ID.

- [ ] **Red:** `blood test -k lifecycle_`. Assert neither setup nor handshake alone publishes success, both orderings work, timeout at 15 s reverses provisional changes, 30 s override works, late success cannot resurrect a stopped attempt, idle is not disconnected, active loss retries without the startup deadline. Mismatched `down` refuses; idle `down` succeeds.

  ```blood
  test "lifecycle_activation" {
      let state = Connection.starting(7, 15)
      let first = transition(mut state, .SetupComplete(7))
      assert state.phase == .Starting
      let stale = transition(mut state, .Authenticated(6))
      assert state.phase == .Starting
      let current = transition(mut state, .Authenticated(7))
      assert state.phase == .Active
  }
  ```

- [ ] **Implement:** `Connection.starting(attempt: u64, timeout_seconds: u64) -> Connection` starts a fresh attempt. Match completion events only to that attempt. Serialize ownership and transitions, separate controller loss from Ctrl+C, reverse only applied changes, keep residual state on cleanup failure. Use monotonic deadlines, not wall-clock subtraction.
- [ ] **Green:** rerun `blood test -k lifecycle_` with controlled clock events; assert every failure position before activation leaves no successful session.
- [ ] **Commit:** `feat: model connection activation and reversible shutdown`.

### 7. Authenticate local control on macOS

**Files:** `control.blood`, `control_tests.blood`, `macos_service.blood`, `packaging/macos/veilnet.plist`, modify `package.blood`. **Interfaces:** `authorize(caller: Identity, owner: Option<Identity>, command: Command) -> bool`; `decode_request(frame: [u8]) -> Request fails { ControlError }`. `Request` binds a command to validated data, never a claimed UID or privileged path. `Identity` comes from OS peer credentials.

- [ ] **Red:** `blood test -k control_`. Assert owner/admin versus stranger, oversize and truncated frames, forged IDs and two concurrent claims yielding one winner. Reject unauthenticated service launch and privilege-bearing file paths.
- [ ] **Implement:** use launchd activation, a protected Unix socket and mutually checked OS identities. Limit installation and service invocation to a trusted executable. Revalidate structured requests, serialize claims, keep secrets out of argv and persisted IPC. Use exact FFI allowlists. Install only in the isolated test machine.
- [ ] **Green:** rerun `blood test -k control_`; task 9 verifies actual cross-account behavior through the installed binary.
- [ ] **Commit:** `feat: protect local Veilnet control and exclusive ownership`.

### 8. Own and restore a macOS split route

**Files:** `network.blood`, `network_tests.blood`, `macos_network.blood`, `recovery.blood`, modify `package.blood`. **Interfaces:** `plan_routes(profile: Profile, endpoint: std.sys.SocketAddr, options: Up) -> NetworkPlan fails { PolicyError }`; service operations `apply_network(plan: NetworkPlan, mut record: Recovery) fails { NetworkError }`, `restore_network(mut record: Recovery) fails { NetworkError }`.

- [ ] **Red:** `blood test -k network_`. For a controlled peer route, assert physical endpoint reachability, selected prefixes only, automatic/manual MTU, reverse cleanup on each failed operation and preservation of a later unrelated DNS or route update.
- [ ] **Implement:** use utun and native routing APIs. Resolve before mutation; journal nonsecret ownership and prior values before changes. Restore only still-owned entries. Keep the first lab case split-only, reject unimplemented policies before mutation. Handle utun family framing outside the engine.
- [ ] **Green:** rerun `blood test -k network_`; task 9 verifies the OS adapter and journal against real host observations.
- [ ] **Commit:** `feat: configure and restore a macOS split tunnel`.

### 9. First milestone: real macOS tunnel

**Files:** modify `main.blood`, `macos_service.blood`; create `runtime.blood`, `runtime_tests.blood`, `lab/macos-tunnel.sh`, `lab/measure.sh`. **Interfaces:** `run_client(command: Command) -> u8`, `run_service() fails { ServiceError }` dispatch tasks 2–8. `main` obtains `std.os.args()` and propagates exit status. Remove the greeting and its obsolete test together.

- [ ] **Red:** `blood test -k runtime_` for proactive handshake before application traffic, refused endpoint and startup rollback. In a disposable macOS guest with an authorized, independently managed reference peer, `sh lab/macos-tunnel.sh` must fail if the binary reports success but no packets cross. Require lab opt-in, disposable keys, a private split prefix and an out-of-band recovery channel before any network change. All lab runners write one JSON result per case with `os`, `arch`, `outer`, `inner`, `case`, `passed` and `versions` fields and no keys or configuration data.
- [ ] **Implement:** connect `std.sys.bind_udp`, `Net.send_to`/`recv_from`, utun, timers and IPC. Drive the first handshake proactively. Support direct `up ./home.conf --foreground`, background `up`, `status`, `down` and deliberate Ctrl+C. Service owns resources; CLI reads the file. No native WireGuard provider on the client.
- [ ] **Green:** `blood test -k runtime_`, `blood build`, then `sh lab/macos-tunnel.sh` in the guest. Require remote-observed request and reply plus independently initiated return traffic, counters, owner/admin authorization, refusal of a second user and restored interface/routes/DNS. Repeat against an unreachable endpoint. Fail rather than skip if lab prerequisites are missing.
- [ ] **Measure:** `sh lab/measure.sh` on the same isolated path records throughput, latency and CPU for Veilnet and a separate `wireguard-go` baseline with identical MTU, endpoints and offered load. Record actual results only.
- [ ] **Commit:** `feat: connect the Blood client to an independent WireGuard peer on macOS`.

## B. Complete the experimental client

### 10. Finish protocol coverage

**Files:** upstream `std/crypto/xchacha20_poly1305.blood` and `std/crypto/xchacha20_poly1305_tests.blood`; Veilnet `session.blood`, `session_tests.blood`, modify `package.blood`, `handshake.blood`, `runtime.blood`. **Interfaces:** upstream `xchacha20_poly1305_{seal,open}_into` matching existing ChaCha20-Poly1305 operations with a 24-byte nonce. `advance_peer(mut peer: PeerState, event: PeerEvent) -> Vec<PeerAction>` consumes timed, authenticated and network-change events.

- [ ] **Red:** upstream `blood test -k xchacha20_` against published vectors and modified tags. In Veilnet `blood test -k session_`: assert cookie challenge/response, responder initiation, stale timestamp rejection, bounded overload behavior, key overlap and expiry, keepalive scheduling, authenticated roaming only, wake/rebind and retry.
- [ ] **Implement:** deliver upstream API and pin as in 1. Complete standard responder, cookie, rate-control, rekey and retransmission behavior. Refresh local routes after network changes; no automatic server selection. No release if any protocol path is missing. After a sleep/wake or interface change re-evaluate the endpoint route and MTU without replacing explicit profile values.
- [ ] **Green:** rerun both filters in their repositories. Verify PSK and no-PSK sessions across rekey against the reference peer in task 16.
- [ ] **Commit separately:** `crypto: supply XChaCha20-Poly1305` and `feat: complete WireGuard session lifecycle`.

### 11. Enforce traffic and resolver policy

**Files:** modify `network.blood`, `network_tests.blood`, `macos_network.blood`, `runtime.blood`; create `lab/policy.sh`. **Interfaces:** extend `NetworkPlan` from 8 with per-family routes, transport exceptions, LAN restrictions, DNS and enforcement policy. `resolve_retry(known: [std.sys.SocketAddr], protected: bool, safe_dns: bool) -> ResolutionAction`.

- [ ] **Red:** `blood test -k network_` for both defaults, mixed families, more-specific LAN routes, `--allow-lan`, conflicting routes, split resolver override/absence, protected hostname changes and no safe resolver. Assert no physical DNS request under protection.
- [ ] **Implement:** enforce the spec's traffic policy through owned system rules, including opposite-family blocks even without kill switch. Allow only essential transport exceptions. Try cached endpoint addresses first. Restore resolver state conditionally. Refuse ambiguous enforcement before activation.
- [ ] **Green:** rerun the filter and `sh lab/policy.sh` in the lab; observe physical and tunnel interfaces externally during setup, active use and shutdown. Require no forbidden egress, unchanged unrelated split traffic and effective LAN opt-in.
- [ ] **Commit:** `feat: enforce full and split tunnel routing and DNS policy`.

### 12. Recover safely without a running controller

**Files:** modify `recovery.blood`, `lifecycle.blood`, `macos_service.blood`, `macos_network.blood`, `packaging/macos/veilnet.plist`; create `recovery_tests.blood`, `lab/recovery.sh`. **Interface:** `recover(record: Recovery, current_boot: str) -> Vec<Action>` maps protected journal state to task 6 actions.

- [ ] **Red:** `blood test -k recovery_` asserts every row in the spec's recovery table, failure after each journal write, retryable cleanup and preservation of another firewall rule. A stale record never reinstalls protection on a new boot.
- [ ] **Implement:** activate durable OS enforcement before exposing protected traffic; commit the session only after successful setup and contact. Configure OS-triggered cleanup without another CLI command. Retain blocking on protected crash or logout, release last on authorized stop. Separate boot identity from process identity.
- [ ] **Green:** rerun filter and `sh lab/recovery.sh` in a disposable guest. Observe continuously from outside while interrupting startup, killing controller versus daemon, logging out, recovering as admin and rebooting. Assert no transient leak and automatic rollback without protection.
- [ ] **Commit:** `feat: recover machine-wide protection after service failure`.

### 13. Store named profiles without persisting secrets in metadata

**Files:** `profiles.blood`, `profiles_tests.blood`, `macos_keys.blood`; modify `main.blood`, `runtime.blood`, `package.blood`. **Interfaces:** `import_profile(path: str) -> str`, `load_profile(name: str) -> Profile`, `list_profiles() -> Vec<str>`, `remove_profile(name: str)`, each `fails { ProfileError }` in user context.

- [ ] **Red:** `blood test -k profiles_`: verify independence from source edits, duplicate stems, unsafe names, active removal, locked store, partial writes, rollback, no key in metadata/logs and transient mode with no store. Verify `list --json` never exposes credentials.
- [ ] **Implement:** use per-user metadata and Keychain references, atomic publication with owned-secret cleanup, and collision refusal. Wire `import`, `list`, named `up` and `remove`. Never modify the source file. Exercise verbose/debug redaction on all error paths.
- [ ] **Green:** rerun filter; in the lab import an ephemeral profile, move its source, connect by name, disconnect, remove and confirm both secrets are gone without disturbing unrelated entries.
- [ ] **Commit:** `feat: manage saved profiles with user-owned credentials`.

## C. Platform parity and release evidence

### 14. Linux parity including headless use

**Files:** `linux_service.blood`, `linux_network.blood`, `linux_keys.blood`, `linux_tests.blood`, `packaging/linux/veilnet.service`, `packaging/linux/veilnet.socket`, `lab/linux.sh`; modify `package.blood` and platform dispatch in `runtime.blood`.

**Interfaces:** implement 7–8, 11–13 object and service contracts unchanged. Target a documented systemd environment first; no desktop session required for direct mode.

- [ ] **Red:** `blood test -k linux_` on Linux: assert peer credentials, resolver restoration, policy ownership and direct-file success versus import refusal without Secret Service.
- [ ] **Implement:** TUN, native route/firewall interfaces, local socket activation and failure recovery, system DNS integration and Secret Service. Avoid shelling out to WireGuard tools.
- [ ] **Green:** rerun filter and `sh lab/linux.sh` on isolated Linux; replay the milestone, policy and recovery cases, including a headless account. Record exact tested service and OS requirements.
- [ ] **Commit:** `feat: support Linux and headless WireGuard clients`.

### 15. Windows parity

**Files:** `windows_service.blood`, `windows_network.blood`, `windows_keys.blood`, `windows_tests.blood`, `packaging/windows/install.ps1`, `lab/windows.ps1`; modify `package.blood` and `runtime.blood`.

**Interfaces:** same as 14, using Windows identities and a local-only, access-controlled named pipe.

- [ ] **Red:** `blood test -k windows_` on Windows: assert unauthorized identity rejection, missing or incompatible Wintun failure before mutation, credential isolation and rollback of owned rules only.
- [ ] **Implement:** use an on-demand Windows service with recovery, Wintun, native route/DNS and filtering APIs, Credential Manager. Verify driver licensing and trusted loading on both architectures. Do not install drivers during ordinary CLI use.
- [ ] **Green:** rerun filter and `pwsh -File lab/windows.ps1` in isolated guests; require the same external traffic, authorization, recovery and profile outcomes as Linux.
- [ ] **Commit:** `feat: support Windows clients using Wintun`.

### 16. Prove release eligibility

**Files:** `parser_fuzz_tests.blood`, `lab/matrix.blood`, `LICENSE`, `README.md`; extend the platform lab runners from 9, 11, 12, 14 and 15. **Interface:** `blood run lab/matrix.blood -- <results-directory>` consumes per-run machine-readable results, rejecting absent or duplicate target cases.

- [ ] **Red:** add `parser_fuzz` tape tests for configuration, IPC and packet decoding: truncation, invalid lengths and malformed inputs must not trap, leak secrets or commit invalid state. Feed the matrix checker results missing one architecture or one IP pairing and require nonzero exit.
- [ ] **Implement:** require three OSes × two architectures × four inner/outer IP combinations = 24 successful independent-peer traffic cases. Also require the shared protocol tests, rekey, leak, lifecycle, CLI, privilege, secret and recovery checks on every target. Record OS/toolchain/driver/peer versions and first supported versions. Include MIT terms for original work, distinct third-party notices and explicit experimental limits in release instructions.
- [ ] **Green:** `blood test -k parser_fuzz --fuzz 1000`, `blood check && blood test`, then the matrix command against real lab evidence. Require no untested combinations, failures or refusals; no fabricated results. Record comparable performance data separately, never as a correctness substitute.
- [ ] **Commit:** `test: gate experimental release on cross-platform interoperability`. Independent security review remains mandatory before any production claim.

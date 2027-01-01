# Veilnet

Veilnet establishes and manages WireGuard tunnels for individual users and network administrators.

## Language

**WireGuard Interface**:
A local virtual network interface with its own WireGuard identity and a set of configured **Peers**.

**Peer**:
A remote WireGuard participant identified by its public key on a **WireGuard Interface**. Either side can initiate a **Handshake**.
_Avoid_: Client or server as a permanent protocol role

**Tunnel Client**:
The local participant that initiates a **Handshake** with a configured remote **Peer** to reach a network through a **Tunnel**. Client describes how the tunnel is used, not a distinct WireGuard identity.

**Handshake**:
An exchange that authenticates both sides and establishes keys for encrypted traffic.

**Tunnel**:
An encrypted path for IP packets between a **WireGuard Interface** and a **Peer**. One interface can carry traffic for multiple peers.

**Tunnel Engine**:
The WireGuard implementation responsible for **Handshakes** and encrypted traffic on a **WireGuard Interface**. This can be the system's implementation or Veilnet's own.

**Profile**:
A named configuration for a **WireGuard Interface** and its **Peers**. A saved profile does not imply a running tunnel.

**Imported Profile**:
A **Profile** saved under a local name for repeated use, independent of the original configuration file.

**First Handshake**:
The first successful **Handshake** with the configured **Peer** during a connection attempt. It confirms contact with that peer, not reachability of every destination behind it.

**Active Tunnel**:
A **Tunnel** that has completed its **First Handshake** and has not been deliberately closed. Temporary loss of contact with the **Peer** does not end the active session.

**AllowedIPs**:
The IP prefixes associated with a **Peer**. They select that peer for outbound destinations and restrict which source addresses are accepted from it.

**Full Tunnel**:
A routing mode in which the VPN is the default path for traffic in an IP address family.

**Split Tunnel**:
A routing mode in which only selected destination networks use the VPN.

**Kill Switch**:
A machine-wide policy that prevents traffic meant for an **Active Tunnel** from leaving outside it. Protection survives loss of contact, a crash or logout and ends on authorized disconnection or reboot.

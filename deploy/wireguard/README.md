# Venice Bridge WireGuard VPS configuration

**Status:** templates only. No VPS is provisioned and no service is running.

This is the future host-managed WireGuard endpoint for an ordinary Linux VPS, including a possible future Oracle instance. It is separate from Railway and Vercel deployments.

## Example address plan

| Role | Example address |
|---|---|
| VPS wg0 | 10.77.0.1/24 |
| Bridge gateway | 10.77.0.2/32 |
| Test phone A | 10.77.0.10/32 |
| Test phone B | 10.77.0.11/32 |

These are placeholders, not allocated peers. Before deployment, choose a subnet that does not overlap with the provider network, Venice LAN, or users' home LANs.

## Files

- wg0.conf.example: server interface and peer placeholders.
- peer.conf.example: split-tunnel client template.
- .gitignore: helps prevent accidental commits of live configuration and key files.

Never put private keys, preshared keys, enrollment tokens, or real peer configuration in Git. Generate private keys on the device or server that owns them with restrictive file permissions. Only the corresponding public key belongs in the opposite peer's configuration.

## Host prerequisites

- Supported Linux VPS with root access and WireGuard tools/kernel support.
- Provider firewall/security rules allowing inbound UDP 51820.
- Host firewall allowing UDP 51820 and SSH only from intended administration sources.
- Stable public endpoint or DNS name.
- Unique keypair for every peer.

For an overlay where the VPS itself hosts Bridge services, IP forwarding is not required. Enable forwarding only if a reviewed design later requires routing between VPN peers and another subnet.

## Generate keys on the owning host

Run on the VPS for the server key, and on each client for its own key:

~~~sh
umask 077
wg genkey | tee privatekey | wg pubkey > publickey
~~~

Keep privatekey secret. Transfer only publickey to the administrator configuring the opposite peer. Never reuse one peer's keypair for multiple devices.

## Configure and start on a Linux VPS

1. Install the distribution's WireGuard package.
2. Create /etc/wireguard/wg0.conf from wg0.conf.example and replace placeholders locally.
3. Set ownership to root and permissions to 0600.
4. Open UDP 51820 in both provider and host firewalls.
5. Start with: systemctl enable --now wg-quick@wg0
6. Verify with wg show and inspect service logs.
7. Allow only required VPN addresses and ports to reach Venice services.

Do not expose Bridge administration, databases, or internal metrics publicly merely because WireGuard is present.

## Routing policy

The peer template uses split tunneling: only 10.77.0.0/24 travels through the VPN. It does not route all phone internet traffic through the VPS. Local Venice Wi-Fi and gossip remain independent.

WireGuard is a network tunnel, not Venice membership. A connected peer must still authenticate with Venice identity and pass application authorization. Application end-to-end encryption remains necessary because a VPN endpoint can see traffic after tunnel decryption.

## Railway and Vercel

Railway encrypts private service-to-service traffic using its own WireGuard-based private network. That is not a customer-controlled public WireGuard endpoint. Railway's published NetBird template uses a rootless userspace peer because containers do not receive a TUN device or NET_ADMIN; Railway's docs also state inbound UDP is not accepted. This can be a temporary private-network connector, not a conventional UDP WireGuard VPS server.

Vercel Functions are request-oriented compute, not a Linux host with a persistent WireGuard interface, TUN device, and UDP listener. Use Vercel for the website/dashboard, not as the WireGuard endpoint.

## Deployment safety

These are examples only. Do not deploy until provider, firewall, address plan, peer enrollment, secret storage, backup, and rollback are reviewed. No production credentials are expected or committed here.

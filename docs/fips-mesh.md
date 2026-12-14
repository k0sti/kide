# FIPS mesh acceptance

FIPS remains experimental: the local namespace fixture passes, but the
Linux–macOS acceptance run is still pending. A local fixture is not evidence
of two real machines. No Kota service participates in this fixture's data path.

## Pins and interface

| Component | Revision |
| --- | --- |
| Kide code under test | This recipe's commit, based on `c72645a` (format/protocol 8); record `git rev-parse HEAD` |
| FIPS | [v0.5.3, `f4a5b4a8e61e340e6be7551608109a5c399f8353`](https://github.com/jmcorgan/fips/tree/f4a5b4a8e61e340e6be7551608109a5c399f8353) |
| FIPS build | Its checked-in `Cargo.lock`, `flake.lock`, Rust 1.94.1 toolchain |
| Local host | Linux x86_64, unprivileged user/network namespaces, `/dev/net/tun` |

FIPS is an external daemon, not a Kide Cargo dependency. Build Kide with the
default CLI features (including `fips`). Keep the existing IPv6/TCP adapter:
`fd || SHA256(x-only public key)[0..15]`, TCP port 7839. Static mesh peers use
npubs and UDP underlay endpoints. DNS, Nostr rendezvous and native datagrams
are disabled in the fixture. The pin's `src/identity/address.rs` and
`src/identity/node_addr.rs` implement the same address derivation as Kide.

The Linux host's pre-existing FIPS binary reports 0.4.0-dev; it is not the binary used
for this test, and its service/configuration is not changed by the fixture.

## Reproduce the isolated Linux test

Run from the Kide checkout containing `tools/fips-mesh.py`. Check disk space
first; the first build downloads toolchains and compiles both projects. Choose
new paths for the source checkout and evidence directory. These commands do
not use sudo or modify host interfaces, routing, firewall rules or services.

```sh
df -h . /nix/store
git clone --branch v0.5.3 --depth 1 https://github.com/jmcorgan/fips.git /tmp/kide-fips-source
git -C /tmp/kide-fips-source rev-parse HEAD
nix develop /tmp/kide-fips-source --command cargo build --manifest-path /tmp/kide-fips-source/Cargo.toml --locked --bin fips --bin fipsctl
nix develop --command cargo build -p kide-cli
nix shell nixpkgs#nftables --command nix develop /tmp/kide-fips-source --command bash -c 'export LD_LIBRARY_PATH="$(pkg-config --variable=libdir dbus-1)"; exec unshare -Urn python3 tools/fips-mesh.py --kide target/debug/kide --fips /tmp/kide-fips-source/target/debug/fips --nft "$(command -v nft)" --output /tmp/kide-fips-evidence'
```

The D-Bus library path is needed for an unpatched debug FIPS binary on NixOS.
FIPS's Nix package patches its binaries instead. The fixture itself uses Python's
standard library, `ip`, `unshare`, `nsenter`, `sleep`, and `nft`. It refuses to
reuse an evidence directory. A missing namespace/TUN capability is an environment
failure, not a sync result. Keep the output and per-peer logs when reporting a run.
Evidence directories contain disposable private keys: do not publish them.

```mermaid
flowchart LR
  subgraph LinuxHost[Linux: rootless namespace; no external route]
    A[A: Kide + FIPS] <-->|IPv6/TCP over encrypted FIPS UDP| B[B: Kide + FIPS]
    C[C: FIPS peer without folder grant] -->|TCP admission refused| A
    C -.->|forged B source on underlay: firewall drops| A
  end
```

Each peer has its own network namespace, TUN interface and synthetic folder.
A private veth bridge carries only the UDP underlay. Kide's `init` generates
disposable keys; each peer's FIPS daemon uses that same private key, and the
configured npub determines its Kide listen/peer addresses. The configuration
and logs live outside the synced `files/` directory.

| Exercise | Assertion |
| --- | --- |
| Bidirectional edits | A's files reach B; B's new file reaches A; roots agree |
| Refused peer | A logs refusal of C's actual FIPS source; C receives no folder files |
| Host boundary | A drops a packet forged as B arriving on the underlay; nft counter increases |
| Corrupt object | A synthetic pack payload is damaged; pull fails; B's HEAD/files stay intact |
| Missing object | A synthetic pack removal hides a referenced payload; pull fails without deletion |
| Repair | Restoring the source store permits normal sync and equal roots |
| Offline concurrency | Independent prose edits merge; both binary variants and move/edit content survive |
| Peer restart | B's FIPS process restarts with its saved key; TUN address is checked before Kide restarts |
| Route disruption | B's carrier is down for 35 seconds, beyond the socket deadline; daemons recover after restoration |
| Final integrity | Both peers pass `verify` and have equal roots |

The corruption/missing tests deliberately modify **only disposable** pack files.
They restore the saved store before continuing; this is fault injection, not a
repair procedure for real folders. Scan inputs advance mtimes and stay outside
the racy timestamp window.

Linux run on 2026-12-14 passed every fixture assertion using the pinned debug
daemon and changed CLI. After a 35-second carrier outage, equal roots returned
within 1.75 seconds of restoration. Final root on both peers:
`27abd75d37be1da1ba31ac050dcdf16bbf79dbcdbf715c83395b0ce9002db614`.
Private evidence is retained outside the repository; logs include the failed
pulls' exact injected object ID. Independent namespaces have no route
to the host network, so this run cannot depend on a Kota server.

## Identity and resource boundary

At this pin, FIPS endpoint sessions authenticate the key. Its receive handler
(`src/node/handlers/session.rs`, IPv6-shim dispatch) reconstructs the IPv6 source
from the authenticated session, rather than trusting a source carried in the
payload. Kide admits only configured device-derived source addresses, then
applies the folder's read-rights policy. Mesh membership alone grants no folder
access. The CLI's configured `device` list grants access to that CLI folder;
applications embedding Kide must supply their own folder/path grants.

The host must drop traffic **to its own exact FIPS address** received on any
interface other than its FIPS TUN, including loopback. Merely trusting `fips0`,
filtering only mesh ingress, or filtering a whole overlapping `fd00::/8` range
does not establish this boundary. On Linux the fixture installs the rule printed
by Kide, with a counter. A privileged local process can alter routes/firewalls or
read daemon keys and is outside this boundary. The FIPS daemon and local host
administrator are trusted; this does not encrypt stored objects.

Kide's TCP connect/read/write deadline is 30 seconds. Per-peer pull retry delay
doubles from `pull_interval` to `max(pull_interval, 300s)`, resetting on success;
the fixture sets the interval to one second. Live-follow retry doubles to 30
seconds. Scheduling retains one retry state per configured peer (at most 31).
Live event queues have capacities 16 and 64; TCP serving caps active sessions at
1024. The central CLI wake queue holds 32 hints; producers discard excess hints
without blocking, and each daemon drain processes at most 32. Periodic timers
recover dropped hints. A focused burst test exercises 100,000 notifications and
the shutdown path. These are source-level bounds, not a measured memory ceiling
under hostile load or a claim about all internal FIPS queues.

## Real machines: pending

Required next topology: Linux ↔ macOS, static FIPS peer keys, no Kota sync
server in the data path. Reuse the pinned daemon, synthetic folders and cases
above; record both OS versions, exact Kide/config revisions, underlay endpoints,
actual TUN names, firewall rules/counters, timings, roots and verification output.
Test each direction, offline edits, FIPS and Kide restarts, carrier disruption,
refusal and source spoofing. Do not copy real host identity keys into the fixture.

MacBook is managed by `nix-config` (`hosts/macbook`). Prepare the pinned package
and service there before asking for a rebuild. macOS assigns an actual `utunN`
name: discover and verify it, and enforce the destination-specific boundary with
the host's firewall before starting a Kide listener. Linux nftables instructions
are not a macOS firewall recipe. This document does not yet claim the Darwin
service or its firewall has been validated.

### Prepared host commands

`tools/fips-peer.py` provides non-root commands for synthetic folders on both
hosts: `init`, `configure`, `write`, `scan`, `start`, `stop`, `status`, and
`verify`. Pass absolute `--root` and `--kide` paths before the subcommand.
`init --revision FULL_KIDE_SHA` refuses an existing directory and records the
code revision, binary hash and public npub. Private keys and daemon logs stay
outside `files/`. `configure` accepts repeated `--peer NPUB@IP:PORT` mesh
endpoints and independent `--grant NPUB` folder grants. Configuring a reachable
mesh peer does not grant it folder access. Writes reject escaping paths and
advance mtimes beyond their previous values; `status` prints roots and file
hashes, never secret keys or file contents. `start` stays in the foreground as
a supervisor; keep that command running in its terminal. A per-fixture lock
excludes concurrent starts and configuration changes while it owns the child.
`stop` requests cleanup over a private local socket and waits for child reaping
and lock release. PID files are observational and never authorize signalling.
SIGINT/SIGTERM also stop the owned child; SIGKILL or power loss cannot guarantee
cleanup. A startup-intent marker is persisted under the lock before spawning
and removed only after child cleanup. After abrupt supervisor death, retained
intent or PID metadata blocks both start and configure until the fixture is
inspected; stop reports that inspection is required and preserves the evidence.
This prevents automatic duplicate starts even when the child PID was never
published. It does not claim power-loss durability or orphan termination.

The prepared nix-config service generates its disposable key as root, uses
only store-pinned configuration, and exposes its public npub in
`/var/run/kide-fips-acceptance/npub`. On Mac, use
`configure --external-fips --self NPUB_FROM_THAT_FILE --grant LINUX_NPUB`.
Use `$HOME/.local/share/kide-fips-acceptance/peer` for that helper's
`--root`; its parent holds the daemon's enable/restart markers. `init` needs a
new child directory, so creating the marker parent does not conflict with its
refusal to reuse a folder.
The separate QUIC key from `init` is unused in FIPS mode: identity proof is
delegated to the FIPS daemon. The private root key is never shared with Kide.
Installation is dormant; marker enable, actual Darwin packet validation and
folder serving are separate steps. Follow nix-config's
`docs/services/fips-acceptance.md`, including the exact disable command and
generation rollback. The current module's two synthetic Linux peer keys are
configuration for this run; a fresh run needs its own generated public peers
in the reviewed configuration. Never distribute their private keys.

On Linux, `tools/fips-underlay.py` forwards only encrypted UDP datagrams
between one fixed remote endpoint and an isolated namespace. This keeps the
pinned acceptance daemon separate from the pre-existing host daemon without
sudo or host network changes. Its namespace-local peer endpoint is
`127.0.0.1:22121`; FIPS binds `0.0.0.0:2121`. For example, after preparing the
synthetic FIPS config:

```sh
python3 tools/fips-underlay.py --bind LINUX_IPV4:22122 --remote MACOS_IPV4:2121 -- /absolute/pinned/fips -c /absolute/synthetic-peer/fips.yaml
```

It prints the namespace PID. From another terminal, enter that namespace with
`nsenter -t PID -U -n --preserve-credentials -- COMMAND`. Install the peer's
generated `guard.nft` there before serving Kide; this is the same exact-address
boundary as the isolated fixture. The external connected UDP socket accepts
only the selected remote IP/port. Full kernel queues drop packets; userspace
holds at most one datagram. Shutdown terminates and reaps the namespace
command. This is a local namespace bridge, not a third machine or sync server.
Host firewall/NAT must permit replies to this outbound UDP flow.

The helper checks run independently of builds:

```sh
python3 tools/test-fips-underlay.py
KIDE_FULL=1 python3 tools/test-fips-peer.py
```

Real socket tests cover both directions across a rootless namespace, rejection
of a different remote endpoint, namespace re-entry and child cleanup. The
folder helper tests use the built Kide binary to check private setup, refused
reuse, external public identity configuration, safe writes and verification.
These are preparation tests; they do not prove the pending two-machine run.

## Native adapter recommendation

Keep IPv6/TCP for this milestone. The local run exercises Kide's existing ordered
stream protocol over the actual FIPS daemon and recovers without an adapter
change. FIPS v0.5.3's [native API design](https://github.com/jmcorgan/fips/blob/f4a5b4a8e61e340e6be7551608109a5c399f8353/docs/design/fips-native-api.md)
offers key/port-addressed datagrams, not reliable ordered streams. Moving to it
would require an explicit session design for sequencing, retransmission, duplicate
suppression, flow control, message size limits, timeout/cancellation and bounded
send/receive queues, plus conformance and disruption tests. Its experimental API
and local socket authorization also need review. Avoid adding that second protocol
before the two-machine baseline and queue-bound acceptance are complete.

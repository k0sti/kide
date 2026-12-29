# FIPS mesh acceptance

The pinned IPv6/TCP adapter passed the Linux–macOS acceptance run on
2026-12-15, including offline conflicts, unavailable objects, restart, route
disruption and refused peers. That run used FIPS v0.5.3 and a rootless FIPS node
on Linux. On 2026-12-29 Kide synced both ways between two machines over their own
FIPS v0.6.0 nodes, with the device-key challenge at both ends (below). No Kota
service participates in the data path.
This validates the tested hosts and firewall boundary, not arbitrary host policy
or the native datagram API.

## Pins and interface

| Component | Revision |
| --- | --- |
| Kide CLI under test | `7adbe8988d56408a8c526d0681fb163e59303540` (format/protocol 8); macOS built parent `fa695c1a734dd6ceff7d01cd92c7e7b01fe05deb`, identical production code |
| Linux UDP bridge | `e1c7a1a2092770c04d80557cf3ea11fcaa59ed84` (adds firewall-denial recovery; no Rust change) |
| Darwin host configuration | nix-config `a3fcfad37e286e3ab1090def0e6c8ebbc39bae78` |
| FIPS, current pin | [v0.6.0, `adff28a104951e4aa68809ae07cf960a15831183`](https://github.com/jmcorgan/fips/tree/adff28a104951e4aa68809ae07cf960a15831183): isolated Linux test, 2026-12-28; two machines, 2026-12-29 |
| FIPS, two-machine run of 2026-12-15 | [v0.5.3, `f4a5b4a8e61e340e6be7551608109a5c399f8353`](https://github.com/jmcorgan/fips/tree/f4a5b4a8e61e340e6be7551608109a5c399f8353) |
| FIPS build | Its checked-in `Cargo.lock`, `flake.lock`, Rust 1.94.1 toolchain |
| Local host | Linux x86_64, unprivileged user/network namespaces, `/dev/net/tun` |

FIPS is an external daemon, not a Kide Cargo dependency. Build Kide with the
default CLI features (including `fips`). Keep the existing IPv6/TCP adapter:
`fd || SHA256(x-only public key)[0..15]` of the machine's FIPS node key, TCP port 7839. Static mesh peers use
npubs and UDP underlay endpoints. DNS, Nostr rendezvous and native datagrams
are disabled in the fixture. The pin's `address.rs`, `node_addr.rs` and
`key.rs` in `crates/fips-core/src/identity/` implement the same address derivation as Kide.

At the time of the first runs the Linux host had a FIPS binary of its own, 0.4.0-dev;
the fixture neither used it nor changed its service or configuration.

## Reproduce the isolated Linux test

Run from the Kide checkout containing `tools/fips-mesh.py`. Check disk space
first; the first build downloads toolchains and compiles both projects. Choose
new paths for the source checkout and evidence directory. These commands do
not use sudo or modify host interfaces, routing, firewall rules or services.

```sh
df -h . /nix/store
git clone --branch v0.6.0 --depth 1 https://github.com/jmcorgan/fips.git /tmp/kide-fips-source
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
disposable keys: one for the device and another for its FIPS daemon, whose npub
determines the Kide listen/peer addresses. Kide never uses the daemon's key. The configuration
and logs live outside the synced `files/` directory.

| Exercise | Assertion |
| --- | --- |
| Bidirectional edits | A's files reach B; B's new file reaches A; roots agree |
| Refused peer | A logs refusal of C's actual FIPS source; C receives no folder files |
| Other program, same machine | A program with its own key on B's node: A does not serve it, and does not believe it when it listens at B's address |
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

Linux run on 2026-12-28 passed every fixture assertion with a debug build of FIPS
v0.6.0 and separate device and node keys: equal roots returned within 1.25 seconds
after the 35-second outage, and the final root was the one below.

Linux run on 2026-12-14 passed every fixture assertion using the v0.5.3 debug
daemon and changed CLI. After a 35-second carrier outage, equal roots returned
within 1.75 seconds of restoration. Final root on both peers:
`27abd75d37be1da1ba31ac050dcdf16bbf79dbcdbf715c83395b0ce9002db614`.
Private evidence is retained outside the repository; logs include the failed
pulls' exact injected object ID. Independent namespaces have no route
to the host network, so this run cannot depend on a Kota server.

## Identity and resource boundary

At this pin, FIPS endpoint sessions authenticate the key. Its receive handler
(`crates/fips/src/node/handlers/session.rs`, IPv6-shim dispatch) reconstructs the IPv6 source
from the authenticated session, rather than trusting a source carried in the
payload. The address proves the machine only: any program there can use it. So Kide
refuses other source addresses, has each end prove its device key (SPEC §4.2), and
then applies the folder's read-rights policy. Mesh membership alone grants no folder
access. The CLI's configured `device` list grants access to that CLI folder;
applications embedding Kide must supply their own folder/path grants.

The host must drop traffic **to its own exact FIPS address** received on any
interface other than its FIPS TUN, including loopback. Merely trusting `fips0`,
filtering only mesh ingress, or filtering a whole overlapping `fd00::/8` range
does not establish this boundary. On Linux the fixture installs the rule printed
by Kide, with a counter. On Darwin, local delivery can appear on the
address-owning utun; an inbound interface exception alone failed actual probes.
The tested own PF anchor uses **both** rules, with the exact disposable address:

```pf
block drop in quick on ! utunN inet6 to OWN_FIPS_IPV6
block drop out quick inet6 to OWN_FIPS_IPV6
```

The outgoing rule blocks local self-address traffic, including a local Kide
client targeting that address. Use the private Unix socket for fixture control.
The service requires the stock literal com.apple filter anchor, permits its exact
stock scrub-anchor form, and refuses extra root policy or skipped interfaces.
It never reloads the global ruleset. Before serving, fresh local TCP/UDP/ICMP
probes must increment the outgoing drop counter, while authenticated remote
TUN traffic and replies succeed. Repeat after restart and verify cleanup.
A privileged local process can alter routes/firewalls or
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

## The hosts' own nodes: passed 2026-12-29

Linux (NixOS 27.05) and macOS 15.6.1 each ran FIPS v0.6.0 as a system service, one
node for the whole machine. Both dial a third node, which forwards between them
and runs no Kide. Kide used device keys of its own, not the nodes' keys.

| Linux serves, macOS pulls | Result |
| --- | --- |
| First pull, 20 MB | Equal roots, 25.1 s |
| Another device key at the admitted address | Refused by the server; no files received |
| Another program listening at the Linux address | macOS refuses it: it did not prove the key |
| No server | The pull fails; HEAD unchanged |
| Offline edits on both | Prose merged, both binary versions kept |
| 35 s without a server | The daemon recovers by itself, in 26.5 s |

| Both run the daemon, with default intervals (with the watcher fix below) | Result |
| --- | --- |
| Different files at the start | Each gets the other's; equal roots |
| New file, macOS → Linux and back, ten times each | 0.3 to 2.3 s and 0.3 to 3.0 s |
| Edits to one file at the same time | Merged on both, 0.6 s |
| A deletion | Applied on the other side |
| Edits and a deletion while both were off | Merged on both; no conflict copies |
| Integrity | Both folders verify |

The first run of the second table took 3 to 10 s from macOS to Linux: the watcher
ignored changes in a folder reached through a symlink, so only the periodic scan
found them. The times above are with that fixed.

The macOS firewall blocks connections from the Mac to its own FIPS address on
Kide's port, and opens the port on the FIPS interface only. The Linux host got the
nftables rule for its own address after these runs. With it, a listener on Kide's
port there answered the Mac and not a program on the Linux host. All folders held
synthetic data. Not tested here: missing and corrupt objects, and restarts of
the FIPS node (see the earlier run).

### Spaces

The same two nodes, with `crates/kide-spaces/examples/fips_peer.rs` as the peer:
one folder per person's device, served by one machine and pulled by the other.
Alice owns a group; bob and fay edit, viv reads. Bob's laptop, viv and gina are on
macOS, the others on Linux.

| Exercise | Result |
| --- | --- |
| Bob's laptop pulls the Space from alice | Content arrives |
| A stranger on bob's machine; a device of bob's listed on another node; an unlisted key | Refused; no content |
| A server that proves another member's device than the one asked for | Refused by the client |
| Offline edits by alice and bob | Merged on both |
| Viv pulls concurrent edits of fay and alice, and passes them on | The merge is taken; a file of viv's own is not |
| Bob removes the laptop from the device list | Refused; its later edit is held, its earlier one stays |
| Alice removes viv | Refused; nothing new arrives |
| Gina is a guest of a private Space in the group, and edits | Alice gets the edit; the group refuses gina, the Space refuses bob |
| Alice dismisses gina | Refused; the later edit is held |

Each server was started after the change of rights it was to apply. Removal
during an open session is tested on one machine only
(`devices_of_members_connect_over_fips`).

## Rootless Linux node: passed 2026-12-15

```mermaid
flowchart LR
  subgraph Linux[Linux x86_64]
    A[A: granted folder peer + FIPS, rootless namespace]
    C[C: FIPS mesh peer, no folder grant]
  end
  B[macOS arm64: Kide + root-owned FIPS, actual utun5]
  A <-->|IPv6/TCP inside FIPS UDP over Tailscale| B
  C -->|actual source refused, no folder files| B
```

Linux ran NixOS 27.05, kernel 6.18.66; macOS ran 15.6.1 (24G90).
The underlay used connected UDP endpoints on the hosts' Tailscale IPv4 addresses:
Linux ports 22122/22123, macOS port 2121. Initially a Helsinki DERP relay was
observed; a final probe used a direct UDP endpoint. This is a report of the
observed paths, not a promise of direct physical connectivity. Kide only spoke
to the peer-derived IPv6 addresses. No Kota sync endpoint was configured.

| Actual two-machine exercise | Result |
| --- | --- |
| Linux baseline → macOS | Three synthetic files received, 0.76s |
| macOS edit → Linux | New file returned and roots agreed, 2.00s |
| Mesh-reachable C refused | macOS logged C's actual FIPS source; pull failed and C had no folder files |
| Corrupt / missing object | Both failed with the exact injected object ID; macOS HEAD and files unchanged; restoring source repaired sync |
| Offline prose / binary / move | Expected prose merged, both binary variants and offline-edited move content retained on both hosts |
| Persistent macOS FIPS + Kide restart | Same public identity, new owned daemon PID; offline edits converged 20.38s after route restoration |
| 35s UDP route outage | New file absent remotely during outage; 178 datagrams dropped; same bridge and peers recovered in 1.99s |
| Integrity | Both verified 61 objects and equal roots |
| Darwin identity boundary | Local TCP EACCES, UDP and ICMP dropped; outgoing counter +3 packets / 189B; authenticated remote ping/replies allowed. Repeated after restart |
| Cleanup | Owned daemons, utun and fd00::/8 route removed; own PF rules/token released; prior Tailscale routes and normal network retained |

Final root on both machines:
`e1454661266c3cc4e9d46c95d5804f9d76681ba2612119e607855c60c4476cd5`.
The injected unavailable object was
`18c87373c683396f7ec1b9c686e88d2dca317c0f310044e1589bf7dd302626dc`.

| Binary | SHA-256 |
| --- | --- |
| Linux Kide, debug | `42927f0a868d62337f9c6d1793e98d48d32313c1b603b72345b7df45b4fe5723` |
| macOS Kide, debug | `8d06aa25069660c1b35f114fd29b3bb72d13ca8e21997a142ce24166e8de8294` |
| Linux FIPS, debug | `bbe92ba3de5b89742dec9c939b10c7d134ce0a2a9247a0812062f003001cca93` |
| macOS FIPS, Nix package | `dfc08fcfda7a24624d9837b0785471ebfc55cface80bde3e8387afa8f8f30adc` |

The full Rust/native/wasm/reference/browser CI passed at the CLI revision above.
Later changes are the Python bridge regression and this evidence; no Rust rebuild
was needed for the real run. An initial namespace firewall denial exposed EPERM
from UDP send; the bridge fix treats it as a dropped datagram. The final outage
result uses that fix and keeps the same bridge alive. No unbounded queue or
additional retry worker was added. Persistent permission failures still mean
unavailability, not successful delivery.

### Repeat the host run

Use fresh synthetic directories and the exact revisions above. Build with the
pinned shells, record binary hashes, and configure static mesh peers. On Linux,
use one rootless UDP bridge per peer as shown below. On macOS, install the pinned
nix-config package/service with fresh Linux public peers in `hosts/macbook/fips.nix`.
Its key stays root-owned. The service is dormant until the enable marker exists.
Before enabling, record routes and generation rollback; after enabling, wait at
most 35s for `/var/run/kide-fips-acceptance/ready`. Check the actual utun and both
PF rules. Send fresh local TCP, UDP and ping probes to its own /128 and inspect
before/after counters, then ping the authenticated Linux peer. A timeout alone
is not proof. Failure means disable immediately, with no folder listener.

On each host, in its appropriate namespace/terminal, define these commands using
absolute paths. `ROOT` must be a new directory; `HELPER` is this checkout's script.

```sh
peer() { python3 "$HELPER" --root "$ROOT" --kide "$KIDE" "$@"; }
cli() { "$KIDE" -C "$ROOT" "$@"; }
peer init --revision 7adbe8988d56408a8c526d0681fb163e59303540
# MAC_NODE is the root-owned daemon's npub, MAC_NPUB and A_NPUB the ones `init`
# printed. A's own FIPS daemon uses its device key.
peer configure --peer "$MAC_NODE@127.0.0.1:22121" --grant "$MAC_NPUB:$MAC_NODE"
# macOS: grant only A; do not grant the mesh-reachable C.
peer configure --external-fips --self "$MAC_NODE" --grant "$A_NPUB"
```

Use the revision actually built in `init` (the measured macOS binary used the
production-equivalent parent listed above). Start each FIPS daemon and install
its exact-address guard before `peer start`. Keep the foreground supervisors in
durable terminals; control them through `peer stop`. Run the following sequence:

1. In a Bash or zsh terminal on A,
   `peer write prose.txt --text $'one\ntwo\nthree\nfour\nfive\n'`,
   `peer write binary.bin --hex 0062617365`,
   `peer write move.txt --text $'move me\n'`,
   then `peer scan`. Start A and macOS with `peer start`; compare `peer status`.
   On macOS, `peer write from-mac.txt --text $'Mac to Linux\n'`; require equal roots
   and file hashes again.
2. On C, `cli pull "$MAC_NPUB"` must fail. Confirm macOS logged C's actual IPv6
   source and `peer status` on C contains no folder files.
3. Stop both supervisors. On A, add a new unique binary marker and `peer scan`.
   Apply the disposable pack fault operations in
   [`tools/fips-mesh.py`](../tools/fips-mesh.py) (the `marker`/`saved`/`target` loop),
   running A with `cli serve` and macOS with `cli pull "$A_NPUB"`. For both faults,
   require the exact object ID in stderr, unchanged macOS HEAD/file hashes, and
   no marker file. Stop serving and restore every saved pack/index file before
   the next fault. After restoration, pull again and verify both folders.
4. Stop both supervisors and install the namespace-only UDP outage below. Edit
   prose independently (A changes first line to ONE; macOS last line to FIVE),
   write binary hex `006c656674` on A and `007269676874` on macOS, run
   `cli move move.txt moved.txt` on A and edit the old path on macOS; scan both.
   Restart macOS FIPS with `touch "$HOME/.local/share/kide-fips-acceptance/restart"`,
   wait for ready to disappear, remove that marker, and wait for a new ready PID
   with the same npub. Recheck guards, start both Kide supervisors, remove the
   outage and require equal roots plus preserved content, not merely a successful
   connection.
5. While both run, reinstall the outage, write a new file on A, wait 35 seconds,
   and assert it is absent on macOS. Remove the outage; time until equal roots
   and files return, without restarting the bridge or peers. `peer verify` on
   each host must succeed.
6. `peer stop` on both hosts; stop owned Linux FIPS daemons before their bridges.
   On macOS, `rm "$HOME/.local/share/kide-fips-acceptance/enabled"`. Allow cleanup
   to finish, not just removal of ready: verify no owned processes/utun/fd00::/8,
   own PF rules/token released, prior routes and normal networking intact.

The measured prose inputs included final newlines; preserve those when writing
the independent edits and checking the merged content.

Run these outage commands **inside A's disposable namespace only** (never the
host namespace). They deny only the namespace-local encrypted UDP bridge path:

```sh
nft add table inet outage
nft add chain inet outage output '{ type filter hook output priority -10; policy accept; }'
nft add rule inet outage output udp dport '{ 2121, 22121 }' counter drop
# ... perform the disconnected edits or wait 35s; record the counter ...
nft list table inet outage
nft delete table inet outage
```

### Prepared host commands

`tools/fips-peer.py` provides non-root commands for synthetic folders on both
hosts: `init`, `configure`, `write`, `scan`, `start`, `stop`, `status`, and
`verify`. Pass absolute `--root` and `--kide` paths before the subcommand.
`init --revision FULL_KIDE_SHA` refuses an existing directory and records the
code revision, binary hash and public npub. Private keys and daemon logs stay
outside `files/`. `configure` accepts repeated `--peer NPUB@IP:PORT` mesh
endpoints and independent `--grant NPUB[:NODE_NPUB]` folder grants, with the node's
key where it is not the device's. Configuring a reachable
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
These focused tests complement the separately observed two-machine results above.
The firewall-drop test requires `nft` on PATH and verifies recovery without
restarting the bridge.

## Native adapter recommendation

Keep IPv6/TCP. The real two-machine run exercises Kide's existing ordered
stream protocol over the actual FIPS daemon and recovers without an adapter
change. FIPS v0.6.0's [native API design](https://github.com/jmcorgan/fips/blob/adff28a104951e4aa68809ae07cf960a15831183/docs/design/fips-native-api.md)
offers key/port-addressed datagrams, not reliable ordered streams. Moving to it
would require an explicit session design for sequencing, retransmission, duplicate
suppression, flow control, message size limits, timeout/cancellation and bounded
send/receive queues, plus conformance and disruption tests. Its experimental API
and local socket authorization also need review. The validated TCP baseline
removes the need for a second protocol to complete this milestone. Reconsider
native datagrams only for a measured requirement, with that session design and
its conformance/disruption tests reviewed first.

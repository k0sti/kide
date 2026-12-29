# Roadmap

**Goal: adoption and outside contributions.** Kide is root technology for other applications, including Kota. Improvements should make it easier for another developer to build on Kide and contribute back.

Kide owns low-level mechanisms and architectural patterns with one clear correct behavior. Applications own features and policies with several reasonable implementations. Reuse alone is not a reason to expand the core.

Kide is pre-release: folder format 8, protocol 8, no stable API or crates.io release. This roadmap gives priorities and completion criteria, not release dates.

## Milestones, in order

| Order | Milestone | Done when |
|---|---|---|
| 1 | Make adoption understandable | README explains Kide's distinctive combination; a new contributor completes a five-minute local demo; small issues and the contribution flow are visible. |
| 2 | **Prove direct FIPS mesh sync** | Two real machines sync folders as Nostr-key peers with no Kota or central sync server in the data path; reconnect, concurrent offline edits and denied peers are tested. |
| 3 | Finish the generic embedding API | Consistent Folder readers, bounded history and explicit move-lineage queries replace repeated application walks; existing object views and the committed feed have clear examples and guarantees. |
| 4 | Validate adoption and prepare a release | Kota uses the new APIs after its own deployment acceptance; an independent embedding example works; API and platform checks support a documented pre-release package. |

Start the small adoption work first. FIPS is the next functional priority; finishing every Kota performance feature is not a prerequisite for its validation.

## 1. Adoption and contributions

The README should answer: **what does Kide let a developer do that their existing tools do not?** Show the combination: embed canonical content-defined hash trees, causal per-file history, deterministic convergence and conflict preservation behind storage and transport traits, in native and browser applications. Explain the tradeoffs and compare supported behavior with alternatives. Do not claim universal uniqueness without evidence.

Keep the existing `two_folders` example as the five-minute starting point: create two temporary folders, edit, scan and pull, then show equal roots and a preserved conflict/history. State prerequisites and expected output. Keep a second short recipe for real peer sync with the existing CLI; no new application is required.

Publish a small `good first issue` list with expected behavior, relevant source and a focused test command. Initial candidates: improve the demo's expected output; document feed cursor/reset handling in a compilable example; improve transport/config error examples; add a focused platform edge-case fixture. Confirm each issue is still missing before opening it. Keep protocol/security redesign out of beginner issues.

Make the flow explicit: small issue or discussion → focused failing test for a non-trivial change → implementation and spec/reference updates when needed → documented local checks → pull request and review. Link [CONTRIBUTING.md](CONTRIBUTING.md), [DESIGN.md](DESIGN.md), [SPEC.md](crates/kide/SPEC.md) and [SECURITY.md](SECURITY.md).

Every commit carries its contributor's DCO `Signed-off-by`, as CONTRIBUTING requires. Agents identify their actual agent contribution and never sign off as Kosti. Keep changes small, record decisions, and ask before adding dependencies.

## 2. FIPS mesh sync

An IPv6/TCP integration exists: `transport/fips.rs` derives a FIPS address from a public key; the CLI connects over TCP, admits configured source addresses, and has both ends prove their device keys, since one FIPS node serves every program on its machine. Its host-interface/firewall assumption is documented. It syncs both ways between two machines through their own FIPS v0.6.0 nodes; [docs/fips-mesh.md](docs/fips-mesh.md) records the runs, also with Spaces.

First pin and verify the FIPS version and supported interface. [FIPS upstream](https://github.com/jmcorgan/fips) now documents both IPv6/TUN and native key-addressed datagrams. The existing adapter is the cheapest first validation path. Evaluate a native adapter after that evidence; datagrams require an explicit reliable, ordered, bounded session design, not just replacing a TCP address.

Acceptance:

- Two real FIPS machines, configured by public key, exchange edits in both directions without a Kota server.
- Disconnected concurrent edits converge after reconnect; prose merge, binary conflicts, moves and missing/corrupt objects preserve the existing guarantees.
- Peer restart and route disruption recover with bounded retries/queues. Refused peers cannot read folders.
- Document and verify the identity boundary and host assumptions. FIPS peer authentication does not grant folder access.
- Record exact Kide/FIPS revisions, topology, commands and results in a reproducible recipe.

FIPS supplies mesh routing, discovery and network encryption. Kide supplies object verification, causal versions, merge and replication. The host chooses trusted peers and folder grants. Kota separately decides how its accounts, spaces and offline grants map onto those hooks.

## 3. Generic embedding API

### On-demand browser reads

1. **Verified content views.** Ship a small JavaScript reader for one bounded §2 content tree. Verify the §8 roots, missing objects, changed paths, cache retirement and pin revalidation.
2. **Application adoption.** Start with authorized People and Spaces indexes in Kota. Measure first open, unchanged reopen, changed bytes and revocation. Keep private indexes in memory. Server events refresh open views.
3. **Larger trees.** Split directories into separately authorized index and content roots. Measure a deep open with unrelated branches absent. Use the existing WebTransport partial walk when both sides support the same path rules. Gate durable pins on explicit permission, storage limits and removal tests.

### Folder readers and history

Already present: immutable object-store views and an opt-in durable committed change feed. Finish examples and integration before inventing replacements.

| Work | Required guarantee |
|---|---|
| Consistent Folder owner/readers | One immutable publication binds root, path index and object generation. Warm reader acquisition reuses it. Typed writes publish before acknowledgment. Uncertain failures fence current acquisition until verified recovery; held readers remain historical. |
| History pagination | Bound work and memory as well as result count. Define cursors over the causal DAG, resumable traversal and explicit retention gaps. |
| Reverse move lineage | Follow explicit record provenance, including directory moves. Preserve ambiguity; copies, restores and reuse of a name do not establish identity. |
| Curated operations | Offer coherent scan/pull/serve/read/history/feed operations; reduce consumers' direct HEAD/config/index manipulation. Preserve trait conformance and blocking, standard-library interfaces. |

Keep all of this independent of Kota accounts, Markdown, task states and authorization policy. Any acceleration is derived from authoritative objects and committed roots. Local feed sequence numbers never become a global mesh clock.

Kota adopts each slice with its own focused tests and deployment checks. Library tests, a vendored pin and a live production feature are different acceptance steps.

## 4. Release readiness

Use a second embedding example to find API gaps; keep application-specific spatial schemas outside Kide. Retain the independent Python reference and format vectors. Exercise native, wasm/browser and supported desktop platforms; platform jobs already exist but their optional execution must become a deliberate release gate.

Document resource bounds, error distinctions, retention/GC behavior and security assumptions. Per-request protocol correctness belongs in Kide; deployment-specific per-peer/account quotas and reconnect policy belong in the host. Review the accepted cross-session authorization-work limitation before promoting an Internet-facing deployment.

Choose a pre-release package/API scope and publish instructions only after the above evidence. Do not promise 1.0 format stability prematurely.

## Deferred

| Item | Boundary / trigger |
|---|---|
| Standalone Kide client | Deferred. Keep using the Kota client. Reuse the existing Kide folder-sync CLI when inexpensive; no new UI or installer milestone. |
| Private devices paired by phone QR; private/public subscribable shares | Later product idea only. Pairing UX, discovery choices and sharing policy stay above the engine. |
| Markdown/property index | Kota first. Extract only a demonstrated stable generic mechanism with another consumer. |
| Live documents / CRDT choice | Applications or an optional adapter. Generic live message channels remain in Kide. |
| Encryption at rest / end-to-end stored objects | Separate threat-model and key-domain design. FIPS/TLS traffic encryption does not encrypt stored objects. Keys, membership, distribution and revocation policy remain above the engine. |
| Signed snapshots, MCP tools and Git integration | Preserve the earlier design work; no immediate delivery promise. Reassess as optional tools/adapters after FIPS and embedding work. Basic history/restore already belongs in Kide. |
| Vector embeddings / semantic index | Not supported; later. Not the embedding API of milestone 3 (that is embedding Kide as a library). Applications choose embedding models, chunking and vector indexes. Kide may later offer a generic derived-data cache keyed by content hash and invalidated by the committed change feed, only if a property index and a vector index prove they need the same mechanism. Vectors stay a rebuildable local cache, never synced authority. |

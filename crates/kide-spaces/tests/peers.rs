//! Independent-peer integration, convergence and negative tests using
//! real `kide::Folder`, `kide::transport::InProcess`, `kide::protocol::{Client, Responder}`,
//! `Admission`, `ReadRule`, `Pulling::review` and `kide::folder::rules::Rules`.

use kide::auth::Secret;
use kide::change::Rescan;
use kide::folder::Folder;
use kide::folder::net;
use kide::folder::pull::{Pulling, pull};
use kide::folder::scan::scan;
use kide::folder::snapshots::{Reply, Request, Snapshots, submit, tree_of_dir};
use kide::format::path::SNAPSHOTS;
use kide::format::snapshot::Snapshot;
use kide::hash::{Hash, h};
use kide::iface::Transport;
use kide::load::read_manifest;
use kide::names::Platform;
use kide::protocol::{Client, Responder};
use kide::resolve::DecisionTable;
use kide::transport::{InProcess, Mutual, Server, Tcp, fips};
use kide_spaces::format::{AccessEvent, CreateEvent};
use kide_spaces::{
    ACCESS_DIR, Actor, CREATE_PATH, CreateSpace, DEVICES_DIR, DeviceScope, DeviceSigner,
    DeviceSyncNarrowing, EveryoneScope, Heads, IdentityId, KeySigner, KideSpaces, Level, Role,
    RuleOp, Signer, SigningMode, SnapshotRecord, SpaceId, Spaces, Subject, SyncMode, SyncPolicy,
    SyncRule, compile_kide_rules, spaces_admission, spaces_fips_keys, spaces_read_rule,
    spaces_review_pull,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kide-spaces-test-{}-{}-{n}",
            std::process::id(),
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn child(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn signer(seed: u8) -> KeySigner {
    KeySigner::from_bytes(&h(&[seed]).0).unwrap()
}

fn kide_secret(s: &KeySigner) -> Secret {
    Secret::from_bytes(&s.to_bytes()).unwrap()
}

fn open_folder(dir: &Path) -> Folder {
    fs::create_dir_all(dir).unwrap();
    Folder::init(dir).unwrap();
    Folder::open(dir).unwrap()
}

fn scan_folder(folder: &mut Folder) -> Hash {
    let ws = folder.workspace();
    scan(folder, &ws, &mut Rescan, &Platform::current())
        .unwrap()
        .head
}

/// Scans `folder`, signs a snapshot of its changes into `spaces` (which writes
/// `.kide-space/snapshots/<h>.sig`), and rescans so the snapshot file is in HEAD.
fn commit_signed(
    spaces: &KideSpaces,
    space: &SpaceId,
    folder: &mut Folder,
    at: u64,
    author: &dyn Signer,
) -> Hash {
    let head = scan_folder(folder);
    let entries = read_manifest(&*folder.store, &head).unwrap();
    spaces.sign_snapshot(space, &entries, at, author).unwrap();
    scan_folder(folder)
}

/// Pulls from `src` into `dst` through `spaces_review_pull`.
fn pull_reviewed(
    src_name: &str,
    src_folder: &Folder,
    dst_spaces: &KideSpaces,
    space_id: SpaceId,
    dst_folder: &mut Folder,
    src_peer: Option<kide::auth::PeerKey>,
    src_in_everyone: bool,
) {
    let net_inproc = InProcess::default();
    let head = src_folder.head;
    net_inproc.register(
        src_name,
        net::served(src_folder.store.clone(), move || head),
    );
    let mut review = spaces_review_pull(
        dst_spaces,
        space_id,
        dst_folder.store.clone(),
        src_peer,
        src_in_everyone,
    );
    let ws = dst_folder.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net_inproc,
        platform: &Platform::current(),
        review: Some(review.as_mut()),
    };
    pull(dst_folder, with, src_name).unwrap();
}

/// Exercises real Kide `Responder` + `Client` BIP-340 challenge-response against
/// `spaces_admission` and returns whether `client_key` was admitted.
fn try_admit(
    spaces: Arc<dyn Spaces>,
    space_id: SpaceId,
    folder: &Folder,
    everyone: EveryoneScope,
    client_key: &KeySigner,
) -> bool {
    let mut served = net::served(folder.store.clone(), {
        let head = folder.head;
        move || head
    });
    served.admission = Some(Arc::new(spaces_admission(
        spaces.clone(),
        space_id,
        vec!["space.peer".into()],
        everyone.clone(),
    )));
    served.reads = Some(spaces_read_rule(spaces, space_id, everyone));

    let mut responder = Responder::new(served, [42; 32]);
    let mut client = Client::with_key(Arc::new(kide_secret(client_key)), "space.peer");
    client.hello(&Hash::ZERO).unwrap();
    responder.receive(&client.transmit()).unwrap();
    let server_hello: Vec<u8> = std::iter::from_fn(|| responder.transmit().unwrap())
        .flatten()
        .collect();
    let events = client.receive(&server_hello).unwrap();
    assert!(matches!(
        events.first(),
        Some(kide::protocol::Event::Hello(_))
    ));
    responder.receive(&client.transmit()).is_ok()
}

fn no_everyone() -> EveryoneScope {
    Arc::new(|_| false)
}

fn all_everyone() -> EveryoneScope {
    Arc::new(|_| true)
}

#[test]
fn personal_space_sync_and_phone_selective_narrowing() {
    let tmp = TempDir::new("personal");
    let alice = signer(1);

    let laptop_spaces = KideSpaces::new();
    let sid = laptop_spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [1; 16],
                created_at: 100,
            },
            &alice,
        )
        .unwrap();
    laptop_spaces
        .apply_rule(
            &sid,
            101,
            RuleOp::SetSyncPolicy(SyncPolicy {
                mode: SyncMode::All,
                members_only: false,
                rules: vec![SyncRule {
                    include: false,
                    pattern: ".cache".into(),
                }],
            }),
            &alice,
        )
        .unwrap();

    let mut laptop = open_folder(&tmp.child("laptop"));
    laptop_spaces.attach_folder(&sid, &laptop.root).unwrap();
    fs::create_dir_all(laptop.root.join("notes")).unwrap();
    fs::create_dir_all(laptop.root.join(".cache")).unwrap();
    fs::create_dir_all(laptop.root.join("videos")).unwrap();
    fs::write(laptop.root.join("notes/todo.md"), "ship spaces\n").unwrap();
    fs::write(laptop.root.join(".cache/tmp.bin"), "cache\n").unwrap();
    fs::write(laptop.root.join("videos/clip.mp4"), "big video\n").unwrap();
    commit_signed(&laptop_spaces, &sid, &mut laptop, 102, &alice);

    // Phone bootstraps from laptop's Space metadata and narrows sync locally.
    let phone_spaces = KideSpaces::new();
    phone_spaces
        .ingest_create(&laptop_spaces.export_create(&sid).unwrap())
        .unwrap();
    for bytes in laptop_spaces.export_access_events(&sid).unwrap().values() {
        phone_spaces.ingest_access_event(bytes).unwrap();
    }
    let phone_narrowing = DeviceSyncNarrowing {
        default_new: SyncMode::Small {
            max_bytes: 25 << 20,
        },
        space_override: None,
        max_bytes: Some(25 << 20),
        extra_excludes: vec!["videos".into()],
    };
    let eff = phone_spaces
        .effective_sync(
            &Actor::Peer {
                key: alice.public_key(),
                in_everyone_scope: true,
            },
            &sid,
            &phone_narrowing,
        )
        .unwrap();
    assert!(eff.enabled && !eff.read_only);

    let mut phone = open_folder(&tmp.child("phone"));
    phone.config.rules = compile_kide_rules(&eff).unwrap();
    pull_reviewed(
        "laptop",
        &laptop,
        &phone_spaces,
        sid,
        &mut phone,
        Some(alice.public_key()),
        true,
    );

    assert_eq!(
        fs::read_to_string(phone.root.join("notes/todo.md")).unwrap(),
        "ship spaces\n"
    );
    assert!(
        !phone.root.join("videos/clip.mp4").exists(),
        "phone narrowed out videos/"
    );
    assert!(
        !phone.root.join(".cache/tmp.bin").exists(),
        "space policy excluded .cache/"
    );
    assert!(
        phone.root.join(CREATE_PATH).exists(),
        "signed metadata still synced"
    );
}

#[test]
fn group_space_private_child_override_and_logged_parent_admin_recovery() {
    let tmp = TempDir::new("group-recovery");
    let alice = signer(10);
    let bob = signer(11);
    let carol = signer(12);
    let alice_new = signer(13);

    let spaces = Arc::new(KideSpaces::new());
    let group = spaces
        .create_group(
            vec![alice.public_key(), bob.public_key()],
            None,
            [1; 16],
            100,
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &group,
            101,
            RuleOp::MemberAdd {
                key: carol.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();

    // Child Finance sets explicit list [Alice: Admin, Carol: Editor], excluding parent admin Bob.
    let finance = spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Group(group.0),
                parent: Some(group),
                nonce: [2; 16],
                created_at: 102,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &finance,
            103,
            RuleOp::SetAccessMode { explicit: true },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &finance,
            104,
            RuleOp::MemberAdd {
                key: carol.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();

    let mut alice_dir = open_folder(&tmp.child("alice"));
    spaces.attach_folder(&finance, &alice_dir.root).unwrap();
    fs::write(alice_dir.root.join("budget.md"), "Q4 numbers\n").unwrap();
    commit_signed(&spaces, &finance, &mut alice_dir, 105, &alice);

    // Real Kide challenge-response Admission: Alice & Carol admitted, parent admin Bob refused.
    assert!(try_admit(
        spaces.clone(),
        finance,
        &alice_dir,
        no_everyone(),
        &alice
    ));
    assert!(try_admit(
        spaces.clone(),
        finance,
        &alice_dir,
        no_everyone(),
        &carol
    ));
    assert!(!try_admit(
        spaces.clone(),
        finance,
        &alice_dir,
        no_everyone(),
        &bob
    ));

    // Bob's oversight view shows only Admin Alice, never non-admin Carol.
    let bob_actor = Actor::Peer {
        key: bob.public_key(),
        in_everyone_scope: false,
    };
    let oversee = spaces.access_view(&bob_actor, &finance).unwrap();
    assert_eq!(oversee.members.len(), 1);
    assert_eq!(oversee.members[0].key, alice.public_key());

    // Carol syncs Finance on her independent peer.
    let carol_spaces = KideSpaces::new();
    carol_spaces
        .ingest_create(&spaces.export_create(&group).unwrap())
        .unwrap();
    for b in spaces.export_access_events(&group).unwrap().values() {
        carol_spaces.ingest_access_event(b).unwrap();
    }
    carol_spaces
        .ingest_create(&spaces.export_create(&finance).unwrap())
        .unwrap();
    let mut carol_dir = open_folder(&tmp.child("carol"));
    pull_reviewed(
        "alice",
        &alice_dir,
        &carol_spaces,
        finance,
        &mut carol_dir,
        Some(alice.public_key()),
        false,
    );
    assert_eq!(
        fs::read_to_string(carol_dir.root.join("budget.md")).unwrap(),
        "Q4 numbers\n"
    );

    // Alice loses her key -> parent admin Bob runs logged AdminRecover and adds alice_new.
    spaces
        .apply_rule(
            &finance,
            200,
            RuleOp::AdminRecover {
                reason: "Alice lost key".into(),
            },
            &bob,
        )
        .unwrap();
    spaces
        .apply_rule(
            &finance,
            201,
            RuleOp::MemberAdd {
                key: alice_new.public_key(),
                role: Role::Admin,
                meta: BTreeMap::new(),
            },
            &bob,
        )
        .unwrap();
    scan_folder(&mut alice_dir);

    // Now Bob and alice_new are admitted, and Carol sees the permanent audit record after sync.
    assert!(try_admit(
        spaces.clone(),
        finance,
        &alice_dir,
        no_everyone(),
        &bob
    ));
    assert!(try_admit(
        spaces.clone(),
        finance,
        &alice_dir,
        no_everyone(),
        &alice_new
    ));

    pull_reviewed(
        "alice",
        &alice_dir,
        &carol_spaces,
        finance,
        &mut carol_dir,
        Some(bob.public_key()),
        false,
    );
    let carol_view = carol_spaces
        .access_view(
            &Actor::Peer {
                key: carol.public_key(),
                in_everyone_scope: false,
            },
            &finance,
        )
        .unwrap();
    assert_eq!(carol_view.audit.len(), 1);
    assert_eq!(carol_view.audit[0].signer, bob.public_key());
    assert_eq!(carol_view.audit[0].detail, "Alice lost key");
}

#[test]
fn guest_on_child_without_parent_membership_and_revocation() {
    let tmp = TempDir::new("guest");
    let alice = signer(20);
    let guest = signer(21);

    let spaces = Arc::new(KideSpaces::new());
    let parent = spaces
        .create_group(vec![alice.public_key()], None, [1; 16], 10, &alice)
        .unwrap();
    let design = spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Group(parent.0),
                parent: Some(parent),
                nonce: [2; 16],
                created_at: 11,
            },
            &alice,
        )
        .unwrap();
    // The guest will not see the parent, so the child has its own list.
    spaces
        .apply_rule(
            &design,
            12,
            RuleOp::SetAccessMode { explicit: true },
            &alice,
        )
        .unwrap();
    let invited_at = spaces
        .apply_rule(
            &design,
            12,
            RuleOp::GuestSet {
                subject: Subject::Identity(IdentityId::Key(guest.public_key())),
                level: Level::Edit,
                app_caps: BTreeSet::new(),
            },
            &alice,
        )
        .unwrap();

    let mut parent_dir = open_folder(&tmp.child("parent"));
    spaces.attach_folder(&parent, &parent_dir.root).unwrap();
    scan_folder(&mut parent_dir);

    let mut alice_design = open_folder(&tmp.child("alice-design"));
    spaces.attach_folder(&design, &alice_design.root).unwrap();
    fs::write(alice_design.root.join("spec.md"), "v1\n").unwrap();
    commit_signed(&spaces, &design, &mut alice_design, 13, &alice);

    // Guest is refused on parent, admitted on child.
    assert!(!try_admit(
        spaces.clone(),
        parent,
        &parent_dir,
        no_everyone(),
        &guest
    ));
    assert!(try_admit(
        spaces.clone(),
        design,
        &alice_design,
        no_everyone(),
        &guest
    ));

    // Guest peer syncs child, edits spec.md, signs snapshot; Alice pulls and accepts it.
    let guest_spaces = KideSpaces::new();
    guest_spaces
        .ingest_create(&spaces.export_create(&design).unwrap())
        .unwrap();
    // Without the parent only the invitation tells that Alice had the right.
    guest_spaces
        .trust_access(&design, &[invited_at], &[])
        .unwrap();
    let mut guest_dir = open_folder(&tmp.child("guest-design"));
    pull_reviewed(
        "alice",
        &alice_design,
        &guest_spaces,
        design,
        &mut guest_dir,
        Some(alice.public_key()),
        false,
    );
    guest_spaces
        .attach_folder(&design, &guest_dir.root)
        .unwrap();
    fs::write(guest_dir.root.join("spec.md"), "v2 by guest\n").unwrap();
    commit_signed(&guest_spaces, &design, &mut guest_dir, 14, &guest);

    pull_reviewed(
        "guest",
        &guest_dir,
        &spaces,
        design,
        &mut alice_design,
        Some(guest.public_key()),
        false,
    );
    assert_eq!(
        fs::read_to_string(alice_design.root.join("spec.md")).unwrap(),
        "v2 by guest\n"
    );

    // Alice removes guest -> Admission refuses guest and new post-removal writes are refused.
    spaces
        .apply_rule(
            &design,
            15,
            RuleOp::GuestRemove {
                subject: Subject::Identity(IdentityId::Key(guest.public_key())),
            },
            &alice,
        )
        .unwrap();
    scan_folder(&mut alice_design);
    assert!(!try_admit(
        spaces.clone(),
        design,
        &alice_design,
        no_everyone(),
        &guest
    ));

    // Guest pulls revocation (still receives removal) and cannot sign a valid snapshot anymore.
    pull_reviewed(
        "alice",
        &alice_design,
        &guest_spaces,
        design,
        &mut guest_dir,
        Some(alice.public_key()),
        false,
    );
    assert!(
        guest_spaces
            .sign_snapshot(&design, &[], 16, &guest)
            .is_err()
    );
}

#[test]
fn everyone_scope_vs_public_readonly_and_no_public_write() {
    let tmp = TempDir::new("everyone-public");
    let alice = signer(30);
    let known = signer(31);
    let stranger = signer(32);

    let spaces = Arc::new(KideSpaces::new());
    let spec = spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [1; 16],
                created_at: 10,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &spec,
            11,
            RuleOp::SetEveryone {
                level: Level::View,
                app_caps: BTreeSet::new(),
            },
            &alice,
        )
        .unwrap();

    let help = spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [2; 16],
                created_at: 12,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(&help, 13, RuleOp::SetPublic { read_only: true }, &alice)
        .unwrap();

    let mut spec_dir = open_folder(&tmp.child("spec"));
    spaces.attach_folder(&spec, &spec_dir.root).unwrap();
    scan_folder(&mut spec_dir);

    let known_pk = known.public_key();
    let scope: EveryoneScope = Arc::new(move |k| *k == known_pk);

    // Known peer in Everyone scope admitted to Spec; stranger outside scope refused.
    assert!(try_admit(
        spaces.clone(),
        spec,
        &spec_dir,
        scope.clone(),
        &known
    ));
    assert!(!try_admit(
        spaces.clone(),
        spec,
        &spec_dir,
        scope.clone(),
        &stranger
    ));

    // ReadRule checks: Public cannot read Spec at all; Public reads Help content but NOT .kide-space/access/.
    let spec_read = spaces_read_rule(spaces.clone(), spec, scope.clone());
    assert!(!spec_read(None, "doc.md"));
    assert!(spec_read(Some(&known.public_key()), "doc.md"));

    let help_read = spaces_read_rule(spaces.clone(), help, scope);
    assert!(help_read(None, "guide.md"));
    assert!(!help_read(None, &format!("{ACCESS_DIR}/deadbeef.event")));
    assert!(!spaces.access(&Actor::Public, &help).unwrap().can_write());
}

#[test]
fn offline_edit_revocation_forwarding_and_spoof_rejection() {
    let tmp = TempDir::new("offline-revocation");
    let alice = signer(40);
    let ed = signer(41);
    let frank = signer(42);
    let bob = signer(43);

    // Setup Space with Alice (Admin), Bob (Admin), Ed (Editor), Frank (Viewer/forwarder).
    let alice_spaces = Arc::new(KideSpaces::new());
    let sid = alice_spaces
        .create_group(
            vec![alice.public_key(), bob.public_key()],
            None,
            [1; 16],
            10,
            &alice,
        )
        .unwrap();
    let h1 = alice_spaces
        .apply_rule(
            &sid,
            11,
            RuleOp::MemberAdd {
                key: ed.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();
    alice_spaces
        .apply_rule(
            &sid,
            12,
            RuleOp::MemberAdd {
                key: frank.public_key(),
                role: Role::Viewer,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();

    let mut alice_dir = open_folder(&tmp.child("alice"));
    alice_spaces.attach_folder(&sid, &alice_dir.root).unwrap();
    fs::write(alice_dir.root.join("doc.md"), "base\n").unwrap();
    commit_signed(&alice_spaces, &sid, &mut alice_dir, 13, &alice);

    // Clone initial state at H1 to Ed, Frank, and Bob.
    let clone_peer = |name: &str| {
        let sp = Arc::new(KideSpaces::new());
        sp.ingest_create(&alice_spaces.export_create(&sid).unwrap())
            .unwrap();
        let mut dir = open_folder(&tmp.child(name));
        pull_reviewed(
            "alice",
            &alice_dir,
            &sp,
            sid,
            &mut dir,
            Some(alice.public_key()),
            false,
        );
        sp.attach_folder(&sid, &dir.root).unwrap();
        (sp, dir)
    };
    let (ed_spaces, mut ed_dir) = clone_peer("ed");
    let (frank_spaces, mut frank_dir) = clone_peer("frank");
    let (bob_spaces, mut bob_dir) = clone_peer("bob");

    // 1. Ed goes offline and makes a signed pre-revocation edit citing H1.
    fs::write(ed_dir.root.join("offline.md"), "written while editor\n").unwrap();
    commit_signed(&ed_spaces, &sid, &mut ed_dir, 20, &ed);

    // 2. Meanwhile Alice removes Ed (H2) and syncs H2 to Bob.
    let h2 = alice_spaces
        .apply_rule(
            &sid,
            21,
            RuleOp::MemberRemove {
                key: ed.public_key(),
            },
            &alice,
        )
        .unwrap();
    scan_folder(&mut alice_dir);
    pull_reviewed(
        "alice",
        &alice_dir,
        &bob_spaces,
        sid,
        &mut bob_dir,
        Some(alice.public_key()),
        false,
    );

    // Direct reconnect from Ed to Bob is immediately refused at Admission!
    assert!(!try_admit(
        bob_spaces.clone(),
        sid,
        &bob_dir,
        no_everyone(),
        &ed
    ));

    // 3. Frank (viewer/forwarder) receives Ed's pre-revocation folder and forwards it to Bob.
    pull_reviewed(
        "ed",
        &ed_dir,
        &frank_spaces,
        sid,
        &mut frank_dir,
        Some(ed.public_key()),
        false,
    );
    pull_reviewed(
        "frank",
        &frank_dir,
        &bob_spaces,
        sid,
        &mut bob_dir,
        Some(frank.public_key()),
        false,
    );
    assert!(
        !bob_dir.root.join("offline.md").exists(),
        "nothing shows when Ed signed it, so it waits for an admin"
    );
    let held = bob_spaces.approvals(&sid).unwrap().held.clone();
    assert_eq!(held.len(), 1);
    let snapshot = *held.first().unwrap();
    bob_spaces
        .apply_rule(&sid, 22, RuleOp::SnapshotApprove { snapshot }, &bob)
        .unwrap();
    pull_reviewed(
        "frank",
        &frank_dir,
        &bob_spaces,
        sid,
        &mut bob_dir,
        Some(frank.public_key()),
        false,
    );
    assert_eq!(
        fs::read_to_string(bob_dir.root.join("offline.md")).unwrap(),
        "written while editor\n",
        "approved"
    );

    // 4. Spoofed forward: Frank tampers with offline.md without a matching authorized signature.
    fs::write(frank_dir.root.join("offline.md"), "forged by frank\n").unwrap();
    scan_folder(&mut frank_dir);
    pull_reviewed(
        "frank",
        &frank_dir,
        &bob_spaces,
        sid,
        &mut bob_dir,
        Some(frank.public_key()),
        false,
    );
    assert_eq!(
        fs::read_to_string(bob_dir.root.join("offline.md")).unwrap(),
        "written while editor\n",
        "spoofed forwarded edit must be refused"
    );

    // 5. Post-revocation edit citing H2 is rejected; one that leaves out H2 on top of a later snapshot is held.
    let sign = |parents, heads, at| {
        let changes = vec![h(b"anything")];
        SnapshotRecord::sign(sid, parents, heads, Heads::new(), changes, at, &ed).unwrap()
    };
    let (_, bad_snap_h2, _) = sign(vec![], vec![h2], 30);
    assert!(bob_spaces.ingest_snapshot(&bad_snap_h2).is_err());

    // Alice records a post-H2 snapshot S_post on Bob; Ed descends from S_post while rewinding to H1.
    fs::write(bob_dir.root.join("post.md"), "post-revocation\n").unwrap();
    let (_, _, post_snap_id) = {
        let head = scan_folder(&mut bob_dir);
        let entries = read_manifest(&*bob_dir.store, &head).unwrap();
        let signed = bob_spaces.sign_snapshot(&sid, &entries, 31, &bob);
        signed.unwrap().unwrap()
    };
    let (_, rewind_snap, rewind_id) = sign(vec![post_snap_id], vec![h1], 32);
    let before = bob_spaces.approvals(&sid).unwrap().changes.clone();
    bob_spaces.ingest_snapshot(&rewind_snap).unwrap();
    let after = bob_spaces.approvals(&sid).unwrap();
    assert!(after.held.contains(&rewind_id), "waits for an admin");
    assert_eq!(after.changes, before);
}

#[test]
fn concurrent_offline_admin_edits_converge_identically_across_peers() {
    let tmp = TempDir::new("concurrent-admins");
    let alice = signer(50);
    let bob = signer(51);
    let carol = signer(52);

    let a_spaces = KideSpaces::new();
    let sid = a_spaces
        .create_group(
            vec![alice.public_key(), bob.public_key()],
            None,
            [1; 16],
            10,
            &alice,
        )
        .unwrap();
    let mut a_dir = open_folder(&tmp.child("alice"));
    a_spaces.attach_folder(&sid, &a_dir.root).unwrap();
    scan_folder(&mut a_dir);

    let b_spaces = KideSpaces::new();
    b_spaces
        .ingest_create(&a_spaces.export_create(&sid).unwrap())
        .unwrap();
    let mut b_dir = open_folder(&tmp.child("bob"));
    pull_reviewed(
        "alice",
        &a_dir,
        &b_spaces,
        sid,
        &mut b_dir,
        Some(alice.public_key()),
        false,
    );
    b_spaces.attach_folder(&sid, &b_dir.root).unwrap();

    // Concurrent conflicting admin edits while offline:
    a_spaces
        .apply_rule(
            &sid,
            20,
            RuleOp::MemberAdd {
                key: carol.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();
    let ops = [
        RuleOp::SetSigningMode(SigningMode::Anonymous),
        RuleOp::SetEveryone {
            level: Level::Edit,
            app_caps: BTreeSet::new(),
        },
        RuleOp::SetPublic { read_only: true },
    ];
    for (at, op) in (21..).zip(ops) {
        a_spaces.apply_rule(&sid, at, op, &alice).unwrap();
    }
    scan_folder(&mut a_dir);

    b_spaces
        .apply_rule(
            &sid,
            20,
            RuleOp::MemberRemove {
                key: carol.public_key(),
            },
            &bob,
        )
        .unwrap();
    b_spaces
        .apply_rule(
            &sid,
            21,
            RuleOp::SetEveryone {
                level: Level::View,
                app_caps: BTreeSet::new(),
            },
            &bob,
        )
        .unwrap();
    b_spaces
        .apply_rule(&sid, 22, RuleOp::SetPublic { read_only: false }, &bob)
        .unwrap();
    b_spaces
        .apply_rule(&sid, 23, RuleOp::SetSigningMode(SigningMode::Signed), &bob)
        .unwrap();
    scan_folder(&mut b_dir);

    // Bidirectional pull: both peers must converge to the exact same state.
    pull_reviewed(
        "bob",
        &b_dir,
        &a_spaces,
        sid,
        &mut a_dir,
        Some(bob.public_key()),
        false,
    );
    pull_reviewed(
        "alice",
        &a_dir,
        &b_spaces,
        sid,
        &mut b_dir,
        Some(alice.public_key()),
        false,
    );

    let ea = a_spaces.evaluated(&sid).unwrap();
    let eb = b_spaces.evaluated(&sid).unwrap();
    assert_eq!(ea.members, eb.members);
    assert_eq!(ea.everyone_level, Level::View);
    assert_eq!(eb.everyone_level, Level::View);
    assert!(!ea.public_read && !eb.public_read);
    assert_eq!(ea.signing_mode, SigningMode::Signed);
    assert_eq!(eb.signing_mode, SigningMode::Signed);
    assert!(
        !ea.members.contains_key(&carol.public_key()),
        "remove beats add"
    );
}

#[test]
fn unauthorized_writes_raw_kide_peer_and_metadata_tampering_rejected() {
    let tmp = TempDir::new("negative-tamper");
    let alice = signer(60);
    let mallory = signer(61);

    let a_spaces = KideSpaces::new();
    let sid = a_spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [9; 16],
                created_at: 10,
            },
            &alice,
        )
        .unwrap();
    let ev1 = a_spaces
        .apply_rule(
            &sid,
            11,
            RuleOp::NameClaim {
                name: "vault".into(),
                previous: None,
                grace_until: None,
            },
            &alice,
        )
        .unwrap();

    let mut a_dir = open_folder(&tmp.child("alice"));
    a_spaces.attach_folder(&sid, &a_dir.root).unwrap();
    fs::write(a_dir.root.join("hello.md"), "trusted\n").unwrap();
    commit_signed(&a_spaces, &sid, &mut a_dir, 12, &alice);

    // Raw Kide peer (no Spaces) pulls raw folder, then:
    // (a) deletes create.event, (b) deletes existing access event,
    // (c) injects forged non-admin access event, (d) edits hello.md unsigned.
    let mut raw_dir = open_folder(&tmp.child("raw"));
    let net_inproc = InProcess::default();
    let head = a_dir.head;
    net_inproc.register("alice", net::served(a_dir.store.clone(), move || head));
    let ws = raw_dir.workspace();
    pull(
        &mut raw_dir,
        Pulling {
            ws: &ws,
            source: &mut Rescan,
            resolver: &DecisionTable,
            transport: &net_inproc,
            platform: &Platform::current(),
            review: None,
        },
        "alice",
    )
    .unwrap();

    fs::remove_file(raw_dir.root.join(CREATE_PATH)).unwrap();
    fs::remove_file(
        raw_dir
            .root
            .join(ACCESS_DIR)
            .join(format!("{}.event", ev1.to_hex())),
    )
    .unwrap();
    let (_, forged_bytes, forged_id) = AccessEvent::sign(
        sid,
        vec![ev1],
        13,
        RuleOp::MemberAdd {
            key: mallory.public_key(),
            role: Role::Admin,
            meta: BTreeMap::new(),
        },
        &mallory,
    )
    .unwrap();
    fs::write(
        raw_dir
            .root
            .join(ACCESS_DIR)
            .join(format!("{}.event", forged_id.to_hex())),
        &forged_bytes,
    )
    .unwrap();
    fs::write(raw_dir.root.join("hello.md"), "unsigned raw tamper\n").unwrap();
    scan_folder(&mut raw_dir);

    // Alice pulls from raw/malicious peer through spaces_review_pull: every attack is refused!
    pull_reviewed(
        "raw",
        &raw_dir,
        &a_spaces,
        sid,
        &mut a_dir,
        Some(mallory.public_key()),
        false,
    );

    assert!(
        a_dir.root.join(CREATE_PATH).exists(),
        "create.event preserved"
    );
    assert!(
        a_dir
            .root
            .join(ACCESS_DIR)
            .join(format!("{}.event", ev1.to_hex()))
            .exists(),
        "existing access event preserved"
    );
    assert!(
        !a_dir
            .root
            .join(ACCESS_DIR)
            .join(format!("{}.event", forged_id.to_hex()))
            .exists(),
        "forged access event refused"
    );
    assert_eq!(
        fs::read_to_string(a_dir.root.join("hello.md")).unwrap(),
        "trusted\n",
        "unsigned content tamper refused"
    );
    assert!(
        !a_spaces
            .access(
                &Actor::Peer {
                    key: mallory.public_key(),
                    in_everyone_scope: false,
                },
                &sid,
            )
            .unwrap()
            .can_read()
    );
}

#[test]
fn anonymous_unsigned_space_admits_members_blocks_outsiders_requires_signed_access() {
    let tmp = TempDir::new("anonymous");
    let alice = signer(70);
    let carol = signer(71);
    let mallory = signer(72);

    let a_spaces = Arc::new(KideSpaces::new());
    let sid = a_spaces
        .create_group(vec![alice.public_key()], None, [1; 16], 10, &alice)
        .unwrap();
    a_spaces
        .apply_rule(
            &sid,
            11,
            RuleOp::MemberAdd {
                key: carol.public_key(),
                role: Role::Editor,
                meta: BTreeMap::new(),
            },
            &alice,
        )
        .unwrap();
    a_spaces
        .apply_rule(
            &sid,
            12,
            RuleOp::SetSigningMode(SigningMode::Anonymous),
            &alice,
        )
        .unwrap();

    let mut a_dir = open_folder(&tmp.child("alice"));
    a_spaces.attach_folder(&sid, &a_dir.root).unwrap();
    scan_folder(&mut a_dir);

    // Carol (Editor) syncs and writes tip.md WITHOUT signing a snapshot (anonymous/unverified).
    let c_spaces = KideSpaces::new();
    c_spaces
        .ingest_create(&a_spaces.export_create(&sid).unwrap())
        .unwrap();
    let mut c_dir = open_folder(&tmp.child("carol"));
    pull_reviewed(
        "alice",
        &a_dir,
        &c_spaces,
        sid,
        &mut c_dir,
        Some(alice.public_key()),
        false,
    );
    fs::write(c_dir.root.join("tip.md"), "anonymous feedback\n").unwrap();
    scan_folder(&mut c_dir);

    // Alice accepts Carol's unsigned content edit because Carol is authenticated at admission.
    pull_reviewed(
        "carol",
        &c_dir,
        &a_spaces,
        sid,
        &mut a_dir,
        Some(carol.public_key()),
        false,
    );
    assert_eq!(
        fs::read_to_string(a_dir.root.join("tip.md")).unwrap(),
        "anonymous feedback\n"
    );
    assert!(
        a_spaces.snapshots(&sid).unwrap().is_empty(),
        "no author snapshot recorded (unverified)"
    );

    // Outsider Mallory is refused at Admission AND refused by review_pull.
    assert!(!try_admit(
        a_spaces.clone(),
        sid,
        &a_dir,
        no_everyone(),
        &mallory
    ));
    let mut m_dir = open_folder(&tmp.child("mallory"));
    fs::write(m_dir.root.join("spam.md"), "outsider\n").unwrap();
    scan_folder(&mut m_dir);
    pull_reviewed(
        "mallory",
        &m_dir,
        &a_spaces,
        sid,
        &mut a_dir,
        Some(mallory.public_key()),
        false,
    );
    assert!(!a_dir.root.join("spam.md").exists());

    // Even in anonymous mode, non-admin Carol cannot change access rules.
    let (_, bad_access, bad_id) = AccessEvent::sign(
        sid,
        a_spaces
            .evaluated(&sid)
            .unwrap()
            .heads
            .iter()
            .copied()
            .collect(),
        20,
        RuleOp::SetPublic { read_only: true },
        &carol,
    )
    .unwrap();
    fs::write(
        c_dir
            .root
            .join(ACCESS_DIR)
            .join(format!("{}.event", bad_id.to_hex())),
        &bad_access,
    )
    .unwrap();
    scan_folder(&mut c_dir);
    pull_reviewed(
        "carol",
        &c_dir,
        &a_spaces,
        sid,
        &mut a_dir,
        Some(carol.public_key()),
        false,
    );
    assert!(!a_spaces.space(&sid).unwrap().public_read);
}

#[test]
fn stable_naming_rename_grace_clash_and_server_hijack_rejection() {
    let alice = signer(80);
    let mallory = signer(81);

    let spaces = KideSpaces::new();
    let group = spaces
        .create_group(vec![alice.public_key()], None, [1; 16], 100, &alice)
        .unwrap();
    let owner = IdentityId::Group(group.0);

    let dev = spaces
        .create_space(
            CreateSpace {
                owner,
                parent: Some(group),
                nonce: [2; 16],
                created_at: 101,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &dev,
            102,
            RuleOp::NameClaim {
                name: "kota-dev".into(),
                previous: None,
                grace_until: None,
            },
            &alice,
        )
        .unwrap();
    assert_eq!(
        spaces.resolve_name(&owner, "kota-dev", 103).unwrap(),
        Some(dev)
    );

    // Rename keeps SpaceId permanent and keeps old name pointing until grace_until = 500.
    spaces
        .apply_rule(
            &dev,
            200,
            RuleOp::NameClaim {
                name: "kota-core".into(),
                previous: Some("kota-dev".into()),
                grace_until: Some(500),
            },
            &alice,
        )
        .unwrap();
    assert_eq!(
        spaces.resolve_name(&owner, "kota-core", 400).unwrap(),
        Some(dev)
    );
    assert_eq!(
        spaces.resolve_name(&owner, "kota-dev", 400).unwrap(),
        Some(dev)
    );
    assert_eq!(spaces.resolve_name(&owner, "kota-dev", 501).unwrap(), None);

    // Name clash: newer owner-signed claim wins cleanly.
    let dev2 = spaces
        .create_space(
            CreateSpace {
                owner,
                parent: Some(group),
                nonce: [3; 16],
                created_at: 210,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &dev2,
            300,
            RuleOp::NameClaim {
                name: "kota-core".into(),
                previous: None,
                grace_until: None,
            },
            &alice,
        )
        .unwrap();
    assert_eq!(
        spaces.resolve_name(&owner, "kota-core", 400).unwrap(),
        Some(dev2)
    );

    // Rogue server redirect to Mallory's Space fails cryptographic SpaceId + owner check.
    let (_, mallory_create, mallory_sid) = CreateEvent::sign_space(
        IdentityId::Key(mallory.public_key()),
        None,
        Heads::new(),
        [9; 16],
        300,
        &mallory,
    )
    .unwrap();
    let dev_create = spaces.export_create(&dev).unwrap();
    assert!(KideSpaces::verify_server_binding(&owner, &dev, &dev_create).is_ok());
    assert!(KideSpaces::verify_server_binding(&owner, &dev, &mallory_create).is_err());
    assert!(KideSpaces::verify_server_binding(&owner, &mallory_sid, &mallory_create).is_err());
}

#[test]
fn folder_reload_round_trips_persisted_metadata() {
    let tmp = TempDir::new("reload");
    let alice = signer(90);
    let bob = signer(91);

    let s1 = KideSpaces::new();
    let sid = s1
        .create_group(vec![alice.public_key()], None, [1; 16], 10, &alice)
        .unwrap();
    s1.apply_rule(
        &sid,
        11,
        RuleOp::MemberAdd {
            key: bob.public_key(),
            role: Role::Editor,
            meta: BTreeMap::from([("method".into(), "added".into())]),
        },
        &alice,
    )
    .unwrap();

    let mut dir = open_folder(&tmp.child("disk"));
    s1.attach_folder(&sid, &dir.root).unwrap();
    fs::write(dir.root.join("a.md"), "hello\n").unwrap();
    commit_signed(&s1, &sid, &mut dir, 12, &alice);

    // Fresh KideSpaces instance loads everything purely from disk `.kide-space/`.
    let s2 = KideSpaces::new();
    let loaded = s2.load_folder(&dir.root).unwrap();
    assert_eq!(loaded, sid);
    assert_eq!(
        s2.access(
            &Actor::Peer {
                key: bob.public_key(),
                in_everyone_scope: false,
            },
            &sid,
        )
        .unwrap()
        .level,
        Level::Edit
    );
    assert_eq!(s2.snapshots(&sid).unwrap().len(), 1);
}

#[test]
fn everyone_scope_does_not_leak_without_flag() {
    let alice = signer(95);
    let peer = signer(96);
    let spaces = KideSpaces::new();
    let sid = spaces
        .create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [5; 16],
                created_at: 1,
            },
            &alice,
        )
        .unwrap();
    spaces
        .apply_rule(
            &sid,
            2,
            RuleOp::SetEveryone {
                level: Level::View,
                app_caps: BTreeSet::new(),
            },
            &alice,
        )
        .unwrap();

    // Same key outside Everyone scope gets None; inside gets View.
    assert_eq!(
        spaces
            .access(
                &Actor::Peer {
                    key: peer.public_key(),
                    in_everyone_scope: false,
                },
                &sid,
            )
            .unwrap()
            .level,
        Level::None
    );
    assert_eq!(
        spaces
            .access(
                &Actor::Peer {
                    key: peer.public_key(),
                    in_everyone_scope: true,
                },
                &sid,
            )
            .unwrap()
            .level,
        Level::View
    );

    // Verify all_everyone helper compiles cleanly and admits in-scope peer.
    let scope = all_everyone();
    assert!(scope(&peer.public_key()));
}

fn add(k: &KeySigner, role: Role) -> RuleOp {
    RuleOp::MemberAdd {
        key: k.public_key(),
        role,
        meta: BTreeMap::new(),
    }
}

fn level(sp: &KideSpaces, space: &SpaceId, k: &dyn Signer) -> kide_spaces::Result<Level> {
    let actor = Actor::Peer {
        key: k.public_key(),
        in_everyone_scope: false,
    };
    Ok(sp.access(&actor, space)?.level)
}

/// A group Space of Alice's with `members`, in a folder.
struct Shared {
    tmp: TempDir,
    spaces: KideSpaces,
    dir: Folder,
    id: SpaceId,
}

type Peer = (KideSpaces, Folder);

impl Shared {
    fn new(label: &str, members: &[(&KeySigner, Role)]) -> Shared {
        let (tmp, alice, spaces) = (TempDir::new(label), signer(50), KideSpaces::new());
        let admins = vec![alice.public_key()];
        let id = spaces
            .create_group(admins, None, [1; 16], 10, &alice)
            .unwrap();
        for (k, role) in members {
            spaces.apply_rule(&id, 11, add(k, *role), &alice).unwrap();
        }
        let mut dir = open_folder(&tmp.child("alice"));
        spaces.attach_folder(&id, &dir.root).unwrap();
        fs::write(dir.root.join("doc.md"), "one\n\ntwo\n\nthree\n").unwrap();
        commit_signed(&spaces, &id, &mut dir, 13, &alice);
        Shared {
            tmp,
            spaces,
            dir,
            id,
        }
    }

    fn peer(&self, name: &str) -> Peer {
        let spaces = KideSpaces::new();
        spaces
            .ingest_create(&self.spaces.export_create(&self.id).unwrap())
            .unwrap();
        let mut p = (spaces, open_folder(&self.tmp.child(name)));
        pull_reviewed("alice", &self.dir, &p.0, self.id, &mut p.1, None, false);
        p.0.attach_folder(&self.id, &p.1.root).unwrap();
        p
    }

    fn write(&self, p: &mut Peer, path: &str, text: &str, by: &dyn Signer) {
        fs::write(p.1.root.join(path), text).unwrap();
        commit_signed(&p.0, &self.id, &mut p.1, 20, by);
    }

    fn pull(&self, from: &Peer, to: &mut Peer) {
        pull_reviewed("from", &from.1, &to.0, self.id, &mut to.1, None, false);
    }
}

fn text(p: &Peer, path: &str) -> Option<String> {
    fs::read_to_string(p.1.root.join(path)).ok()
}

#[test]
fn a_viewer_passes_on_merges_of_signed_edits() {
    let (ed, fay, viv) = (signer(51), signer(52), signer(53));
    let s = Shared::new(
        "relay",
        &[
            (&ed, Role::Editor),
            (&fay, Role::Editor),
            (&viv, Role::Viewer),
        ],
    );
    let (mut e, mut f, mut v, mut b) = (s.peer("ed"), s.peer("fay"), s.peer("viv"), s.peer("bob"));
    fs::write(e.1.root.join("pic.bin"), "ed").unwrap();
    s.write(&mut e, "doc.md", "ONE\n\ntwo\n\nthree\n", &ed);
    fs::write(f.1.root.join("pic.bin"), "fay").unwrap();
    s.write(&mut f, "doc.md", "one\n\ntwo\n\nTHREE\n", &fay);
    s.pull(&e, &mut v);
    s.pull(&f, &mut v);
    let merged = Some("ONE\n\ntwo\n\nTHREE\n".to_string());
    assert_eq!(text(&v, "doc.md"), merged);
    scan_folder(&mut v.1);

    s.pull(&v, &mut b);
    assert_eq!(text(&b, "doc.md"), merged, "a text merge");
    assert_eq!(text(&b, "pic.bin"), text(&v, "pic.bin"), "a plain merge");
    let copies = |p: &Peer| {
        let names = fs::read_dir(&p.1.root).unwrap();
        let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
        names
            .filter(|n| n.contains("kide-conflict"))
            .collect::<Vec<_>>()
    };
    assert_eq!(copies(&v).len(), 1);
    assert_eq!(copies(&b), copies(&v), "and its conflict copy");

    // What the viewer writes, or claims to have merged, is not taken.
    fs::write(v.1.root.join("doc.md"), "viv\n").unwrap();
    fs::write(v.1.root.join("viv.md"), "viv\n").unwrap();
    fs::remove_file(v.1.root.join("pic.bin")).unwrap();
    scan_folder(&mut v.1);
    s.pull(&v, &mut b);
    assert_eq!(text(&b, "doc.md"), merged);
    assert_eq!(text(&b, "viv.md"), None);
    assert!(text(&b, "pic.bin").is_some());
}

/// Records the folder's files as a tree snapshot labelled `main`.
fn record_tree(p: Peer, message: &str) -> Peer {
    let (spaces, folder) = p;
    let (root, rules) = (folder.root.clone(), folder.config.rules.clone());
    let parents = Snapshots::of(&folder).unwrap().labelled("main", &[]);
    drop(folder); // and its lock
    let mut r = Request::new(&root).unwrap();
    let s = Snapshot {
        tree: tree_of_dir(r.store(), &root, &rules, &[]).unwrap(),
        parents,
        name: Some("main".into()),
        time: 1,
        message: message.into(),
        credits: vec![],
        signed: None,
    };
    r.add(&s).unwrap();
    assert_eq!(submit(r, Duration::from_secs(5)).unwrap(), Reply::Done);
    (spaces, Folder::open(&root).unwrap())
}

#[test]
fn only_who_may_write_adds_and_drops_tree_snapshots() {
    let (ed, viv) = (signer(51), signer(53));
    let s = Shared::new("trees", &[(&ed, Role::Editor), (&viv, Role::Viewer)]);
    let (e, mut v, mut b) = (s.peer("ed"), s.peer("viv"), s.peer("bob"));
    let messages = |p: &Peer| {
        let all = Snapshots::of(&p.1).unwrap().all;
        all.into_values().map(|s| s.message).collect::<Vec<_>>()
    };

    let mut e = record_tree(e, "ed's");
    commit_signed(&e.0, &s.id, &mut e.1, 20, &ed);
    s.pull(&e, &mut v);
    let mut v = record_tree(v, "viv's");
    assert_eq!(messages(&v).len(), 2);
    s.pull(&v, &mut b);
    assert_eq!(
        messages(&b),
        ["ed's"],
        "passed on by a viewer, whose own is not"
    );

    let root = v.1.root.clone();
    let mut r = Request::new(&root).unwrap();
    r.drop.extend(Snapshots::of(&b.1).unwrap().all.into_keys());
    drop(v.1);
    assert_eq!(submit(r, Duration::from_secs(5)).unwrap(), Reply::Done);
    v.1 = Folder::open(&root).unwrap();
    assert_eq!(messages(&v), ["viv's"]);
    s.pull(&v, &mut b);
    assert_eq!(messages(&b), ["ed's"], "nor does a viewer drop any");
}

#[test]
fn the_public_reads_no_access_event_through_a_tree_snapshot() {
    let mut s = Shared::new("leak", &[]);
    let alice = signer(50);
    let public = RuleOp::SetPublic { read_only: true };
    s.spaces.apply_rule(&s.id, 14, public, &alice).unwrap();
    commit_signed(&s.spaces, &s.id, &mut s.dir, 15, &alice);
    let Shared {
        tmp: _tmp,
        spaces,
        dir,
        id,
    } = s;
    let mut events = fs::read_dir(dir.root.join(ACCESS_DIR)).unwrap();
    let event = fs::read(events.next().unwrap().unwrap().path()).unwrap();
    let spaces = Arc::new(spaces);
    // A key nobody listed makes no difference; an owner's does.
    let rule = spaces_read_rule(spaces.clone(), id, no_everyone());
    let (stranger, owner) = (signer(77).public_key(), alice.public_key());
    let snapshot = format!("{SNAPSHOTS}{}", "0".repeat(64));
    for path in [
        &format!("{ACCESS_DIR}/x"),
        &format!("{DEVICES_DIR}/x"),
        &snapshot,
    ] {
        assert!(!rule(None, path) && !rule(Some(&stranger), path), "{path}");
        assert!(rule(Some(&owner), path), "{path}");
    }
    assert!(rule(None, "doc.md") && rule(Some(&stranger), "doc.md"));
    let reads = |dir: &Folder, what: &[u8]| {
        let head = dir.head;
        let mut served = net::served(dir.store.clone(), move || head);
        served.reads = Some(spaces_read_rule(spaces.clone(), id, no_everyone()));
        let net = InProcess::default();
        net.register("space", served);
        let mut c = net.connect("space").unwrap();
        c.hello(&Hash::ZERO).unwrap();
        let got = c.fetch(&head, &[], &[]).unwrap();
        got.iter().any(|(_, b)| b == what)
    };
    let (_, dir) = record_tree((KideSpaces::new(), dir), "the folder");
    assert!(!reads(&dir, &event));
    assert!(reads(&dir, b"one\n\ntwo\n\nthree\n"), "but the files");
}

#[test]
fn a_file_gives_way_only_to_an_approved_directory() {
    let (ed, viv) = (signer(51), signer(53));
    let s = Shared::new("clash", &[(&ed, Role::Editor), (&viv, Role::Viewer)]);
    let (mut e, mut v, mut b) = (s.peer("ed"), s.peer("viv"), s.peer("bob"));

    // Unsigned: neither the directory nor the loss of the file.
    fs::remove_file(v.1.root.join("doc.md")).unwrap();
    fs::create_dir(v.1.root.join("doc.md")).unwrap();
    fs::write(v.1.root.join("doc.md/x"), "viv").unwrap();
    scan_folder(&mut v.1);
    s.pull(&v, &mut b);
    assert!(b.1.root.join("doc.md").is_file());

    fs::remove_file(e.1.root.join("doc.md")).unwrap();
    fs::create_dir(e.1.root.join("doc.md")).unwrap();
    s.write(&mut e, "doc.md/x", "ed", &ed);
    s.pull(&e, &mut b);
    assert_eq!(text(&b, "doc.md/x").as_deref(), Some("ed"));
}

#[test]
fn spaces_load_in_any_order() {
    let tmp = TempDir::new("order");
    let (a, b, d) = (signer(1), signer(2), signer(4));
    let sp = KideSpaces::new();
    let admins = vec![a.public_key(), b.public_key()];
    let g = sp.create_group(admins, None, [1; 16], 1, &a).unwrap();
    sp.apply_rule(&g, 2, add(&d, Role::Editor), &a).unwrap();
    let spec = CreateSpace {
        owner: IdentityId::Group(g.0),
        parent: Some(g),
        nonce: [2; 16],
        created_at: 3,
    };
    let c = sp.create_space(spec, &a).unwrap();
    let private = RuleOp::SetAccessMode { explicit: true };
    sp.apply_rule(&c, 4, private, &b).unwrap();
    let (gd, cd) = (tmp.child("g"), tmp.child("c"));
    sp.attach_folder(&g, &gd).unwrap();
    sp.attach_folder(&c, &cd).unwrap();

    let re = KideSpaces::new();
    re.load_folder(&cd).unwrap();
    assert!(
        matches!(level(&re, &c, &d), Err(kide_spaces::Error::Unavailable(_))),
        "the parent is missing, which is not the same as no access"
    );
    re.load_folder(&gd).unwrap();
    assert_eq!(level(&re, &c, &d), Ok(Level::None));
    assert_eq!(level(&re, &c, &b), Ok(Level::Admin));
}

#[test]
fn a_device_signs_for_its_person_until_removed() {
    let ed = signer(51);
    let s = Shared::new("device", &[(&ed, Role::Editor)]);
    let mut p = s.peer("phone");
    let phone = DeviceSigner {
        key: signer(60),
        person: ed.public_key(),
    };
    let key = phone.public_key();
    let write = DeviceScope::Write;
    let accept = kide_spaces::devices::accept(&ed.public_key(), None, write, &phone).unwrap();
    p.0.add_device(key, None, write, accept, 14, &ed).unwrap();
    s.write(&mut p, "phone.md", "from the phone\n", &phone);

    // Someone new gets the list, the signature and the file in one pull.
    let mut b = s.peer("bob");
    s.pull(&p, &mut b);
    assert_eq!(text(&b, "phone.md").as_deref(), Some("from the phone\n"));
    assert_eq!(level(&b.0, &s.id, &phone), Ok(Level::Edit));

    // The removal covers what was known; what arrives later waits.
    b.0.remove_device(key, 21, &ed).unwrap();
    scan_folder(&mut b.1);
    s.write(&mut p, "late.md", "after\n", &phone);
    s.pull(&p, &mut b);
    assert_eq!(level(&b.0, &s.id, &phone), Ok(Level::None));
    assert_eq!(text(&b, "late.md"), None);
    assert_eq!(b.0.approvals(&s.id).unwrap().held.len(), 1);

    // A newcomer still gets the earlier file, also after a reload.
    let mut c = s.peer("carol");
    scan_folder(&mut b.1);
    s.pull(&b, &mut c);
    assert!(text(&c, "phone.md").is_some() && text(&c, "late.md").is_none());
    let re = KideSpaces::new();
    re.load_folder(&b.1.root).unwrap();
    assert_eq!(level(&re, &s.id, &phone), Ok(Level::None));
    assert_eq!(re.approvals(&s.id), b.0.approvals(&s.id));
}

#[test]
fn device_lists_of_strangers_are_not_taken() {
    let (ed, stranger) = (signer(51), signer(70));
    let s = Shared::new("strangers", &[(&ed, Role::Editor)]);
    let (mut p, mut b) = (s.peer("ed"), s.peer("bob"));
    let other = KideSpaces::new();
    let read = DeviceScope::Read;
    let person = stranger.public_key();
    let accept = kide_spaces::devices::accept(&person, None, read, &signer(71)).unwrap();
    other
        .add_device(signer(71).public_key(), None, read, accept, 1, &stranger)
        .unwrap();
    let list = format!("{DEVICES_DIR}/{}", kide::hash::to_hex(&person));
    fs::create_dir_all(p.1.root.join(&list)).unwrap();
    for (id, bytes) in other.export_devices(&person) {
        let name = format!("{list}/{}.event", id.to_hex());
        fs::write(p.1.root.join(name), bytes).unwrap();
    }
    scan_folder(&mut p.1);
    s.pull(&p, &mut b);
    assert!(b.0.export_devices(&person).is_empty());
    assert!(!b.1.root.join(&list).exists());
}

// What a peer that only passes the folder on may try.

use kide::format::manifest::{Kind, PathEntry, build_manifest};
use kide::format::path::conflict_path;
use kide::format::record::Record;

fn root_of(src: &Folder, entries: &mut [PathEntry]) -> Hash {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    build_manifest(entries, &mut |id: &Hash, b: &[u8]| {
        src.store.put_known(id, b)
    })
    .unwrap()
    .id
}
fn pull_root(src: &Folder, head: Hash, to: &mut Peer, id: SpaceId) {
    let net_inproc = InProcess::default();
    net_inproc.register("evil", net::served(src.store.clone(), move || head));
    let mut review = spaces_review_pull(&to.0, id, to.1.store.clone(), None, false);
    let ws = to.1.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net_inproc,
        platform: &Platform::current(),
        review: Some(review.as_mut()),
    };
    let _ = pull(&mut to.1, with, "evil");
}
fn entries(f: &Folder) -> Vec<PathEntry> {
    read_manifest(&*f.store, &f.head).unwrap()
}
fn put(f: &Folder, r: &Record) -> Hash {
    f.store.put(&r.encode().unwrap()).unwrap()
}

#[test]
fn a_relay_deletes_no_file() {
    let ed = signer(51);
    let s = Shared::new("adv-del", &[(&ed, Role::Editor)]);
    let mut e = s.peer("ed");
    let v1 = entries(&e.1)
        .iter()
        .find(|x| x.path == "doc.md")
        .unwrap()
        .version;
    s.write(&mut e, "doc.md", "second version\n", &ed);
    let mut b = s.peer("bob");
    s.pull(&e, &mut b);
    assert_eq!(text(&b, "doc.md").as_deref(), Some("second version\n"));
    // a stranger with only a copy of the folder
    let mut all = entries(&e.1);
    let v2 = all.iter().find(|x| x.path == "doc.md").unwrap().version;
    let mut ts = vec![
        put(&e.1, &Record::tombstone(vec![v1])),
        put(&e.1, &Record::tombstone(vec![v2])),
    ];
    ts.sort();
    let gone = put(&e.1, &Record::tombstone(ts));
    for x in all.iter_mut().filter(|x| x.path == "doc.md") {
        x.version = gone;
        x.size = 0;
        x.mtime = 0;
    }
    let head = root_of(&e.1, &mut all);
    pull_root(&e.1, head, &mut b, s.id);
    assert_eq!(
        text(&b, "doc.md").as_deref(),
        Some("second version\n"),
        "deleted without any signature"
    );
}

#[test]
fn a_relay_brings_nothing_back_as_a_copy() {
    let ed = signer(51);
    let s = Shared::new("adv-copy", &[(&ed, Role::Editor)]);
    let mut e = s.peer("ed");
    let old = entries(&e.1)
        .iter()
        .find(|x| x.path == "doc.md")
        .unwrap()
        .clone();
    fs::remove_file(e.1.root.join("doc.md")).unwrap();
    commit_signed(&e.0, &s.id, &mut e.1, 20, &ed);
    let mut b = s.peer("bob");
    s.pull(&e, &mut b);
    assert_eq!(text(&b, "doc.md"), None);
    let mut all = entries(&e.1);
    let mut r = kide::load::record(&*e.1.store, &old.version).unwrap();
    r.parents = vec![old.version];
    r.change.clear();
    let place = conflict_path("doc.md", &old.version);
    all.push(PathEntry {
        path: place.clone(),
        version: put(&e.1, &r),
        ..old
    });
    let head = root_of(&e.1, &mut all);
    pull_root(&e.1, head, &mut b, s.id);
    assert_eq!(text(&b, &place), None, "a deleted text came back");
}

#[test]
fn an_event_served_as_a_link_is_refused() {
    let ed = signer(51);
    let s = Shared::new("adv-link", &[(&ed, Role::Editor)]);
    let e = s.peer("ed");
    let mut all = entries(&e.1);
    let b_spaces = KideSpaces::new();
    b_spaces
        .ingest_create(&s.spaces.export_create(&s.id).unwrap())
        .unwrap();
    let mut b = (b_spaces, open_folder(&s.tmp.child("bob")));
    for x in all
        .iter_mut()
        .filter(|x| x.path.starts_with(ACCESS_DIR) && !x.path.ends_with('/'))
    {
        let mut r = kide::load::record(&*e.1.store, &x.version).unwrap();
        r.state = Kind::Symlink.state();
        r.parents.clear();
        r.change.clear();
        x.version = put(&e.1, &r);
        x.mtime = 0;
    }
    let head = root_of(&e.1, &mut all);
    pull_root(&e.1, head, &mut b, s.id);

    // the honest peer does not repair it
    s.pull(&e, &mut b);
    let re = KideSpaces::new();
    let r = re.load_folder(&b.1.root);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn a_gap_in_a_device_list_does_not_stop_loading() {
    let ed = signer(51);
    let s = Shared::new("adv-gap", &[(&ed, Role::Editor)]);
    let mut e = s.peer("ed");
    let w = DeviceScope::Write;
    for n in [60, 61] {
        let ok = kide_spaces::devices::accept(&ed.public_key(), None, w, &signer(n)).unwrap();
        e.0.add_device(signer(n).public_key(), None, w, ok, 14, &ed)
            .unwrap();
    }
    scan_folder(&mut e.1);
    let mut b = s.peer("bob");
    // Bob knows the list from another Space.
    let mut recs: Vec<_> = e.0.export_devices(&ed.public_key()).into_values().collect();
    for _ in 0..2 {
        recs.retain(|r| b.0.ingest_device(r).is_err());
    }
    // (his folder for this Space does not have it yet)
    let _ = fs::remove_dir_all(b.1.root.join(DEVICES_DIR));
    scan_folder(&mut b.1);
    let mut c = (b.0, open_folder(&s.tmp.child("bob2")));
    let first =
        e.0.export_devices(&ed.public_key())
            .into_iter()
            .find(|(_, r)| String::from_utf8_lossy(r).contains("seq = 1\n"))
            .unwrap()
            .0;
    let mut all = entries(&e.1);
    all.retain(|x| !x.path.contains(&first.to_hex()));
    let head = root_of(&e.1, &mut all);
    pull_root(&e.1, head, &mut c, s.id);
    let re = KideSpaces::new();
    let r = re.load_folder(&c.1.root);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn junk_events_bring_no_device_lists() {
    let (ed, m) = (signer(51), signer(70));
    let s = Shared::new("adv-junk", &[(&ed, Role::Editor)]);
    let (mut p, mut b) = (s.peer("ed"), s.peer("bob"));
    let other = KideSpaces::new();
    let read = DeviceScope::Read;
    let ok = kide_spaces::devices::accept(&m.public_key(), None, read, &signer(71)).unwrap();
    other
        .add_device(signer(71).public_key(), None, read, ok, 1, &m)
        .unwrap();
    let list = format!("{DEVICES_DIR}/{}", kide::hash::to_hex(&m.public_key()));
    fs::create_dir_all(p.1.root.join(&list)).unwrap();
    for (id, bytes) in other.export_devices(&m.public_key()) {
        fs::write(
            p.1.root.join(format!("{list}/{}.event", id.to_hex())),
            bytes,
        )
        .unwrap();
    }
    let junk =
        AccessEvent::sign(s.id, vec![], 1, RuleOp::SetPublic { read_only: true }, &m).unwrap();
    fs::write(
        p.1.root
            .join(format!("{ACCESS_DIR}/{}.event", junk.2.to_hex())),
        junk.1,
    )
    .unwrap();
    scan_folder(&mut p.1);
    s.pull(&p, &mut b);
    assert!(
        !b.1.root.join(&list).exists(),
        "a stranger's list was stored"
    );
}

/// A few KB on the wire, any size in memory, from a relay with no rights.
#[cfg(target_os = "linux")] // reads the peak memory from /proc
#[test]
fn a_huge_settings_file_is_not_read() {
    use kide::format::node::{Entry, encode_node};
    let ed = signer(51);
    let s = Shared::new("huge", &[(&ed, Role::Editor)]);
    let e = s.peer("ed");
    let mut b = s.peer("bob");
    let st = &e.1.store;
    // A valid chunk that a level-1 node may repeat.
    let chunk = vec![7u8; 8192];
    let rss = || {
        let t = fs::read_to_string("/proc/self/status").unwrap();
        let l = t
            .lines()
            .find(|l| l.starts_with("VmHWM"))
            .unwrap()
            .to_string();
        l.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
    };
    let mut at = (st.put(&chunk).unwrap(), chunk.len() as u64);
    for (level, n) in [(1u8, 32usize), (2, 32), (3, 32), (4, 2)] {
        let kids: Vec<Entry> = (0..n)
            .map(|_| Entry {
                id: at.0,
                height: 0,
                bytes: at.1,
            })
            .collect();
        let node = encode_node(level, &kids);
        at = (st.put(&node).unwrap(), at.1 * n as u64);
    }
    let v = put(
        &e.1,
        &Record {
            parents: vec![],
            root: at.0,
            state: vec![0],
            change: vec![],
        },
    );
    let mut all = entries(&e.1);
    all.push(PathEntry {
        path: ".kide-space/junk".into(),
        version: v,
        size: at.1,
        mtime: 1,
    });
    let head = root_of(&e.1, &mut all);
    let before = rss();
    let net_inproc = InProcess::default();
    let store = e.1.store.clone();
    net_inproc.register("evil", net::served(store, move || head));
    let mut review = spaces_review_pull(&b.0, s.id, b.1.store.clone(), None, false);
    let ws = b.1.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net_inproc,
        platform: &Platform::current(),
        review: Some(review.as_mut()),
    };
    let _ = pull(&mut b.1, with, "evil");
    let after = rss();
    assert!(after - before < 200, "peak {before} -> {after} MB");
}

fn pull_on(src: &Folder, to: &mut Peer, id: SpaceId, platform: Platform) {
    let head = src.head;
    let net_inproc = InProcess::default();
    net_inproc.register("from", net::served(src.store.clone(), move || head));
    let mut review = spaces_review_pull(&to.0, id, to.1.store.clone(), None, false);
    let ws = to.1.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &net_inproc,
        platform: &platform,
        review: Some(review.as_mut()),
    };
    pull(&mut to.1, with, "from").unwrap();
}

/// An editor's own files take the place of the signed ones on a Mac.
#[test]
fn a_case_variant_of_the_settings_directory() {
    let ed = signer(51);
    let s = Shared::new("case", &[(&ed, Role::Editor)]);
    let mut e = s.peer("ed");
    let dir = e.1.root.join(".KIDE-SPACE/access");
    fs::create_dir_all(&dir).unwrap();
    fs::write(e.1.root.join(".KIDE-SPACE/create.event"), "anything").unwrap();
    s.write(&mut e, "x.md", "x\n", &ed);
    let sp = KideSpaces::new();
    sp.ingest_create(&s.spaces.export_create(&s.id).unwrap())
        .unwrap();
    let mut b = (sp, open_folder(&s.tmp.child("mac")));
    pull_on(&e.1, &mut b, s.id, Platform::MACOS);
    let on = |p: &str| b.1.root.join(p).exists();
    assert!(!on(".KIDE-SPACE/create.event"), "taken as content");
    assert!(on(CREATE_PATH));
}

/// Alice took back two things while the log was full. A new peer that gets it
/// all at once keeps both, and everything else.
#[test]
fn a_full_log_arrives_whole() {
    if std::env::var_os("KIDE_FULL").is_none() {
        return;
    }
    let (alice, b) = (signer(50), signer(51));
    let c = signer(52);
    let mut s = Shared::new("full", &[(&b, Role::Admin), (&c, Role::Editor)]);
    let dir = s.dir.root.join(ACCESS_DIR);
    let write = |parents: &[Hash], op: RuleOp, by: &KeySigner| {
        let e = AccessEvent::sign(s.id, parents.to_vec(), 14, op, by).unwrap();
        fs::write(dir.join(format!("{}.event", e.2.to_hex())), e.1).unwrap();
        e.2
    };
    let public = |read_only| RuleOp::SetPublic { read_only };
    let start = s.spaces.evaluated(&s.id).unwrap().heads.clone();
    let start: Vec<Hash> = start.iter().copied().collect();
    let open = write(&start, public(true), &alice);
    let mut top = open;
    for k in 0..4093 {
        let key = format!("k{}", k % 9);
        top = write(&[top], RuleOp::SetAppMeta { key, value: None }, &b);
    }
    write(&[open], public(false), &alice);
    let key = c.public_key();
    write(&[open], RuleOp::MemberRemove { key }, &alice);
    scan_folder(&mut s.dir);
    let q = s.peer("new");
    let e = q.0.evaluated(&s.id).unwrap();
    assert_eq!((e.public_read, e.valid_events.len()), (false, 4098));
    assert_eq!(level(&q.0, &s.id, &c), Ok(Level::None));
}

/// `person`'s new device `key`, on the FIPS node of `node`.
fn on_node(sp: &KideSpaces, person: &KeySigner, key: u8, node: Option<&KeySigner>) -> KeySigner {
    let (device, scope) = (signer(key), DeviceScope::Write);
    let as_device = DeviceSigner {
        key: signer(key),
        person: person.public_key(),
    };
    let node = node.map(|n| n.public_key());
    let ok = kide_spaces::devices::accept(&as_device.person, node, scope, &as_device).unwrap();
    sp.add_device(device.public_key(), node, scope, ok, 14, person)
        .unwrap();
    device
}

/// A Space served over sockets as over FIPS: its members' devices connect
/// from their own machines, and no one else does. Loopback stands in for the
/// mesh, so the test says which address a connection comes from.
#[test]
fn devices_of_members_connect_over_fips() {
    use std::net::IpAddr;
    use std::sync::Mutex;
    let (bob, eve) = (signer(51), signer(52));
    let (home, phone_node, tablet_node) = (signer(70), signer(71), signer(72));
    let mut s = Shared::new("fips", &[(&bob, Role::Viewer)]);
    let mut b = s.peer("bob");
    let laptop = on_node(&s.spaces, &signer(50), 60, Some(&home));
    let phone = on_node(&s.spaces, &bob, 61, Some(&phone_node));
    let tablet = on_node(&s.spaces, &bob, 62, Some(&tablet_node));
    let offline = on_node(&s.spaces, &bob, 63, None);
    // On the same machine as bob's phone, but no member's.
    let other = on_node(&s.spaces, &eve, 64, Some(&phone_node));
    fs::write(s.dir.root.join("new.md"), "over the mesh\n").unwrap();
    commit_signed(&s.spaces, &s.id, &mut s.dir, 15, &signer(50));

    let spaces = Arc::new(s.spaces);
    let (head, id) = (s.dir.head, s.id);
    let mut served = net::served(s.dir.store.clone(), move || head);
    served.reads = Some(spaces_read_rule(spaces.clone(), id, no_everyone()));
    let from = Arc::new(Mutex::new(IpAddr::from(fips::address(
        &phone_node.public_key(),
    ))));
    let (at, now) = (
        spaces_fips_keys(spaces.clone(), id, no_everyone()),
        from.clone(),
    );
    let server = Server::mutual(
        "127.0.0.1:0".parse().unwrap(),
        Box::new(move |_| at(*now.lock().unwrap())),
        Arc::new(kide_secret(&laptop)),
        served,
    )
    .unwrap();
    let addr = server.addr().to_string();
    let on = |node: &KeySigner| *from.lock().unwrap() = fips::address(&node.public_key()).into();
    let client = |k: &KeySigner| Mutual {
        scope: None,
        tcp: Tcp::default(),
        key: Arc::new(kide_secret(k)),
        server: laptop.public_key(),
    };
    let may = |k: &KeySigner| {
        let mut session = client(k).connect(&addr).unwrap();
        // The client's proof follows Hello, so only an answer tells.
        let root = session.hello(&Hash([0; 32]));
        root.is_ok_and(|r| session.get(&[r]).is_ok_and(|got| got[0].is_ok()))
    };

    // Everyone finds the others' machines from the device lists.
    let found = spaces.fips_devices(&id, &|_| false, &|_| true).unwrap();
    let want = [
        (&laptop, &home),
        (&phone, &phone_node),
        (&tablet, &tablet_node),
    ];
    let want = want.map(|(d, n)| (d.public_key(), n.public_key()));
    assert_eq!(found, BTreeMap::from(want));

    let mut review = spaces_review_pull(&b.0, id, b.1.store.clone(), None, false);
    let (ws, over) = (b.1.workspace(), client(&phone));
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &over,
        platform: &Platform::current(),
        review: Some(review.as_mut()),
    };
    pull(&mut b.1, with, &addr).unwrap();
    drop(review);
    assert_eq!(text(&b, "new.md").as_deref(), Some("over the mesh\n"));

    assert!(!may(&other), "another person on the phone's machine");
    assert!(!may(&tablet), "a member's device from another machine");
    assert!(!may(&bob), "a person key is no device");
    on(&tablet_node);
    assert!(may(&tablet));
    assert!(!may(&offline), "on no node");
    on(&signer(73));
    assert!(!may(&phone), "from an unknown machine");

    // Removed during a session: no more of the Space, and no new session.
    on(&phone_node);
    let mut open = client(&phone).connect(&addr).unwrap();
    let root = open.hello(&Hash([0; 32])).unwrap();
    let file = read_manifest(&*s.dir.store, &head).unwrap()[0].version;
    assert!(open.get(&[root]).unwrap()[0].is_ok()); // proves its key
    let mut late = client(&phone).connect(&addr).unwrap();
    late.hello(&Hash([0; 32])).unwrap();
    spaces.remove_device(phone.public_key(), 16, &bob).unwrap();
    assert!(late.get(&[root]).is_err(), "removed before its proof");
    assert!(open.get(&[file]).unwrap()[0].is_err());
    assert!(!may(&phone));
    on(&tablet_node);
    assert!(may(&tablet), "bob's other device stays");
    spaces
        .apply_rule(
            &id,
            17,
            RuleOp::MemberRemove {
                key: bob.public_key(),
            },
            &signer(50),
        )
        .unwrap();
    assert!(!may(&tablet));
}

/// mal, an admin, serves a false event and one that builds on it.
fn orphan(own: bool) {
    let (alice, mal) = (signer(50), signer(54));
    let s = Shared::new("orphan", &[(&mal, Role::Admin)]);
    let (mut m, mut b) = (s.peer("mal"), s.peer("bob"));
    let other =
        b.0.create_space(
            CreateSpace {
                owner: IdentityId::Key(alice.public_key()),
                parent: None,
                nonce: [9; 16],
                created_at: 1,
            },
            &alice,
        )
        .unwrap();
    let on = if own { s.id } else { other };
    let top: Vec<Hash> =
        m.0.evaluated(&s.id)
            .unwrap()
            .heads
            .iter()
            .copied()
            .collect();
    let sign = |p: Vec<Hash>, cx: Heads| {
        AccessEvent::sign_with(
            s.id,
            p,
            cx,
            Heads::new(),
            9,
            RuleOp::SetPublic { read_only: false },
            &mal,
        )
        .unwrap()
    };
    let x = sign(top, Heads::from([(on, vec![h(b"nothing")])]));
    let y = sign(vec![x.2], Heads::new());
    for e in [&x, &y] {
        fs::write(
            m.1.root
                .join(format!("{ACCESS_DIR}/{}.event", e.2.to_hex())),
            &e.1,
        )
        .unwrap();
    }
    scan_folder(&mut m.1);
    assert!(b.0.evaluated(&s.id).is_ok());
    s.pull(&m, &mut b);
    s.pull(&m, &mut b);
    let key = mal.public_key();
    b.0.apply_rule(&s.id, 20, RuleOp::MemberRemove { key }, &alice)
        .unwrap();
    let again = KideSpaces::new();
    again.load_folder(&b.1.root).unwrap();
    assert!(again.evaluated(&s.id).is_ok());
}

/// Neither is taken, and the Space goes on; also where the first cites a
/// state of the Space itself.
#[test]
fn nothing_stays_that_builds_on_a_refused_event() {
    orphan(false);
    orphan(true);
}

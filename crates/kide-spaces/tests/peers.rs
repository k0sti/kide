//! Gate C: independent-peer integration, convergence and negative tests using
//! real `kide::Folder`, `kide::transport::InProcess`, `kide::protocol::{Client, Responder}`,
//! `Admission`, `ReadRule`, `Pulling::review` and `kide::folder::rules::Rules`.

use kide::auth::Secret;
use kide::change::Rescan;
use kide::folder::Folder;
use kide::folder::net;
use kide::folder::pull::{Pulling, pull};
use kide::folder::scan::scan;
use kide::hash::{Hash, h};
use kide::load::read_manifest;
use kide::names::Platform;
use kide::protocol::{Client, Responder};
use kide::resolve::DecisionTable;
use kide::transport::InProcess;
use kide_spaces::format::{AccessEvent, CreateEvent};
use kide_spaces::{
    ACCESS_DIR, Actor, CREATE_PATH, CreateSpace, DeviceSyncNarrowing, EveryoneScope, IdentityId,
    KeySigner, KideSpaces, Level, Role, RuleOp, Signer, SigningMode, SpaceId, SpaceTransport,
    Spaces, Subject, SyncMode, SyncPolicy, SyncRule, compile_kide_rules, content_tree_hash,
    spaces_admission, spaces_read_rule, spaces_review_pull,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Scans `folder`, signs a K1 content-tree snapshot into `spaces` (which writes
/// `.kide-space/snapshots/<h>.sig`), and rescans so the snapshot file is in HEAD.
fn commit_signed(
    spaces: &KideSpaces,
    space: &SpaceId,
    folder: &mut Folder,
    at: u64,
    author: &KeySigner,
) -> Hash {
    let head = scan_folder(folder);
    let entries = read_manifest(&*folder.store, &head).unwrap();
    let tree = content_tree_hash(&entries);
    spaces.sign_snapshot(space, tree, at, author).unwrap();
    scan_folder(folder)
}

/// Pulls from `src` into `dst` through `SpaceTransport` and `spaces_review_pull`.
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
    let (transport, remote_slot) = SpaceTransport::new(net_inproc);
    let mut review = spaces_review_pull(
        dst_spaces,
        space_id,
        dst_folder.store.clone(),
        remote_slot,
        src_peer,
        src_in_everyone,
    );
    let ws = dst_folder.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &transport,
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
    spaces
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
            .sign_snapshot(&design, h(b"post-removal"), 16, &guest)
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
    assert_eq!(
        fs::read_to_string(bob_dir.root.join("offline.md")).unwrap(),
        "written while editor\n",
        "forwarded pre-revocation edit with Ed's original signature is accepted"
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

    // 5. Post-revocation edit citing H2 is rejected; rewinding access_heads from a post-H2 parent is rejected.
    let (_, bad_snap_h2, _) =
        kide_spaces::SnapshotRecord::sign(sid, vec![], vec![h2], h(b"after-removal"), 30, &ed)
            .unwrap();
    assert!(bob_spaces.ingest_snapshot(&bad_snap_h2).is_err());

    // Alice records a post-H2 snapshot S_post on Bob; Ed cannot descend from S_post while rewinding to H1.
    fs::write(bob_dir.root.join("post.md"), "post-revocation\n").unwrap();
    let (_, _, post_snap_id) = {
        let head = scan_folder(&mut bob_dir);
        let tree = content_tree_hash(&read_manifest(&*bob_dir.store, &head).unwrap());
        bob_spaces.sign_snapshot(&sid, tree, 31, &bob).unwrap()
    };
    let (_, rewind_snap, _) = kide_spaces::SnapshotRecord::sign(
        sid,
        vec![post_snap_id],
        vec![h1],
        h(b"rewound"),
        32,
        &ed,
    )
    .unwrap();
    assert!(
        bob_spaces.ingest_snapshot(&rewind_snap).is_err(),
        "cannot rewind access_heads behind parent snapshot"
    );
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
    a_spaces
        .apply_rule(
            &sid,
            21,
            RuleOp::SetEveryone {
                level: Level::Edit,
                app_caps: BTreeSet::new(),
            },
            &alice,
        )
        .unwrap();
    a_spaces
        .apply_rule(&sid, 22, RuleOp::SetPublic { read_only: true }, &alice)
        .unwrap();
    a_spaces
        .apply_rule(
            &sid,
            23,
            RuleOp::SetSigningMode(SigningMode::Anonymous),
            &alice,
        )
        .unwrap();
    a_spaces
        .apply_rule(
            &sid,
            24,
            RuleOp::MemberRemove {
                key: bob.public_key(),
            },
            &alice,
        )
        .unwrap();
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
    b_spaces
        .apply_rule(
            &sid,
            24,
            RuleOp::MemberRemove {
                key: alice.public_key(),
            },
            &bob,
        )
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
    let survivor = alice.public_key().min(bob.public_key());
    assert_eq!(
        ea.members.get(&survivor).map(|(r, _)| *r),
        Some(Role::Admin)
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
            .into_iter()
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

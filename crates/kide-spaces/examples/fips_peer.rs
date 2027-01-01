//! One peer of a Space over FIPS, for tests between real machines
//! (`docs/fips-mesh.md`). Its state is its folder; the keys come from names
//! and `KIDE_TEST_SEED`, so they are for synthetic data only.
//!
//! A device is written `person/device`. Commands:
//!
//! ```text
//! group DIR OWNER                     a new group Space
//! child DIR OWNER GROUP_DIR           a private Space in it
//! join DIR CREATE_HEX [TRUSTED_EVENT] a folder for an existing Space
//! add|remove DIR OWNER PERSON [ROLE]  membership
//! invite|dismiss DIR OWNER PERSON     an editing guest; invite prints the event
//! device DIR PERSON/DEVICE NODE_NPUB  a device on a FIPS node
//! undevice DIR PERSON/DEVICE          and its removal
//! commit DIR PERSON/DEVICE            signs the folder's changes
//! scan DIR                            records them unsigned
//! serve DIR PERSON/DEVICE ADDR        until killed
//! pull DIR PERSON/DEVICE SERVER_PERSON/DEVICE ADDR
//! ```

use kide::auth::{PeerKey, Secret};
use kide::change::Rescan;
use kide::folder::pull::{Pulling, pull};
use kide::folder::{Folder, net, scan::scan};
use kide::hash::{Hash, h};
use kide::load::read_manifest;
use kide::names::Platform;
use kide::resolve::DecisionTable;
use kide::transport::{Mutual, Server, Tcp};
use kide_spaces::npub::decode_npub;
use kide_spaces::{
    CREATE_PATH, CreateSpace, DeviceScope, DeviceSigner, IdentityId, KeySigner, KideSpaces, Level,
    Role, RuleOp, Signer, SpaceId, Spaces, Subject, devices, spaces_fips_keys, spaces_read_rule,
    spaces_review_pull,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type Out<T> = Result<T, Box<dyn Error>>;

fn main() -> Out<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["group", dir, owner] => create(dir, owner, None),
        ["child", dir, owner, group] => create(dir, owner, Some(group)),
        ["join", dir, hex] => join(dir, hex, None),
        ["join", dir, hex, trusted] => join(dir, hex, Some(trusted)),
        ["add", dir, by, who, role] => rule(dir, by, member(who, role)?),
        ["remove", dir, by, who] => rule(dir, by, RuleOp::MemberRemove { key: public(who)? }),
        ["invite", dir, by, who] => rule(dir, by, guest(who)?),
        ["dismiss", dir, by, who] => {
            let subject = Subject::Identity(IdentityId::Key(public(who)?));
            rule(dir, by, RuleOp::GuestRemove { subject })
        }
        ["device", dir, device, node] => add_device(dir, device, node),
        ["undevice", dir, name] => {
            let (person, device) = split(name)?;
            let mut p = Peer::open(dir)?;
            p.spaces
                .remove_device(public(name)?, now(), &key(person)?)?;
            println!("{device} removed");
            p.scan().map(drop)
        }
        ["commit", dir, device] => commit(dir, device),
        ["scan", dir] => Peer::open(dir)?.scan().map(drop),
        ["serve", dir, device, addr] => serve(dir, device, addr),
        ["pull", dir, device, server, addr] => pull_from(dir, device, server, addr),
        _ => Err("usage: see the top of fips_peer.rs".into()),
    }
}

fn now() -> u64 {
    // The clock is after 1970.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(name: &str) -> Out<KeySigner> {
    let seed = std::env::var("KIDE_TEST_SEED")?;
    Ok(KeySigner::from_bytes(
        &h(format!("{seed} {name}").as_bytes()).0,
    )?)
}

fn public(name: &str) -> Out<PeerKey> {
    Ok(key(name)?.public_key())
}

fn split(device: &str) -> Out<(&str, &str)> {
    Ok(device.split_once('/').ok_or("expected person/device")?)
}

fn device_signer(device: &str) -> Out<DeviceSigner> {
    let person = public(split(device)?.0)?;
    let key = key(device)?;
    Ok(DeviceSigner { key, person })
}

/// The files beside the folder: a group its Space is in, and an event taken
/// on trust because that group is not here.
fn beside(dir: &str, what: &str) -> PathBuf {
    PathBuf::from(format!("{dir}.{what}"))
}

struct Peer {
    spaces: Arc<KideSpaces>,
    id: SpaceId,
    folder: Folder,
}

impl Peer {
    fn open(dir: &str) -> Out<Peer> {
        let spaces = KideSpaces::new();
        if let Ok(group) = std::fs::read_to_string(beside(dir, "group")) {
            spaces.load_folder(Path::new(&group))?;
        }
        let id = spaces.load_folder(Path::new(dir))?;
        if let Ok(event) = std::fs::read_to_string(beside(dir, "trust")) {
            spaces.trust_access(&id, &[Hash::from_hex(&event)?], &[])?;
        }
        Ok(Peer {
            spaces: Arc::new(spaces),
            id,
            folder: Folder::open(Path::new(dir))?,
        })
    }

    fn scan(&mut self) -> Out<Hash> {
        let ws = self.folder.workspace();
        Ok(scan(&mut self.folder, &ws, &mut Rescan, &Platform::current())?.head)
    }
}

fn create(dir: &str, owner: &str, group: Option<&str>) -> Out<()> {
    let (spaces, by) = (KideSpaces::new(), key(owner)?);
    let nonce = h(dir.as_bytes()).0[..16].try_into()?;
    let id = match group {
        None => spaces.create_group(vec![by.public_key()], None, nonce, now(), &by)?,
        Some(group) => {
            let parent = spaces.load_folder(Path::new(group))?;
            let spec = CreateSpace {
                owner: IdentityId::Group(parent.0),
                parent: Some(parent),
                nonce,
                created_at: now(),
            };
            let id = spaces.create_space(spec, &by)?;
            spaces.apply_rule(&id, now(), RuleOp::SetAccessMode { explicit: true }, &by)?;
            std::fs::write(beside(dir, "group"), group)?;
            id
        }
    };
    std::fs::create_dir_all(dir)?;
    Folder::init(Path::new(dir))?;
    spaces.attach_folder(&id, Path::new(dir))?;
    let bytes = spaces.export_create(&id)?;
    println!(
        "{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    Ok(())
}

fn join(dir: &str, create: &str, trusted: Option<&str>) -> Out<()> {
    let hex = |i| u8::from_str_radix(&create[i..i + 2], 16);
    let bytes = (0..create.len()).step_by(2).map(hex);
    let path = Path::new(dir).join(CREATE_PATH);
    std::fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    std::fs::write(path, bytes.collect::<Result<Vec<u8>, _>>()?)?;
    Folder::init(Path::new(dir))?;
    if let Some(event) = trusted {
        std::fs::write(beside(dir, "trust"), event)?;
    }
    Ok(())
}

fn member(who: &str, role: &str) -> Out<RuleOp> {
    let role = match role {
        "editor" => Role::Editor,
        "viewer" => Role::Viewer,
        _ => return Err("editor or viewer".into()),
    };
    let (key, meta) = (public(who)?, BTreeMap::new());
    Ok(RuleOp::MemberAdd { key, role, meta })
}

fn guest(who: &str) -> Out<RuleOp> {
    Ok(RuleOp::GuestSet {
        subject: Subject::Identity(IdentityId::Key(public(who)?)),
        level: Level::Edit,
        app_caps: BTreeSet::new(),
    })
}

fn rule(dir: &str, by: &str, op: RuleOp) -> Out<()> {
    let mut p = Peer::open(dir)?;
    println!(
        "{}",
        p.spaces.apply_rule(&p.id, now(), op, &key(by)?)?.to_hex()
    );
    p.scan().map(drop)
}

fn add_device(dir: &str, name: &str, node: &str) -> Out<()> {
    let (signer, scope) = (device_signer(name)?, DeviceScope::Write);
    let node = Some(decode_npub(node)?);
    let accept = devices::accept(&signer.person, node, scope, &signer)?;
    let mut p = Peer::open(dir)?;
    let person = key(split(name)?.0)?;
    p.spaces
        .add_device(public(name)?, node, scope, accept, now(), &person)?;
    p.scan().map(drop)
}

fn commit(dir: &str, device: &str) -> Out<()> {
    let mut p = Peer::open(dir)?;
    let head = p.scan()?;
    let entries = read_manifest(&*p.folder.store, &head)?;
    p.spaces
        .sign_snapshot(&p.id, &entries, now(), &device_signer(device)?)?;
    p.scan().map(drop)
}

fn serve(dir: &str, device: &str, addr: &str) -> Out<()> {
    let p = Peer::open(dir)?;
    let head = p.folder.head;
    let mut served = net::served(p.folder.store.clone(), move || head);
    let no_one: kide_spaces::EveryoneScope = Arc::new(|_| false);
    served.reads = Some(spaces_read_rule(p.spaces.clone(), p.id, no_one.clone()));
    let at = spaces_fips_keys(p.spaces.clone(), p.id, no_one);
    let secret = Arc::new(Secret::from_bytes(&key(device)?.to_bytes())?);
    let server = Server::mutual(addr.parse()?, at, secret, served)?;
    println!("serving on {}", server.addr());
    loop {
        std::thread::park();
    }
}

fn pull_from(dir: &str, device: &str, server: &str, addr: &str) -> Out<()> {
    let mut p = Peer::open(dir)?;
    let transport = Mutual {
        scope: None,
        tcp: Tcp::default(),
        key: Arc::new(Secret::from_bytes(&key(device)?.to_bytes())?),
        server: public(server)?,
    };
    let from = Some(public(server)?);
    let store = p.folder.store.clone();
    let mut review = spaces_review_pull(&p.spaces, p.id, store, from, false);
    let ws = p.folder.workspace();
    let with = Pulling {
        ws: &ws,
        source: &mut Rescan,
        resolver: &DecisionTable,
        transport: &transport,
        platform: &Platform::current(),
        review: Some(review.as_mut()),
    };
    pull(&mut p.folder, with, addr)?;
    println!("held {}", p.spaces.approvals(&p.id)?.held.len());
    Ok(())
}

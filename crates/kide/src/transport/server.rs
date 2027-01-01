//! The TCP server (§4.2): accepts a connection only from a configured
//! device's address (and may ask it to prove a key of that address), or,
//! behind a gateway, from anyone and identifies each by the challenge; serves
//! each on its own thread until Bye.

use super::Served;
use super::driver::serve;
use super::live::PING;
use super::net_err;
use super::tcp::{TIMEOUT, closer, ends, prepare};
use crate::auth::{PeerKey, Secret};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::log;
use crate::protocol::{Admission, Responder};
use std::collections::HashMap;
use std::io::{BufWriter, ErrorKind, Read};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// The device a connection from `source` comes from, if any: only those are
/// served (§4.2), and the device's key is the peer read rights see.
pub fn device(source: IpAddr, devices: &[(PeerKey, IpAddr)]) -> Option<PeerKey> {
    let source = source.to_canonical();
    let found = devices.iter().find(|d| d.1.to_canonical() == source);
    found.map(|d| d.0)
}

/// How often the accept loop looks at the stop flag.
const POLL: Duration = Duration::from_millis(20);

/// The most connections from one address that have yet to prove a key: any
/// program there can open them (§4.2).
pub(super) const UNPROVEN: usize = 32;

struct Conn {
    stream: TcpStream,
    from: IpAddr,
    /// Whether it has proved its key, or need not.
    proven: Arc<AtomicBool>,
}

type Conns = Arc<Mutex<HashMap<u64, Conn>>>;

/// The keys that may connect from an address now; none refuses it.
pub type KeysAt = dyn Fn(IpAddr) -> Vec<PeerKey> + Send + Sync;

/// Whom a TCP server serves.
enum Trust {
    /// Connections from these addresses, each the device of its key.
    Devices(Vec<(PeerKey, IpAddr)>),
    /// Connections that prove a key allowed at their address, to which the
    /// server proves its own.
    Keys(Arc<KeysAt>, Arc<Secret>, Option<Hash>),
    /// Every connection, identified by the challenge alone.
    Challenge,
}

/// A running server; stopped when dropped.
pub struct Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Conns,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Listens on `listen` and serves `served` to connections from
    /// `devices`, each a key and its address.
    pub fn start(
        listen: SocketAddr,
        devices: Vec<(PeerKey, IpAddr)>,
        served: Served,
    ) -> Result<Server> {
        Server::listen(listen, Trust::Devices(devices), served)
    }

    /// Listens on `listen` for `Mutual` clients, where an address tells the
    /// machine but not the program behind it (FIPS, §4.2): each connection
    /// must prove one of the keys `at` allows at its source address, asked
    /// anew each time, and the server proves `key`. Sets `served`'s
    /// admission and proof. `at` runs on the connection's own thread, on
    /// connecting, once a key is proved and before sending each Object or
    /// Children frame. A withdrawn key ends the pull.
    pub fn mutual(
        listen: SocketAddr,
        at: Box<KeysAt>,
        key: Arc<Secret>,
        served: Served,
    ) -> Result<Server> {
        Server::listen(listen, Trust::Keys(Arc::from(at), key, None), served)
    }

    /// Like `mutual`, binding both device proofs to the same application
    /// context as the client's `Mutual::scope`. A reused port cannot silently
    /// connect two different folders.
    pub fn mutual_scoped(
        listen: SocketAddr,
        at: Box<KeysAt>,
        key: Arc<Secret>,
        served: Served,
        scope: Hash,
    ) -> Result<Server> {
        Server::listen(listen, Trust::Keys(Arc::from(at), key, Some(scope)), served)
    }

    /// Listens on `listen` and serves every connection, each identified by
    /// the challenge alone (`served.admission`, required; §4.2): an
    /// application's server behind a gateway, which relays sessions of the
    /// QUIC transport to it. Listen where only the gateway reaches (on
    /// loopback): the challenge proves the client's key, while TLS, which
    /// keeps a challenge from being relayed, ends at the gateway.
    pub fn challenged(listen: SocketAddr, served: Served) -> Result<Server> {
        if served.admission.is_none() {
            return Err(Error::Invalid(
                "a server that trusts the challenge alone needs an admission rule".into(),
            ));
        }
        Server::listen(listen, Trust::Challenge, served)
    }

    fn listen(listen: SocketAddr, trust: Trust, served: Served) -> Result<Server> {
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let conns = Conns::default();
        let (s, c) = (stop.clone(), conns.clone());
        let thread = thread::spawn(move || accept_loop(listener, &trust, &served, &s, &c));
        Ok(Server {
            addr,
            stop,
            conns,
            thread: Some(thread),
        })
    }

    /// The address listened on, with the port the system chose for port 0.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops listening and breaks every open session.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join(); // the listener is closed when the loop returns
        }
        for c in lock(&self.conns).values() {
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    /// Serves until the process ends.
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock(conns: &Conns) -> MutexGuard<'_, HashMap<u64, Conn>> {
    // A poisoned lock only means another thread panicked; the map is intact.
    conns.lock().unwrap_or_else(|e| e.into_inner())
}

fn accept_loop(
    listener: TcpListener,
    trust: &Trust,
    served: &Served,
    stop: &AtomicBool,
    conns: &Conns,
) {
    let mut n = 0;
    while !stop.load(Ordering::Relaxed) {
        let (stream, from) = match listener.accept() {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(POLL);
                continue;
            }
            Err(e) => {
                log!("accept: {e}");
                thread::sleep(POLL);
                continue;
            }
        };
        let ip = from.ip().to_canonical();
        let peer = match trust {
            Trust::Devices(devices) => match device(ip, devices) {
                None => {
                    log!("refused a connection from {from}");
                    continue;
                }
                known => known,
            },
            _ => None,
        };
        let proven = Arc::new(AtomicBool::new(
            served.admission.is_none() && peer.is_some(),
        ));
        let full = {
            let conns = lock(conns);
            let new = |c: &&Conn| c.from == ip && !c.proven.load(Ordering::Relaxed);
            let crowded =
                matches!(trust, Trust::Keys(..)) && conns.values().filter(new).count() >= UNPROVEN;
            crowded || conns.len() >= super::MAX_SESSIONS
        };
        if full {
            log!("refused a connection from {from}: too many sessions");
            continue;
        }
        let Ok(clone) = stream.try_clone() else {
            continue;
        };
        n += 1;
        let conn = Conn {
            stream: clone,
            from: ip,
            proven: proven.clone(),
        };
        lock(conns).insert(n, conn);
        let slot = Slot(conns.clone(), n);
        let mut served = served.clone();
        let keys = match trust {
            Trust::Keys(at, key, scope) => Some((at.clone(), key.clone(), *scope)),
            _ => None,
        };
        thread::spawn(move || {
            let _slot = slot;
            let keys =
                keys.map(|(at, key, scope)| prover(at, key, &stream, from, &mut served, scope));
            let done = match keys {
                Some(Ok(false)) => Err(Error::Invalid("no device's address".into())),
                Some(Err(e)) => Err(e),
                Some(Ok(true)) | None => handle(stream, served, peer, proven),
            };
            if let Err(e) = done {
                log!("session with {from}: {e}");
            }
        });
    }
}

/// A connection's place among the open ones, freed when its thread ends.
struct Slot(Conns, u64);

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

/// Has a connection prove a key that `at` allows at its address, and `served`
/// prove `key` to it; whether there is any such key.
fn prover(
    at: Arc<KeysAt>,
    key: Arc<Secret>,
    stream: &TcpStream,
    from: SocketAddr,
    served: &mut Served,
    scope: Option<Hash>,
) -> Result<bool> {
    let ip = from.ip().to_canonical();
    if at(ip).is_empty() {
        return Ok(false);
    }
    let name = ends(from, stream.local_addr().map_err(net_err)?, scope);
    served.proof = Some((key, name.clone()));
    served.admission = Some(Arc::new(Admission {
        names: vec![name],
        admits: Box::new(move |k| at(ip).contains(k)),
    }));
    Ok(true)
}

/// Reads from a connection that must prove its key by a deadline.
struct Until {
    stream: TcpStream,
    proven: Arc<AtomicBool>,
    end: Instant,
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = match self.proven.load(Ordering::Relaxed) {
            true => TIMEOUT,
            false => self.end.saturating_duration_since(Instant::now()),
        };
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// Serves one connection from `peer` (if the address tells): Hello, then
/// requests until Bye or the end. Sets `proven` once it is challenged and
/// admitted, for which it has `TIMEOUT` in all.
fn handle(
    stream: TcpStream,
    mut served: Served,
    peer: Option<PeerKey>,
    proven: Arc<AtomicBool>,
) -> Result<()> {
    prepare(&stream, TIMEOUT).map_err(net_err)?;
    if let Some(a) = served.admission.take() {
        let proven = proven.clone();
        served.admission = Some(Arc::new(Admission {
            names: a.names.clone(),
            admits: Box::new(move |k| {
                let ok = (a.admits)(k);
                proven.fetch_or(ok, Ordering::Relaxed);
                ok
            }),
        }));
    }
    let reader = Until {
        stream: stream.try_clone().map_err(net_err)?,
        proven,
        end: Instant::now() + TIMEOUT,
    };
    let close = closer(&stream)?;
    let live = served.live.clone();
    let r = Responder::new(served, super::nonce()?);
    let r = match peer {
        Some(peer) => r.with_peer(peer),
        None => r,
    };
    serve(reader, BufWriter::new(stream), r, live, close, PING)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{TransportFixture, live, transport};
    use crate::error::Error;
    use crate::format::FORMAT;
    use crate::hash::Hash;
    use crate::iface::Transport;
    use crate::protocol::PROTOCOL as VERSION;
    use crate::protocol::frame::{Decoder, Greeting, Msg, encode};
    use crate::protocol::sample_served;
    use crate::transport::{Mutual, Tcp};
    use std::io::Write;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn local() -> Vec<(PeerKey, IpAddr)> {
        vec![([1; 32], "127.0.0.1".parse().unwrap())]
    }

    fn plain(objects: &[Vec<u8>], root: Hash, protocol: u8) -> TransportFixture {
        let served = sample_served(objects, root, protocol);
        let server = Server::start(loopback(), local(), served).unwrap();
        let peer = server.addr().to_string();
        let server = Mutex::new(server);
        TransportFixture {
            transport: Box::new(Tcp::default()),
            peer,
            stop: Box::new(move || server.lock().unwrap().stop()),
        }
    }

    #[test]
    fn conformance_plain_on_loopback() {
        transport(&plain);
    }

    #[test]
    fn live_conformance_plain_on_loopback() {
        live(&plain);
    }

    fn secret(i: u8) -> Arc<Secret> {
        Arc::new(Secret::from_bytes(&[i; 32]).unwrap())
    }

    /// Key 1's server, which allows key 2 on 127.0.0.1 and key 3 elsewhere.
    fn proving(served: Served) -> Server {
        let at = |a: IpAddr| match a == "127.0.0.1".parse::<IpAddr>().unwrap() {
            true => vec![secret(2).public()],
            false => vec![secret(3).public()],
        };
        Server::mutual(loopback(), Box::new(at), secret(1), served).unwrap()
    }

    fn client(key: u8, server: u8) -> Mutual {
        Mutual {
            tcp: Tcp::default(),
            key: secret(key),
            server: secret(server).public(),
            scope: None,
        }
    }

    fn mutual(objects: &[Vec<u8>], root: Hash, protocol: u8) -> TransportFixture {
        let server = proving(sample_served(objects, root, protocol));
        let peer = server.addr().to_string();
        let server = Mutex::new(server);
        TransportFixture {
            transport: Box::new(client(2, 1)),
            peer,
            stop: Box::new(move || server.lock().unwrap().stop()),
        }
    }

    #[test]
    fn supplied_stream_binds_the_actual_tcp_endpoints() {
        let served = sample_served(&[], Hash([5; 32]), VERSION);
        let at = |_| vec![secret(2).public()];
        let scope = Hash([7; 32]);
        let server =
            Server::mutual_scoped(loopback(), Box::new(at), secret(1), served, scope).unwrap();
        let mut net = client(2, 1);
        net.scope = Some(scope);
        let hello = |swap| {
            let stream = TcpStream::connect(server.addr()).unwrap();
            prepare(&stream, TIMEOUT).unwrap();
            let local = stream.local_addr().unwrap();
            let remote = stream.peer_addr().unwrap();
            let (a, b) = if swap {
                (remote, local)
            } else {
                (local, remote)
            };
            net.on_stream(stream, a, b).unwrap().hello(&Hash::ZERO)
        };
        assert_eq!(hello(false).unwrap(), Hash([5; 32]));
        assert!(matches!(hello(true), Err(Error::Invalid(_))));
    }

    #[test]
    fn mutual_scope_rejects_another_folder_on_a_reused_port() {
        let served = sample_served(&[], Hash([5; 32]), VERSION);
        let at = |_| vec![secret(2).public()];
        let scope = Hash([7; 32]);
        let server =
            Server::mutual_scoped(loopback(), Box::new(at), secret(1), served, scope).unwrap();
        let hello = |scope| {
            let mut net = client(2, 1);
            net.scope = scope;
            net.connect(&server.addr().to_string())
                .unwrap()
                .hello(&Hash::ZERO)
        };
        assert_eq!(hello(Some(scope)).unwrap(), Hash([5; 32]));
        assert!(matches!(hello(Some(Hash::ZERO)), Err(Error::Invalid(_))));
        assert!(matches!(hello(None), Err(Error::Invalid(_))));
    }

    #[test]
    fn mutual_revocation_stops_an_established_pull() {
        let data = b"one".to_vec();
        let id = crate::hash::h(&data);
        let served = sample_served(&[data], id, VERSION);
        let allowed = Arc::new(AtomicBool::new(true));
        let grant = allowed.clone();
        let key = secret(2).public();
        let at = move |_| {
            if grant.load(Ordering::SeqCst) {
                vec![key]
            } else {
                Vec::new()
            }
        };
        let scope = Hash([7; 32]);
        let server =
            Server::mutual_scoped(loopback(), Box::new(at), secret(1), served, scope).unwrap();
        let mut net = client(2, 1);
        net.scope = Some(scope);
        let mut session = net.connect(&server.addr().to_string()).unwrap();
        assert_eq!(session.hello(&Hash::ZERO).unwrap(), id);
        assert!(session.get(&[id]).unwrap()[0].is_ok());
        allowed.store(false, Ordering::SeqCst);
        let next = session.get(&[id]).and_then(|mut replies| replies.remove(0));
        assert!(matches!(next, Err(Error::Unavailable(_))), "{next:?}");
    }

    #[test]
    fn conformance_mutual_on_loopback() {
        transport(&mutual);
    }

    #[test]
    fn live_conformance_mutual_on_loopback() {
        live(&mutual);
    }

    /// Programs of one machine share its address, so the address alone
    /// proves nothing, either way.
    #[test]
    fn another_program_at_a_devices_address_is_neither_served_nor_believed() {
        let server = proving(sample_served(&[b"x".to_vec()], Hash([5; 32]), VERSION));
        let peer = server.addr().to_string();
        let x = crate::hash::h(b"x");
        let get = |t: &dyn Transport| {
            let mut s = t.connect(&peer)?;
            assert_eq!(s.hello(&Hash::ZERO)?, Hash([5; 32]));
            s.get(&[x])?.remove(0)
        };
        assert_eq!(get(&client(2, 1)).unwrap(), b"x");
        let r = get(&client(3, 1));
        assert!(matches!(r, Err(Error::Unavailable(_))), "elsewhere: {r:?}");
        let r = get(&client(2, 4));
        assert!(matches!(r, Err(Error::Invalid(_))), "an impostor: {r:?}");
        let r = get(&Tcp::default());
        assert!(matches!(r, Err(Error::Invalid(_))), "no key: {r:?}");

        let none = Server::mutual(
            loopback(),
            Box::new(|_| Vec::new()),
            secret(1),
            sample_served(&[], Hash::ZERO, VERSION),
        );
        let peer = none.as_ref().unwrap().addr().to_string();
        let r = client(2, 1)
            .connect(&peer)
            .and_then(|mut s| s.hello(&Hash::ZERO));
        assert!(matches!(r, Err(Error::Unavailable(_))), "address: {r:?}");
    }

    #[cfg(feature = "fips")]
    #[test]
    fn the_accept_rule() {
        use crate::transport::fips;
        let [a, b] = [1u8, 2].map(|i| crate::hash::h(&[i]).0);
        let devices = vec![(a, fips::address(&a).into())];
        assert_eq!(device(fips::address(&a).into(), &devices), Some(a));
        assert_eq!(device(fips::address(&b).into(), &devices), None);
        assert_eq!(device("::1".parse().unwrap(), &devices), None, "loopback");
        let v4: IpAddr = "192.168.1.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.168.1.9".parse().unwrap();
        assert_eq!(device(mapped, &[(a, v4)]), Some(a), "IPv4-mapped");
        assert_eq!(device(v4, &[(a, mapped)]), Some(a));
        assert_eq!(device(v4, &[]), None);
    }

    #[test]
    fn a_connection_from_an_unconfigured_source_is_refused() {
        let other = vec![([1; 32], "127.0.0.2".parse().unwrap())];
        let server = Server::start(loopback(), other, sample_served(&[], Hash::ZERO, VERSION));
        let server = server.unwrap();
        let mut s = Tcp::default().connect(&server.addr().to_string()).unwrap();
        let r = s.hello(&Hash::ZERO);
        assert!(matches!(r, Err(Error::Unavailable(_))), "{r:?}");
    }

    fn put(c: &mut TcpStream, m: &Msg) {
        c.write_all(&encode(m).unwrap()).unwrap();
    }

    fn take(c: &mut TcpStream) -> std::io::Result<Msg> {
        let (mut d, mut b) = (Decoder::default(), [0]);
        loop {
            c.read_exact(&mut b)?;
            d.push(&b);
            if let Some(m) = d.next_msg().unwrap() {
                return Ok(m);
            }
        }
    }

    fn hello(challenge: u8) -> Msg {
        Msg::Hello(Greeting::new(Hash::ZERO, FORMAT, [challenge; 32]))
    }

    /// Kide is down; a program there takes its port, accepts a client and
    /// frees the port; Kide starts; the program relays the client's challenge
    /// to it, and the proof back.
    #[test]
    fn a_proof_does_not_serve_on_another_connection() {
        let l = TcpListener::bind(loopback()).unwrap();
        let addr = l.local_addr().unwrap();
        let relay = thread::spawn(move || {
            let (mut victim, _) = l.accept().unwrap();
            let theirs = take(&mut victim).unwrap();
            drop(l);
            let keys = Box::new(|_| vec![secret(2).public()]);
            let served = sample_served(&[], Hash([5; 32]), VERSION);
            let _real = Server::mutual(addr, keys, secret(1), served).unwrap();
            let mut s = TcpStream::connect(addr).unwrap();
            put(&mut s, &theirs);
            for _ in 0..2 {
                put(&mut victim, &take(&mut s).unwrap());
            }
        });
        let mut s = client(2, 1).connect(&addr.to_string()).unwrap();
        let r = s.hello(&Hash::ZERO);
        assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
        relay.join().unwrap();
    }

    #[test]
    fn a_server_without_proof_learns_and_says_nothing_that_counts() {
        let l = TcpListener::bind(loopback()).unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let t = thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let got = take(&mut c).unwrap();
            let new = Greeting {
                low: 99,
                high: 99,
                ..Greeting::new(Hash::ZERO, FORMAT, [0; 32])
            };
            put(&mut c, &Msg::Hello(new));
            let (key, sig) = (secret(1).public(), [0; 64]);
            put(&mut c, &Msg::Auth { key, sig });
            let Msg::Hello(got) = got else {
                panic!("{got:?}")
            };
            got.root
        });
        let r = client(2, 1).connect(&addr).unwrap().hello(&Hash([7; 32]));
        assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
        assert_eq!(t.join().unwrap(), Hash::ZERO);
    }

    #[test]
    fn a_key_revoked_before_its_proof_is_refused() {
        let ok = Arc::new(AtomicBool::new(true));
        let now = ok.clone();
        let at = move |_| match now.load(Ordering::SeqCst) {
            true => vec![secret(2).public()],
            false => vec![],
        };
        let served = sample_served(&[b"x".to_vec()], Hash::ZERO, VERSION);
        let s = Server::mutual(loopback(), Box::new(at), secret(1), served).unwrap();
        let mut c = TcpStream::connect(s.addr()).unwrap();
        put(&mut c, &hello(0));
        let Msg::Hello(g) = take(&mut c).unwrap() else {
            panic!()
        };
        ok.store(false, Ordering::SeqCst);
        let name = ends(c.local_addr().unwrap(), s.addr(), None);
        let (key, sig) = (
            secret(2).public(),
            secret(2).answer(&name, &g.challenge).unwrap(),
        );
        put(&mut c, &Msg::Auth { key, sig });
        put(&mut c, &Msg::Get(vec![crate::hash::h(b"x")]));
        assert!(take(&mut c).is_err());
    }

    /// Any program at a device's address can connect: it keeps out only
    /// others there, and only until it must have proved a key.
    #[test]
    fn unproven_connections_leave_room() {
        let keys = Box::new(|_| vec![secret(2).public()]);
        let served = sample_served(&[], Hash([5; 32]), VERSION);
        let s = Server::mutual("[::]:0".parse().unwrap(), keys, secret(1), served).unwrap();
        let to = |host: &str| format!("{host}:{}", s.addr().port());
        let mut held: Vec<TcpStream> = (0..UNPROVEN + 1)
            .map(|_| {
                let mut c = TcpStream::connect(to("[::1]")).unwrap();
                put(&mut c, &hello(0));
                c
            })
            .collect();
        assert!(take(held.last_mut().unwrap()).is_err());
        assert!(take(&mut held[0]).is_ok());
        let mut c = client(2, 1).connect(&to("127.0.0.1")).unwrap();
        assert_eq!(c.hello(&Hash::ZERO).unwrap(), Hash([5; 32]));
        // Those with a key do not count.
        let more: Vec<_> = (0..UNPROVEN + 1)
            .map(|_| {
                let mut c = client(2, 1).connect(&to("127.0.0.1")).unwrap();
                c.hello(&Hash::ZERO).unwrap();
                c.get(&[Hash::ZERO]).unwrap();
                c
            })
            .collect();
        assert_eq!(more.len(), UNPROVEN + 1);
    }

    #[test]
    fn trickled_bytes_do_not_put_off_the_deadline() {
        let l = TcpListener::bind(loopback()).unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (stream, _) = l.accept().unwrap();
        let start = Instant::now();
        let proven = Arc::new(AtomicBool::new(false));
        let mut r = Until {
            stream,
            proven: proven.clone(),
            end: start + Duration::from_millis(200),
        };
        let t = thread::spawn(move || {
            while start.elapsed() < Duration::from_millis(500) && c.write_all(&[1]).is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
            c
        });
        let mut b = [0];
        while r.read(&mut b).is_ok() {}
        let took = start.elapsed();
        assert!((200..450).contains(&took.as_millis()), "{took:?}");
        proven.store(true, Ordering::Relaxed);
        assert!(r.read(&mut b).is_ok());
        t.join().unwrap();
    }

    #[test]
    fn a_rule_that_panics_ends_only_its_connection() {
        let first = AtomicBool::new(true);
        let at = move |_| {
            assert!(!first.swap(false, Ordering::SeqCst), "panics once");
            vec![secret(2).public()]
        };
        let served = sample_served(&[], Hash::ZERO, VERSION);
        let s = Server::mutual(loopback(), Box::new(at), secret(1), served).unwrap();
        let mut c = TcpStream::connect(s.addr()).unwrap();
        assert!(take(&mut c).is_err());
        let mut c = client(2, 1).connect(&s.addr().to_string()).unwrap();
        c.hello(&Hash::ZERO).unwrap();
        assert!(lock(&s.conns).len() <= 1, "its slot is free");
    }
}

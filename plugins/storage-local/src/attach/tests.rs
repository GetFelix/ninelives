#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustix::fs::fstat;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg,
    sendmsg, socket_with,
};

use super::wire::{Entry, LayoutError, MAX_LIST, MAX_STAND, Open, Reason, Reply, Request};
use super::{Service, listen};
use crate::{Action, Key, Step, Store, VolumeId};

const MIB: u64 = 1 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-storage-local-attach-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(s: &str) -> VolumeId {
    VolumeId::new(s).unwrap()
}

fn open(vm: &str, volume: &str, epoch: u64) -> Request {
    Request::Open(Open {
        vm: id(vm),
        volume: id(volume),
        epoch,
        version: 7,
        read_only: false,
        direct: false,
    })
}

/// A store under `dir/store` with `volumes` (id, owner), 1 MiB each.
fn store(dir: &TempDir, volumes: &[(&str, &str)]) -> Store {
    let root = dir.0.join("store");
    fs::create_dir(&root).unwrap();
    let mut store = Store::open(&root, 256 * MIB).unwrap();
    for (n, (volume, owner)) in volumes.iter().enumerate() {
        store
            .step(&Step {
                volume: id(volume),
                epoch: 1,
                key: Key::new(&[u8::try_from(n).unwrap()]).unwrap(),
                action: Action::Create {
                    length: MIB,
                    owner: id(owner),
                },
            })
            .unwrap();
    }
    store
}

/// The test's own uid: the owner of a directory it made.
fn my_uid(dir: &TempDir) -> u32 {
    fs::metadata(&dir.0).unwrap().uid()
}

struct Client(OwnedFd);

impl Client {
    fn connect(dir: &TempDir) -> Self {
        let fd = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        connect(&fd, &SocketAddrUnix::new(dir.0.join("attach")).unwrap()).unwrap();
        Self(fd)
    }

    fn send(&self, bytes: &[u8], fd: Option<&OwnedFd>) {
        let fds: Vec<_> = fd.map(|f| f.as_fd()).into_iter().collect();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        }
        sendmsg(
            &self.0,
            &[io::IoSlice::new(bytes)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
    }

    /// The next reply and the file it carries, or None at the end.
    fn recv(&self) -> Option<(Reply, Option<OwnedFd>)> {
        let mut buf = [0u8; 4096];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = recvmsg(
            &self.0,
            &mut [io::IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
        .unwrap();
        if msg.bytes == 0 {
            return None;
        }
        let mut file = None;
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = m {
                for fd in fds {
                    assert!(file.replace(fd).is_none(), "one file per reply");
                }
            }
        }
        Some((Reply::decode(&buf[..msg.bytes]).unwrap(), file))
    }
}

/// A service on `dir/attach` for `uid`, and a client connected to it.
fn serve(dir: &TempDir, uid: u32) -> (Service, Client) {
    let service = Service::new(listen(&dir.0.join("attach")).unwrap(), uid);
    let client = Client::connect(dir);
    (service, client)
}

fn turn(service: &mut Service, store: &mut Store) {
    service.turn(store, Some(Duration::from_secs(5))).unwrap();
}

/// Sends `request` and answers it.
fn ask(
    service: &mut Service,
    store: &mut Store,
    client: &Client,
    request: &Request,
) -> (Reply, Option<OwnedFd>) {
    client.send(&request.encode(), None);
    turn(service, store);
    client.recv().unwrap()
}

fn part(volumes: usize) -> crate::Part {
    let long = |c: &str| id(&c.repeat(64));
    crate::Part {
        vm: long("v"),
        epoch: u64::MAX,
        owner: long("o"),
        copy: long("c"),
        ends: 7,
        volumes: vec![(long("f"), long("t")); volumes],
    }
}

#[test]
fn messages_round_trip() {
    let requests = [
        open("web-1", "web-1-root", u64::MAX),
        Request::Open(Open {
            vm: id("a"),
            volume: id(&"v".repeat(64)),
            epoch: 0,
            version: 3,
            read_only: true,
            direct: true,
        }),
        Request::Close {
            vm: id("web-1"),
            epoch: 9,
        },
        Request::List { after: None },
        Request::List {
            after: Some(id("web-1-root")),
        },
        Request::OpenImage {
            vm: id("web-1"),
            image: nl_vm_images::ImageId::from_digest([7; 32]),
            namespace: id("acme"),
        },
        Request::Ready(part(1)),
        Request::Clone(part(crate::MAX_CLONES)),
        Request::Low,
        Request::Snapshot(snaps(1)),
        Request::Snapshot(snaps(crate::MAX_CLONES)),
    ];
    for r in requests {
        assert_eq!(Request::decode(&r.encode()), Ok(r));
    }
    let entry = |n: u64| Entry {
        vm: id("web-1"),
        volume: id(&format!("web-1-{n}")),
        epoch: n,
        version: n + 1,
    };
    let replies = [
        Reply::Opened { length: 4096 },
        Reply::Closed,
        Reply::Attached {
            entries: vec![],
            more: false,
        },
        Reply::Attached {
            entries: (0..16).map(entry).collect(),
            more: true,
        },
        Reply::Done,
        Reply::Stand(vec![]),
        Reply::Stand((0..MAX_STAND).map(|n| id(&format!("{n:0>64}"))).collect()),
    ]
    .into_iter()
    .chain(
        [
            Reason::NoVolume,
            Reason::Owner,
            Reason::Fenced,
            Reason::InUse,
            Reason::NotReady,
            Reason::Layout,
            Reason::Failed,
            Reason::NoImage,
            Reason::ImageNamespace,
            Reason::Exists,
            Reason::Pieces,
            Reason::Room,
            Reason::NoClones,
            Reason::OfTry,
            Reason::Unwatched,
        ]
        .map(Reply::Refused),
    );
    for r in replies {
        let bytes = r.encode();
        assert!(bytes.len() <= super::wire::MAX_MESSAGE);
        assert_eq!(Reply::decode(&bytes), Ok(r));
    }
}

#[test]
fn layouts_are_fixed() {
    // open: type, "vm" as length and bytes, "d" the same, epoch, version,
    // read-only, direct.
    let bytes = Request::Open(Open {
        vm: id("vm"),
        volume: id("d"),
        epoch: 0x0102,
        version: 3,
        read_only: true,
        direct: false,
    })
    .encode();
    let mut want = vec![1, 2, b'v', b'm', 1, b'd'];
    want.extend_from_slice(&[2, 1, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[1, 0]);
    assert_eq!(bytes, want);
    assert_eq!(Reply::Refused(Reason::Fenced).encode(), [4, 2]);
    assert_eq!(Reply::Closed.encode(), [5]);
    assert_eq!(Request::List { after: None }.encode(), [6]);
    assert_eq!(
        Reply::Opened { length: 1 << 20 }.encode(),
        [3, 0, 0, 0x10, 0, 0, 0, 0, 0]
    );
    // A list with more than fits sends the first 16 and says there are more.
    let entries: Vec<Entry> = (0..17)
        .map(|n| Entry {
            vm: id("a"),
            volume: id(&format!("b{n}")),
            epoch: 1,
            version: 1,
        })
        .collect();
    let Ok(Reply::Attached { entries, more }) = Reply::decode(
        &Reply::Attached {
            entries,
            more: false,
        }
        .encode(),
    ) else {
        panic!("not an attached reply");
    };
    assert_eq!((entries.len(), more), (MAX_LIST, true));
}

#[test]
fn bad_messages_are_layout_errors() {
    let good = open("web-1", "web-1-root", 1).encode();
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![9],
        good[..good.len() - 1].to_vec(),
        [good.as_slice(), &[0]].concat(),
        {
            let mut b = good.clone();
            *b.last_mut().unwrap() = 2; // direct is 0 or 1
            b
        },
        vec![2, 2, b'V', b'M', 0, 0, 0, 0, 0, 0, 0, 0], // not a valid id
        vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0],             // an empty id
        vec![6, 65],                                    // a length past the bytes
    ];
    for b in &bad {
        assert!(Request::decode(b).is_err(), "{b:?}");
    }
    for b in [vec![4, 15], vec![7, 17], vec![7, 0], vec![5, 0], vec![3, 0]] {
        assert!(Reply::decode(&b).is_err(), "{b:?}");
    }
    assert_eq!(
        Request::decode(&[15]),
        Err(LayoutError("unknown request type"))
    );
    // An image id is 32 bytes.
    assert_eq!(
        Request::decode(&[8, 1, b'a', 0, 0]),
        Err(LayoutError("short message"))
    );
}

#[test]
fn open_list_and_close() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[("web-1-root", "web-1"), ("web-1-vars", "web-1")]);
    let (mut service, client) = serve(&dir, my_uid(&dir));
    turn(&mut service, &mut store);
    assert_eq!(service.connections(), 1);

    let (reply, file) = ask(
        &mut service,
        &mut store,
        &client,
        &open("web-1", "web-1-root", 4),
    );
    assert_eq!(reply, Reply::Opened { length: MIB });
    let file = file.unwrap();
    assert_eq!(fstat(&file).unwrap().st_size, 1 << 20);

    let (reply, _) = ask(
        &mut service,
        &mut store,
        &client,
        &Request::List { after: None },
    );
    assert_eq!(
        reply,
        Reply::Attached {
            entries: vec![Entry {
                vm: id("web-1"),
                volume: id("web-1-root"),
                epoch: 4,
                version: 7,
            }],
            more: false,
        }
    );

    // While the file is open, a second writer and a close wait for it (L6).
    let (reply, file2) = ask(
        &mut service,
        &mut store,
        &client,
        &open("web-1", "web-1-root", 4),
    );
    assert_eq!(
        (reply, file2.is_none()),
        (Reply::Refused(Reason::InUse), true)
    );
    let close = Request::Close {
        vm: id("web-1"),
        epoch: 4,
    };
    assert_eq!(
        ask(&mut service, &mut store, &client, &close).0,
        Reply::Refused(Reason::InUse)
    );

    drop(file);
    assert_eq!(
        ask(&mut service, &mut store, &client, &close).0,
        Reply::Closed
    );
    assert_eq!(
        ask(
            &mut service,
            &mut store,
            &client,
            &Request::List { after: None }
        )
        .0,
        Reply::Attached {
            entries: vec![],
            more: false
        }
    );
}

#[test]
fn refusals() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[("web-1-root", "web-1"), ("db-1-root", "db-1")]);
    let (mut service, client) = serve(&dir, my_uid(&dir));
    turn(&mut service, &mut store);
    let mut refused = |request: Request| {
        let (reply, file) = ask(&mut service, &mut store, &client, &request);
        assert!(file.is_none());
        reply
    };
    assert_eq!(
        refused(open("web-1", "nope", 1)),
        Reply::Refused(Reason::NoVolume)
    );
    // L2: another VM's volume.
    assert_eq!(
        refused(open("web-1", "db-1-root", 1)),
        Reply::Refused(Reason::Owner)
    );
    // L3: once a newer holder has closed the VM here (it moved), an older
    // one is fenced, for an open and a close.
    assert_eq!(
        refused(Request::Close {
            vm: id("web-1"),
            epoch: 5,
        }),
        Reply::Closed
    );
    assert_eq!(
        refused(open("web-1", "web-1-root", 4)),
        Reply::Refused(Reason::Fenced)
    );
    assert_eq!(
        refused(Request::Close {
            vm: id("web-1"),
            epoch: 4,
        }),
        Reply::Refused(Reason::Fenced)
    );
}

#[test]
fn a_bad_request_is_refused_and_the_connection_stays() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[("web-1-root", "web-1")]);
    let (mut service, client) = serve(&dir, my_uid(&dir));
    turn(&mut service, &mut store);

    client.send(&[1, 2, 3], None);
    turn(&mut service, &mut store);
    assert_eq!(client.recv().unwrap().0, Reply::Refused(Reason::Layout));

    // A request that carries a descriptor is refused, whatever it asks.
    let stray = fs::File::open(&dir.0).unwrap();
    client.send(
        &open("web-1", "web-1-root", 1).encode(),
        Some(&stray.into()),
    );
    turn(&mut service, &mut store);
    let (reply, file) = client.recv().unwrap();
    assert_eq!(
        (reply, file.is_none()),
        (Reply::Refused(Reason::Layout), true)
    );

    // A datagram longer than any message.
    client.send(&[6; 5000], None);
    turn(&mut service, &mut store);
    assert_eq!(client.recv().unwrap().0, Reply::Refused(Reason::Layout));

    assert_eq!(service.connections(), 1);
    let (reply, file) = ask(
        &mut service,
        &mut store,
        &client,
        &open("web-1", "web-1-root", 1),
    );
    assert_eq!(
        (reply, file.is_some()),
        (Reply::Opened { length: MIB }, true)
    );
}

#[test]
fn another_uid_is_dropped_before_it_can_ask() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[("web-1-root", "web-1")]);
    let (mut service, client) = serve(&dir, my_uid(&dir).wrapping_add(1));
    turn(&mut service, &mut store);
    assert_eq!(service.connections(), 0);
    assert!(client.recv().is_none(), "the connection is closed");
}

/// The driver runs as another user, and a connection needs write on the
/// socket, which the usual umask takes from everyone but its owner.
#[test]
fn another_user_may_connect() {
    let dir = TempDir::new();
    let path = dir.0.join("attach");
    let _listener = listen(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o666);
}

#[test]
fn a_closed_connection_is_let_go() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[]);
    let (mut service, client) = serve(&dir, my_uid(&dir));
    turn(&mut service, &mut store);
    assert_eq!(service.connections(), 1);
    drop(client);
    turn(&mut service, &mut store);
    assert_eq!(service.connections(), 0);
}

#[test]
fn the_list_comes_in_pages() {
    let dir = TempDir::new();
    let volumes: Vec<(String, String)> = (0..20)
        .map(|n| (format!("vm{n:02}-root"), format!("vm{n:02}")))
        .collect();
    let refs: Vec<(&str, &str)> = volumes
        .iter()
        .map(|(v, o)| (v.as_str(), o.as_str()))
        .collect();
    let mut store = store(&dir, &refs);
    // Attached and closed again by the driver's own hand: the files are
    // dropped, only the records say they are attached.
    for (v, o) in &refs {
        drop(store.attach(&id(v), &id(o), 2, 3, true, false).unwrap());
    }
    let (mut service, client) = serve(&dir, my_uid(&dir));
    turn(&mut service, &mut store);
    let Reply::Attached { entries, more } = ask(
        &mut service,
        &mut store,
        &client,
        &Request::List { after: None },
    )
    .0
    else {
        panic!("not a list");
    };
    assert_eq!((entries.len(), more), (16, true));
    assert_eq!(entries[0].volume, id("vm00-root"));
    let after = entries.last().unwrap().volume.clone();
    let Reply::Attached { entries, more } = ask(
        &mut service,
        &mut store,
        &client,
        &Request::List { after: Some(after) },
    )
    .0
    else {
        panic!("not a list");
    };
    assert_eq!((entries.len(), more), (4, false));
    assert_eq!(entries[0].volume, id("vm16-root"));
}

#[test]
fn wait_says_when_a_request_is_waiting_without_the_store() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[("web-1", "web-1-root")]);
    let uid = my_uid(&dir);
    let (mut service, client) = serve(&dir, uid);
    // The connection is waiting to be accepted.
    assert!(service.wait(Some(Duration::from_secs(5))).unwrap());
    service.turn(&mut store, Some(Duration::ZERO)).unwrap();
    assert!(!service.wait(Some(Duration::from_millis(10))).unwrap());
    client.send(&Request::List { after: None }.encode(), None);
    assert!(service.wait(Some(Duration::from_secs(5))).unwrap());
    service.turn(&mut store, Some(Duration::ZERO)).unwrap();
    assert!(client.recv().is_some());
}

/// A running VM's snapshots of `n` volumes.
fn snaps(n: usize) -> crate::Snaps {
    crate::Snaps {
        vm: id("web-1"),
        epoch: 4,
        volumes: (0..n)
            .map(|i| (id(&format!("web-1-{i}")), id(&format!("web-1-{i}-s"))))
            .collect(),
    }
}

#[test]
fn a_running_vms_snapshots_name_one_volume_at_least_and_not_too_many() {
    for n in [0, crate::MAX_CLONES + 1] {
        assert!(Request::decode(&Request::Snapshot(snaps(n)).encode()).is_err());
    }
    assert!(Request::Snapshot(snaps(crate::MAX_CLONES)).encode().len() <= super::wire::MAX_MESSAGE);
    // A volume's id cut short.
    let whole = Request::Snapshot(snaps(1)).encode();
    assert!(Request::decode(&whole[..whole.len() - 1]).is_err());
}

#[test]
fn a_part_of_a_copy_has_one_volume_at_least_and_not_too_many() {
    for n in [0, crate::MAX_CLONES + 1] {
        assert!(Request::decode(&Request::Ready(part(n)).encode()).is_err());
    }
    assert!(Request::Clone(part(crate::MAX_CLONES)).encode().len() <= super::wire::MAX_MESSAGE);
}

#[test]
fn missing_open_image_notifies_on_missing_image() {
    let dir = TempDir::new();
    let mut store = store(&dir, &[]);
    let uid = my_uid(&dir);
    let (mut service, client) = serve(&dir, uid);
    let image = nl_vm_images::ImageId::from_digest([0x42; 32]);
    let namespace = id("system");
    let req = Request::OpenImage {
        vm: id("openbao-vault"),
        image,
        namespace: namespace.clone(),
    };
    let mut missed = Vec::new();
    let mut record = |img: &nl_vm_images::ImageId, ns: &VolumeId| {
        missed.push((*img, ns.clone()));
    };
    // Accept the client connection first, then serve the OpenImage request.
    service
        .turn_with(&mut store, Some(Duration::from_secs(1)), &mut record)
        .unwrap();
    client.send(&req.encode(), None);
    service
        .turn_with(&mut store, Some(Duration::from_secs(1)), &mut record)
        .unwrap();
    let (reply, fd) = client.recv().expect("reply");
    assert!(fd.is_none());
    assert_eq!(reply, Reply::Refused(Reason::NoImage));
    assert_eq!(missed, vec![(image, namespace)]);
}

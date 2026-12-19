use super::wire;
use super::{ResolveError, Resolver, ResolverConfig};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Barrier;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

const FLAG_RESPONSE: u16 = 0x8180; // QR=1, RD=1, RA=1
const QTYPE_CNAME: u16 = 5;
const QTYPE_SOA: u16 = 6;

#[derive(Debug, Clone)]
struct TestQuery {
    id: u16,
    name: String,
    qtype: u16,
    rd: bool,
    via_tcp: bool,
}

enum Reply {
    None,
    Now(Vec<u8>),
    After(Duration, Vec<u8>),
    Many(Vec<Vec<u8>>),
}

type Handler = Arc<dyn Fn(&TestQuery) -> Reply + Send + Sync>;

struct TestServer {
    addr: SocketAddr,
    queries: Arc<StdMutex<Vec<TestQuery>>>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

impl TestServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&TestQuery) -> Reply + Send + Sync + 'static,
    {
        let handler: Handler = Arc::new(handler);
        let (udp, tcp, addr) = loop {
            let udp = UdpSocket::bind(("127.0.0.1", 0))
                .await
                .expect("bind test UDP socket");
            let addr = udp.local_addr().expect("test UDP address");
            if let Ok(tcp) = TcpListener::bind(addr).await {
                break (udp, tcp, addr);
            }
        };
        let udp = Arc::new(udp);
        let queries = Arc::new(StdMutex::new(Vec::new()));

        let udp_task = {
            let udp = Arc::clone(&udp);
            let handler = Arc::clone(&handler);
            let queries = Arc::clone(&queries);
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                loop {
                    let Ok((len, peer)) = udp.recv_from(&mut buffer).await else {
                        break;
                    };
                    let Some(query) = parse_test_query(&buffer[..len], false) else {
                        continue;
                    };
                    queries.lock().expect("queries lock").push(query.clone());
                    let reply = handler(&query);
                    let socket = Arc::clone(&udp);
                    tokio::spawn(async move {
                        deliver_udp(&socket, peer, reply).await;
                    });
                }
            })
        };

        let tcp_task = {
            let handler = Arc::clone(&handler);
            let queries = Arc::clone(&queries);
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = tcp.accept().await else {
                        break;
                    };
                    let handler = Arc::clone(&handler);
                    let queries = Arc::clone(&queries);
                    tokio::spawn(async move {
                        let mut length_bytes = [0u8; 2];
                        if stream.read_exact(&mut length_bytes).await.is_err() {
                            return;
                        }
                        let len = usize::from(u16::from_be_bytes(length_bytes));
                        let mut bytes = vec![0u8; len];
                        if stream.read_exact(&mut bytes).await.is_err() {
                            return;
                        }
                        let Some(query) = parse_test_query(&bytes, true) else {
                            return;
                        };
                        queries.lock().expect("queries lock").push(query.clone());
                        let Some((delay, reply)) = tcp_reply(handler(&query)) else {
                            return;
                        };
                        if !delay.is_zero() {
                            sleep(delay).await;
                        }
                        let Ok(reply_len) = u16::try_from(reply.len()) else {
                            return;
                        };
                        let _ = stream.write_all(&reply_len.to_be_bytes()).await;
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.flush().await;
                    });
                }
            })
        };

        Self {
            addr,
            queries,
            udp_task,
            tcp_task,
        }
    }

    fn queries(&self) -> Vec<TestQuery> {
        self.queries.lock().expect("queries lock").clone()
    }
}

async fn deliver_udp(socket: &UdpSocket, peer: SocketAddr, reply: Reply) {
    match reply {
        Reply::None => {}
        Reply::Now(bytes) => {
            let _ = socket.send_to(&bytes, peer).await;
        }
        Reply::After(delay, bytes) => {
            sleep(delay).await;
            let _ = socket.send_to(&bytes, peer).await;
        }
        Reply::Many(packets) => {
            for packet in packets {
                if socket.send_to(&packet, peer).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn tcp_reply(reply: Reply) -> Option<(Duration, Vec<u8>)> {
    match reply {
        Reply::None => None,
        Reply::Now(bytes) => Some((Duration::ZERO, bytes)),
        Reply::After(delay, bytes) => Some((delay, bytes)),
        Reply::Many(mut packets) => {
            if packets.is_empty() {
                None
            } else {
                Some((Duration::ZERO, packets.remove(0)))
            }
        }
    }
}

fn parse_test_query(packet: &[u8], via_tcp: bool) -> Option<TestQuery> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let (name, next) = wire::decode_name(packet, 12).ok()?;
    let qtype_bytes = packet.get(next..next + 2)?;
    let qtype = u16::from_be_bytes([qtype_bytes[0], qtype_bytes[1]]);
    Some(TestQuery {
        id,
        name,
        qtype,
        rd: flags & 0x0100 != 0,
        via_tcp,
    })
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if !name.is_empty() {
        for label in name.split('.') {
            assert!(!label.is_empty(), "test name has an empty label");
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
    }
    bytes.push(0);
    bytes
}

fn packet_prefix(
    query: &TestQuery,
    flags: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(128);
    packet.extend_from_slice(&query.id.to_be_bytes());
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&ancount.to_be_bytes());
    packet.extend_from_slice(&nscount.to_be_bytes());
    packet.extend_from_slice(&arcount.to_be_bytes());
    packet.extend_from_slice(&wire_name(&query.name));
    packet.extend_from_slice(&query.qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

fn response(query: &TestQuery, rcode: u8, answers: &[Vec<u8>], authorities: &[Vec<u8>]) -> Vec<u8> {
    let flags = FLAG_RESPONSE | u16::from(rcode);
    let mut packet = packet_prefix(
        query,
        flags,
        u16::try_from(answers.len()).expect("test answer count"),
        u16::try_from(authorities.len()).expect("test authority count"),
        0,
    );
    for answer in answers {
        packet.extend_from_slice(answer);
    }
    for authority in authorities {
        packet.extend_from_slice(authority);
    }
    packet
}

fn truncated_response(query: &TestQuery) -> Vec<u8> {
    packet_prefix(query, FLAG_RESPONSE | 0x0200, 0, 0, 0)
}

fn ptr_name(offset: usize) -> Vec<u8> {
    let offset = u16::try_from(offset).expect("test pointer offset");
    assert!(offset < 0x4000, "test pointer offset fits in 14 bits");
    (0xc000 | offset).to_be_bytes().to_vec()
}

fn record_raw(owner: Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut bytes = owner;
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("test RDATA length")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(rdata);
    bytes
}

fn record(owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    record_raw(wire_name(owner), rtype, ttl, rdata)
}

fn a_record(owner: &str, address: &str, ttl: u32) -> Vec<u8> {
    let ip: Ipv4Addr = address.parse().expect("valid test IPv4 address");
    record(owner, wire::QTYPE_A, ttl, &ip.octets())
}

fn aaaa_record(owner: &str, address: &str, ttl: u32) -> Vec<u8> {
    let ip: Ipv6Addr = address.parse().expect("valid test IPv6 address");
    record(owner, wire::QTYPE_AAAA, ttl, &ip.octets())
}

fn cname_record(owner: &str, target: &str, ttl: u32) -> Vec<u8> {
    record(owner, QTYPE_CNAME, ttl, &wire_name(target))
}

fn cname_record_with_owner_pointer(offset: usize, target: &str, ttl: u32) -> Vec<u8> {
    record_raw(ptr_name(offset), QTYPE_CNAME, ttl, &wire_name(target))
}

fn soa_record(owner: &str, ttl: u32, minimum: u32) -> Vec<u8> {
    let mut rdata = wire_name(&format!("ns.{owner}"));
    rdata.extend_from_slice(&wire_name(&format!("hostmaster.{owner}")));
    for value in [1u32, 600, 60, 86_400, minimum] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    record(owner, QTYPE_SOA, ttl, &rdata)
}

fn ip(address: &str) -> IpAddr {
    address.parse().expect("valid test IP address")
}

fn v4_config(addr: SocketAddr, timeout: Duration) -> ResolverConfig {
    let mut config = ResolverConfig::new(vec![addr], timeout);
    config.ipv6 = false;
    config
}

fn cname_chain_response(query: &TestQuery, hops: usize) -> Vec<u8> {
    let mut answers = Vec::with_capacity(hops + 1);
    for hop in 0..hops {
        let owner = if hop == 0 {
            query.name.clone()
        } else {
            format!("hop{hop}.test")
        };
        let target = format!("hop{}.test", hop + 1);
        answers.push(cname_record(&owner, &target, 30));
    }
    answers.push(a_record(&format!("hop{hops}.test"), "203.0.113.88", 30));
    response(query, 0, &answers, &[])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_false_queries_only_a_with_rd_and_normalized_name() {
    let server = TestServer::start(|query| {
        assert!(query.rd);
        assert_eq!(query.qtype, wire::QTYPE_A);
        Reply::Now(response(
            query,
            0,
            &[a_record("example.test", "192.0.2.10", 30)],
            &[],
        ))
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    assert_eq!(
        resolver.resolve("EXAMPLE.Test.").await.unwrap(),
        vec![ip("192.0.2.10")]
    );
    let queries = server.queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].name, "example.test");
    assert_eq!(queries[0].qtype, wire::QTYPE_A);
    assert!(queries[0].rd);
    assert!(!queries[0].via_tcp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv4_false_queries_only_aaaa() {
    let server = TestServer::start(|query| {
        assert_eq!(query.qtype, wire::QTYPE_AAAA);
        Reply::Now(response(
            query,
            0,
            &[aaaa_record(&query.name, "2001:db8::10", 30)],
            &[],
        ))
    })
    .await;
    let mut config = ResolverConfig::new(vec![server.addr], Duration::from_secs(1));
    config.ipv4 = false;
    let resolver = Resolver::new(config);

    assert_eq!(
        resolver.resolve("v6only.test").await.unwrap(),
        vec![ip("2001:db8::10")]
    );
    let queries = server.queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].qtype, wire::QTYPE_AAAA);

    let mut disabled = ResolverConfig::new(vec![server.addr], Duration::from_secs(1));
    disabled.ipv4 = false;
    disabled.ipv6 = false;
    let resolver = Resolver::new(disabled);
    assert_eq!(
        resolver.resolve("nothing.test").await,
        Err(ResolveError::NoData)
    );
    assert_eq!(server.queries().len(), 1, "no query for disabled families");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_ascii_names_are_rejected_before_network_io() {
    let server = TestServer::start(|_query| Reply::None).await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_millis(100)));
    let invalid = vec![
        String::new(),
        ".".to_owned(),
        "a..b.test".to_owned(),
        "-bad.test".to_owned(),
        "bad-.test".to_owned(),
        "bad name.test".to_owned(),
        "bücher.test".to_owned(),
        "a/b.test".to_owned(),
        format!("{}.test", "a".repeat(64)),
        format!(
            "{}.{}.{}.{}.test",
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63)
        ),
    ];

    for name in &invalid {
        let error = resolver.resolve(name).await.unwrap_err();
        assert!(
            matches!(error, ResolveError::InvalidName(_)),
            "name {name:?} produced {error:?}"
        );
    }
    assert!(server.queries().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ascii_name_length_boundaries_and_underscore_labels_are_handled() {
    let max_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61)
    );
    assert_eq!(max_name.len(), 253);
    assert_eq!(
        wire::normalize_name(&format!("{max_name}.")).unwrap(),
        max_name
    );

    let wire_too_long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(62)
    );
    assert!(wire::normalize_name(&wire_too_long).is_err());
    assert_eq!(
        wire::normalize_name("_Service._TCP.Example.").unwrap(),
        "_service._tcp.example"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_nameservers_is_a_typed_error() {
    let resolver = Resolver::new(ResolverConfig::new(Vec::new(), Duration::from_millis(100)));
    assert!(matches!(
        resolver.resolve("example.test").await,
        Err(ResolveError::NoNameservers)
    ));
    assert_eq!(resolver.cache_len().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolves_a_and_aaaa_stably_deduplicated_and_caches_both() {
    let server = TestServer::start(|query| match query.qtype {
        wire::QTYPE_A => Reply::Now(response(
            query,
            0,
            &[
                a_record(&query.name, "192.0.2.20", 30),
                a_record(&query.name, "192.0.2.10", 30),
                a_record(&query.name, "192.0.2.10", 30),
            ],
            &[],
        )),
        wire::QTYPE_AAAA => Reply::Now(response(
            query,
            0,
            &[
                aaaa_record(&query.name, "2001:db8::2", 30),
                aaaa_record(&query.name, "2001:db8::1", 30),
            ],
            &[],
        )),
        _ => Reply::None,
    })
    .await;
    let resolver = Resolver::new(ResolverConfig::new(
        vec![server.addr],
        Duration::from_secs(1),
    ));
    let expected = vec![
        ip("192.0.2.10"),
        ip("192.0.2.20"),
        ip("2001:db8::1"),
        ip("2001:db8::2"),
    ];

    assert_eq!(resolver.resolve("dual.test").await.unwrap(), expected);
    assert_eq!(resolver.resolve("dual.test").await.unwrap(), expected);

    let queries = server.queries();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().any(|q| q.qtype == wire::QTYPE_A));
    assert!(queries.iter().any(|q| q.qtype == wire::QTYPE_AAAA));
    assert_eq!(resolver.cache_len().await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_aaaa_data_does_not_hide_a_answers() {
    let server = TestServer::start(|query| match query.qtype {
        wire::QTYPE_A => Reply::Now(response(
            query,
            0,
            &[a_record(&query.name, "192.0.2.21", 30)],
            &[],
        )),
        wire::QTYPE_AAAA => Reply::Now(response(query, 0, &[], &[soa_record(&query.name, 60, 60)])),
        _ => Reply::None,
    })
    .await;
    let resolver = Resolver::new(ResolverConfig::new(
        vec![server.addr],
        Duration::from_secs(1),
    ));

    assert_eq!(
        resolver.resolve("v4only.test").await.unwrap(),
        vec![ip("192.0.2.21")]
    );
    assert_eq!(
        resolver.resolve("v4only.test").await.unwrap(),
        vec![ip("192.0.2.21")]
    );
    let queries = server.queries();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().any(|q| q.qtype == wire::QTYPE_AAAA));
    assert_eq!(resolver.cache_len().await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ttl_expiry_uses_minimum_ttl_and_requeries_for_a_new_address() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let answers = if call == 0 {
                vec![
                    a_record(&query.name, "192.0.2.1", 1),
                    a_record(&query.name, "192.0.2.2", 30),
                ]
            } else {
                vec![a_record(&query.name, "192.0.2.3", 30)]
            };
            Reply::Now(response(query, 0, &answers, &[]))
        }
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(2)));

    let first = resolver.resolve("ttl.test").await.unwrap();
    assert_eq!(first, vec![ip("192.0.2.1"), ip("192.0.2.2")]);
    assert_eq!(resolver.resolve("ttl.test").await.unwrap(), first);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        resolver.resolve("ttl.test").await.unwrap(),
        vec![ip("192.0.2.3")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_override_extends_a_zero_ttl_entry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let address = if call == 0 {
                "192.0.2.11"
            } else {
                "192.0.2.12"
            };
            Reply::Now(response(
                query,
                0,
                &[a_record(&query.name, address, 0)],
                &[],
            ))
        }
    })
    .await;
    let mut config = v4_config(server.addr, Duration::from_secs(1));
    config.valid = Some(Duration::from_millis(300));
    let resolver = Resolver::new(config);

    assert_eq!(
        resolver.resolve("valid.test").await.unwrap(),
        vec![ip("192.0.2.11")]
    );
    assert_eq!(
        resolver.resolve("valid.test").await.unwrap(),
        vec![ip("192.0.2.11")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(350)).await;
    assert_eq!(
        resolver.resolve("valid.test").await.unwrap(),
        vec![ip("192.0.2.12")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_override_shortens_a_long_positive_ttl() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let address = if call == 0 {
                "192.0.2.21"
            } else {
                "192.0.2.22"
            };
            Reply::Now(response(
                query,
                0,
                &[a_record(&query.name, address, 3600)],
                &[],
            ))
        }
    })
    .await;
    let mut config = v4_config(server.addr, Duration::from_secs(1));
    config.valid = Some(Duration::from_millis(300));
    let resolver = Resolver::new(config);

    assert_eq!(
        resolver.resolve("short.test").await.unwrap(),
        vec![ip("192.0.2.21")]
    );
    assert_eq!(
        resolver.resolve("short.test").await.unwrap(),
        vec![ip("192.0.2.21")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(350)).await;
    assert_eq!(
        resolver.resolve("short.test").await.unwrap(),
        vec![ip("192.0.2.22")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_valid_and_zero_capacity_disable_caching() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let address = if call.is_multiple_of(2) {
                "192.0.2.31"
            } else {
                "192.0.2.32"
            };
            Reply::Now(response(
                query,
                0,
                &[a_record(&query.name, address, 30)],
                &[],
            ))
        }
    })
    .await;

    let mut zero_valid = v4_config(server.addr, Duration::from_secs(1));
    zero_valid.valid = Some(Duration::ZERO);
    let resolver = Resolver::new(zero_valid);
    let first = resolver.resolve("uncached.test").await.unwrap();
    let second = resolver.resolve("uncached.test").await.unwrap();
    assert_ne!(first, second);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_len().await, 0);

    let mut zero_capacity = v4_config(server.addr, Duration::from_secs(1));
    zero_capacity.cache_capacity = 0;
    let resolver = Resolver::new(zero_capacity);
    let third = resolver.resolve("uncached.test").await.unwrap();
    let fourth = resolver.resolve("uncached.test").await.unwrap();
    assert_ne!(third, fourth);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(resolver.cache_len().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negative_cache_honors_soa_ttl_and_minimum_and_expires() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            calls.fetch_add(1, Ordering::SeqCst);
            match query.name.as_str() {
                "nodata.test" => {
                    Reply::Now(response(query, 0, &[], &[soa_record("nodata.test", 30, 1)]))
                }
                "nxdomain.test" => Reply::Now(response(
                    query,
                    3,
                    &[],
                    &[soa_record("nxdomain.test", 1, 30)],
                )),
                _ => Reply::None,
            }
        }
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    assert!(matches!(
        resolver.resolve("nodata.test").await,
        Err(ResolveError::NoData)
    ));
    assert!(matches!(
        resolver.resolve("nodata.test").await,
        Err(ResolveError::NoData)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    assert!(matches!(
        resolver.resolve("nxdomain.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert!(matches!(
        resolver.resolve("nxdomain.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.cache_len().await, 2);

    sleep(Duration::from_millis(1150)).await;
    assert!(matches!(
        resolver.resolve("nodata.test").await,
        Err(ResolveError::NoData)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(matches!(
        resolver.resolve("nxdomain.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negative_answers_without_soa_use_the_default_and_are_cached() {
    let server = TestServer::start(|query| match query.name.as_str() {
        "nx.test" => Reply::Now(response(query, 3, &[], &[])),
        "nodata.test" => Reply::Now(response(query, 0, &[], &[])),
        _ => Reply::None,
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    for _ in 0..2 {
        assert!(matches!(
            resolver.resolve("nx.test").await,
            Err(ResolveError::NxDomain)
        ));
        assert!(matches!(
            resolver.resolve("nodata.test").await,
            Err(ResolveError::NoData)
        ));
    }
    assert_eq!(server.queries().len(), 2);
    assert_eq!(resolver.cache_len().await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_override_also_controls_negative_cache_lifetime() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            calls.fetch_add(1, Ordering::SeqCst);
            Reply::Now(response(
                query,
                3,
                &[],
                &[soa_record(&query.name, 3600, 3600)],
            ))
        }
    })
    .await;
    let mut config = v4_config(server.addr, Duration::from_secs(1));
    config.valid = Some(Duration::from_millis(300));
    let resolver = Resolver::new(config);

    assert!(matches!(
        resolver.resolve("negative.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert!(matches!(
        resolver.resolve("negative.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(350)).await;
    assert!(matches!(
        resolver.resolve("negative.test").await,
        Err(ResolveError::NxDomain)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servfail_fails_over_and_all_servfail_is_reported() {
    let bad = TestServer::start(|query| Reply::Now(response(query, 2, &[], &[]))).await;
    let good = TestServer::start(|query| {
        Reply::Now(response(
            query,
            0,
            &[a_record(&query.name, "192.0.2.44", 30)],
            &[],
        ))
    })
    .await;
    let mut config = ResolverConfig::new(vec![bad.addr, good.addr], Duration::from_secs(1));
    config.ipv6 = false;
    let resolver = Resolver::new(config);

    assert_eq!(
        resolver.resolve("failover.test").await.unwrap(),
        vec![ip("192.0.2.44")]
    );
    assert_eq!(bad.queries().len(), 1);
    assert_eq!(good.queries().len(), 1);

    let failing = Resolver::new(v4_config(bad.addr, Duration::from_secs(1)));
    assert_eq!(
        failing.resolve("failover.test").await,
        Err(ResolveError::ServFail)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nameservers_are_used_round_robin() {
    let first = TestServer::start(|query| {
        Reply::Now(response(
            query,
            0,
            &[a_record(&query.name, "192.0.2.51", 30)],
            &[],
        ))
    })
    .await;
    let second = TestServer::start(|query| {
        Reply::Now(response(
            query,
            0,
            &[a_record(&query.name, "192.0.2.52", 30)],
            &[],
        ))
    })
    .await;
    let mut config = ResolverConfig::new(vec![first.addr, second.addr], Duration::from_secs(1));
    config.ipv6 = false;
    let resolver = Resolver::new(config);

    assert_eq!(
        resolver.resolve("round-robin.test").await.unwrap(),
        vec![ip("192.0.2.51")]
    );
    resolver.clear().await;
    assert_eq!(
        resolver.resolve("round-robin.test").await.unwrap(),
        vec![ip("192.0.2.52")]
    );
    resolver.clear().await;
    assert_eq!(
        resolver.resolve("round-robin.test").await.unwrap(),
        vec![ip("192.0.2.51")]
    );
    assert_eq!(first.queries().len(), 2);
    assert_eq!(second.queries().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_nameserver_times_out_without_blocking_other_tasks() {
    let server = TestServer::start(|query| {
        Reply::After(
            Duration::from_millis(300),
            response(query, 0, &[a_record(&query.name, "192.0.2.60", 30)], &[]),
        )
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_millis(90)));
    let started = Instant::now();
    let slow = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.resolve("slow.test").await })
    };
    let ticker = tokio::spawn(async {
        sleep(Duration::from_millis(10)).await;
        7u8
    });
    let ticked = timeout(Duration::from_millis(70), ticker)
        .await
        .expect("runtime stayed responsive")
        .expect("ticker task");
    assert_eq!(ticked, 7);

    let result = timeout(Duration::from_secs(1), slow)
        .await
        .expect("resolve must honor its timeout")
        .expect("resolve task");
    assert!(
        matches!(result, Err(ResolveError::Timeout)),
        "unexpected {result:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(resolver.cache_len().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_udp_reply_retries_same_server_over_tcp() {
    let server = TestServer::start(|query| {
        if query.via_tcp {
            Reply::Now(response(
                query,
                0,
                &[a_record(&query.name, "198.51.100.9", 30)],
                &[],
            ))
        } else {
            Reply::Now(truncated_response(query))
        }
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    assert_eq!(
        resolver.resolve("tcp.test").await.unwrap(),
        vec![ip("198.51.100.9")]
    );
    let queries = server.queries();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().any(|q| q.via_tcp));
    assert!(queries.iter().any(|q| !q.via_tcp));
    assert!(queries
        .iter()
        .all(|q| q.qtype == wire::QTYPE_A && q.name == "tcp.test"));
    assert_eq!(resolver.cache_len().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_matching_reply_is_a_format_error() {
    let server = TestServer::start(|query| {
        let mut bytes = response(query, 0, &[a_record(&query.name, "192.0.2.70", 30)], &[]);
        bytes.truncate(16);
        Reply::Now(bytes)
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_millis(500)));

    assert!(matches!(
        resolver.resolve("malformed.test").await,
        Err(ResolveError::Format(_))
    ));
    assert_eq!(server.queries().len(), 1);
    assert_eq!(resolver.cache_len().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_and_mismatched_udp_packets_are_ignored_until_a_valid_reply() {
    let server = TestServer::start(|query| {
        let mut wrong_id = response(query, 0, &[a_record(&query.name, "192.0.2.71", 30)], &[]);
        wrong_id[0] ^= 0xff;
        let valid = response(query, 0, &[a_record(&query.name, "192.0.2.72", 30)], &[]);
        Reply::Many(vec![vec![0, 1, 2, 3], wrong_id, valid])
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_millis(500)));

    assert_eq!(
        resolver.resolve("junk.test").await.unwrap(),
        vec![ip("192.0.2.72")]
    );
    assert_eq!(server.queries().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compression_pointer_loop_is_rejected_as_a_format_error() {
    let server = TestServer::start(|query| {
        let mut packet = packet_prefix(query, FLAG_RESPONSE, 1, 0, 0);
        let answer_offset = packet.len();
        packet.extend_from_slice(&ptr_name(answer_offset));
        packet.extend_from_slice(&wire::QTYPE_A.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&30u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[192, 0, 2, 1]);
        Reply::Now(packet)
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_millis(500)));

    assert!(matches!(
        resolver.resolve("pointer-loop.test").await,
        Err(ResolveError::Format(_))
    ));
    assert_eq!(server.queries().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compressed_cname_chain_inside_one_response_uses_minimum_chain_ttl() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = TestServer::start({
        let calls = Arc::clone(&calls);
        move |query| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let address = if call == 0 {
                "203.0.113.50"
            } else {
                "203.0.113.60"
            };
            let mut packet = packet_prefix(query, FLAG_RESPONSE, 3, 0, 0);
            packet.extend_from_slice(&cname_record_with_owner_pointer(12, "mid.test", 1));
            packet.extend_from_slice(&cname_record("mid.test", "final.test", 30));
            packet.extend_from_slice(&a_record("final.test", address, 30));
            Reply::Now(packet)
        }
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(2)));

    assert_eq!(
        resolver.resolve("alias.test").await.unwrap(),
        vec![ip("203.0.113.50")]
    );
    assert_eq!(
        resolver.resolve("alias.test").await.unwrap(),
        vec![ip("203.0.113.50")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        resolver.resolve("alias.test").await.unwrap(),
        vec![ip("203.0.113.60")]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cname_without_an_address_is_followed_by_a_second_query_and_cached_under_the_alias() {
    let server = TestServer::start(|query| match query.name.as_str() {
        "alias.test" => Reply::Now(response(
            query,
            0,
            &[cname_record("alias.test", "target.test", 30)],
            &[],
        )),
        "target.test" => Reply::Now(response(
            query,
            0,
            &[a_record("target.test", "203.0.113.7", 30)],
            &[],
        )),
        _ => Reply::None,
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    assert_eq!(
        resolver.resolve("alias.test").await.unwrap(),
        vec![ip("203.0.113.7")]
    );
    let names: Vec<_> = server
        .queries()
        .into_iter()
        .map(|query| query.name)
        .collect();
    assert_eq!(names, vec!["alias.test", "target.test"]);

    assert_eq!(
        resolver.resolve("alias.test").await.unwrap(),
        vec![ip("203.0.113.7")]
    );
    assert_eq!(server.queries().len(), 2);
    assert_eq!(resolver.cache_len().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cname_chain_allows_eight_hops_and_rejects_the_ninth_and_loops() {
    let server = TestServer::start(|query| match query.name.as_str() {
        "ok.test" => Reply::Now(cname_chain_response(query, 8)),
        "too-long.test" => Reply::Now(cname_chain_response(query, 9)),
        "loop.test" => Reply::Now(response(
            query,
            0,
            &[
                cname_record("loop.test", "loop2.test", 30),
                cname_record("loop2.test", "loop.test", 30),
            ],
            &[],
        )),
        _ => Reply::None,
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));

    assert_eq!(
        resolver.resolve("ok.test").await.unwrap(),
        vec![ip("203.0.113.88")]
    );
    assert!(matches!(
        resolver.resolve("too-long.test").await,
        Err(ResolveError::CnameLimit(8))
    ));
    assert!(matches!(
        resolver.resolve("loop.test").await,
        Err(ResolveError::CnameLimit(8))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_queries_are_coalesced_single_flight() {
    let server = TestServer::start(|query| {
        Reply::After(
            Duration::from_millis(200),
            response(query, 0, &[a_record(&query.name, "198.51.100.77", 30)], &[]),
        )
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(2)));
    let barrier = Arc::new(Barrier::new(17));
    let mut tasks = Vec::with_capacity(16);
    for _ in 0..16 {
        let resolver = resolver.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            resolver.resolve("stampede.test").await
        }));
    }
    barrier.wait().await;

    for task in tasks {
        let result = timeout(Duration::from_secs(2), task)
            .await
            .expect("single-flight waiter timed out")
            .expect("single-flight task panicked");
        assert_eq!(result.unwrap(), vec![ip("198.51.100.77")]);
    }
    assert_eq!(server.queries().len(), 1);
    assert_eq!(resolver.cache_len().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_is_bounded_lru_and_hits_refresh_recency() {
    let server = TestServer::start(|query| {
        Reply::Now(response(
            query,
            0,
            &[a_record(&query.name, "192.0.2.90", 30)],
            &[],
        ))
    })
    .await;
    let mut config = v4_config(server.addr, Duration::from_secs(1));
    config.cache_capacity = 2;
    let resolver = Resolver::new(config);

    resolver.resolve("a.test").await.unwrap();
    assert_eq!(server.queries().len(), 1);
    resolver.resolve("b.test").await.unwrap();
    assert_eq!(server.queries().len(), 2);

    resolver.resolve("a.test").await.unwrap();
    assert_eq!(server.queries().len(), 2);
    assert_eq!(resolver.cache_len().await, 2);

    resolver.resolve("c.test").await.unwrap();
    assert_eq!(server.queries().len(), 3);
    assert_eq!(resolver.cache_len().await, 2);

    resolver.resolve("a.test").await.unwrap();
    assert_eq!(server.queries().len(), 3);
    resolver.resolve("b.test").await.unwrap();
    assert_eq!(server.queries().len(), 4);
    assert_eq!(resolver.cache_len().await, 2);
    let names: Vec<_> = server
        .queries()
        .into_iter()
        .map(|query| query.name)
        .collect();
    assert_eq!(names, vec!["a.test", "b.test", "c.test", "b.test"]);
}

fn ptr_record(owner: &str, target: &str, ttl: u32) -> Vec<u8> {
    record(owner, wire::QTYPE_PTR, ttl, &wire_name(target))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_ptr_ipv4_queries_in_addr_arpa_and_strips_name() {
    let server = TestServer::start(|query| {
        assert_eq!(query.name, "9.113.0.203.in-addr.arpa");
        assert_eq!(query.qtype, wire::QTYPE_PTR);
        Reply::Now(response(
            query,
            0,
            &[ptr_record(&query.name, "client.example", 30)],
            &[],
        ))
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));
    let names = resolver
        .resolve_ptr(ip("203.0.113.9"))
        .await
        .expect("PTR answer");
    assert_eq!(names.first().map(String::as_str), Some("client.example"));
    assert!(!names[0].ends_with('.'));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_ptr_nodata_and_nxdomain_are_errors() {
    let server = TestServer::start(|query| {
        if query.name.ends_with("9.113.0.203.in-addr.arpa") {
            Reply::Now(response(query, 0, &[], &[]))
        } else {
            Reply::Now(response(query, 3, &[], &[]))
        }
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));
    assert!(matches!(
        resolver.resolve_ptr(ip("203.0.113.9")).await,
        Err(ResolveError::NoData)
    ));
    assert!(matches!(
        resolver.resolve_ptr(ip("203.0.113.8")).await,
        Err(ResolveError::NxDomain)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_ptr_ipv6_uses_ip6_arpa_nibbles() {
    let server = TestServer::start(|query| {
        assert!(query.name.ends_with(".ip6.arpa"), "{}", query.name);
        assert!(
            query.name.contains("1.0.0.0"),
            "nibble labels missing: {}",
            query.name
        );
        assert_eq!(query.qtype, wire::QTYPE_PTR);
        Reply::Now(response(
            query,
            0,
            &[ptr_record(&query.name, "localhost", 30)],
            &[],
        ))
    })
    .await;
    let resolver = Resolver::new(ResolverConfig::new(
        vec![server.addr],
        Duration::from_secs(1),
    ));
    let names = resolver
        .resolve_ptr(IpAddr::V6(Ipv6Addr::LOCALHOST))
        .await
        .expect("PTR answer");
    assert_eq!(names, vec!["localhost".to_string()]);
}

fn srv_rdata(priority: u16, weight: u16, port: u16, target: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    rdata.extend_from_slice(&weight.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    rdata.extend_from_slice(&wire_name(target));
    rdata
}

fn srv_record(
    owner: &str,
    ttl: u32,
    priority: u16,
    weight: u16,
    port: u16,
    target: &str,
) -> Vec<u8> {
    record(
        owner,
        wire::QTYPE_SRV,
        ttl,
        &srv_rdata(priority, weight, port, target),
    )
}

#[test]
fn srv_query_name_follows_nginx_service_rules() {
    assert_eq!(
        super::srv_query_name("http", "backend.example.com"),
        "_http._tcp.backend.example.com"
    );
    assert_eq!(
        super::srv_query_name("_http._tcp", "backend.example.com"),
        "_http._tcp.backend.example.com"
    );
    assert_eq!(
        super::srv_query_name("server1.backend", "example.com"),
        "server1.backend.example.com"
    );
}

#[test]
fn parse_srv_rdata_and_reject_truncated_record() {
    let query = TestQuery {
        id: 0x1234,
        name: "_http._tcp.backend.test".to_owned(),
        qtype: wire::QTYPE_SRV,
        rd: true,
        via_tcp: false,
    };
    let packet = response(
        &query,
        0,
        &[srv_record(
            "_http._tcp.backend.test",
            30,
            10,
            5,
            8080,
            "one.backend.test",
        )],
        &[],
    );
    let parsed = wire::parse_response(&packet, query.id, &query.name, query.qtype).unwrap();
    assert_eq!(parsed.answers.len(), 1);
    match &parsed.answers[0].data {
        wire::RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            assert_eq!(*priority, 10);
            assert_eq!(*weight, 5);
            assert_eq!(*port, 8080);
            assert_eq!(target, "one.backend.test");
        }
        other => panic!("expected SRV record, got {other:?}"),
    }

    let mut truncated = packet_prefix(&query, FLAG_RESPONSE, 1, 0, 0);
    truncated.extend_from_slice(&record(
        "_http._tcp.backend.test",
        wire::QTYPE_SRV,
        30,
        &[0, 10, 0, 5],
    ));
    assert!(wire::parse_response(&truncated, query.id, &query.name, query.qtype).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_srv_returns_records_and_rewrites_zero_weight() {
    let server = TestServer::start(|query| {
        assert_eq!(query.qtype, wire::QTYPE_SRV);
        Reply::Now(response(
            query,
            0,
            &[srv_record(&query.name, 30, 1, 0, 8443, "app.backend.test")],
            &[],
        ))
    })
    .await;
    let resolver = Resolver::new(v4_config(server.addr, Duration::from_secs(1)));
    let records = resolver
        .resolve_srv("_http._tcp.backend.test")
        .await
        .expect("SRV answer");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].priority, 1);
    assert_eq!(records[0].weight, 1, "SRV weight 0 becomes 1");
    assert_eq!(records[0].port, 8443);
    assert_eq!(records[0].target, "app.backend.test");
    assert_eq!(
        resolver
            .resolve_srv("_http._tcp.backend.test")
            .await
            .unwrap(),
        records
    );
    assert_eq!(server.queries().len(), 1);
}

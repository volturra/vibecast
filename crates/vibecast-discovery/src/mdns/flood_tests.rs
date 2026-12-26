//! What a hostile host can do to `mdns-sd`. Most of these fail on the published
//! 0.21.7; see `vendor/mdns-sd/VIBECAST.md`.

use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mdns_sd::{IfKind, Receiver, ServiceDaemon, ServiceEvent, ServiceInfo};

const PTR: u8 = 12;
const HINFO: u8 = 13;
const TXT: u8 = 16;
const SRV: u8 = 33;
const A: u8 = 1;

/// Records the patched cache holds at most, and what one name holds at most.
const MAX_RECORDS: i64 = 4096;
const MAX_RECORDS_PER_NAME: i64 = 64;

const TYPE: &str = "_vctest._tcp.local.";

/// A port for one daemon. It is below those the system hands out, and another test
/// run at the same time has others: on a taken port, a daemon starts but hears nothing.
fn unused_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let run = u16::try_from(std::process::id() % 500).unwrap();
    15_000 + run * 32 + NEXT.fetch_add(1, Ordering::Relaxed)
}

fn loopback_only(port: u16) -> ServiceDaemon {
    let daemon = ServiceDaemon::new_with_port(port).unwrap();
    daemon.disable_interface(IfKind::All).unwrap();
    daemon.enable_interface(IfKind::LoopbackV4).unwrap();
    daemon
}

/// A daemon on a private port that listens on loopback only.
struct LoopbackDaemon {
    daemon: ServiceDaemon,
    port: u16,
    socket: UdpSocket,
}

impl LoopbackDaemon {
    fn start() -> Self {
        let port = unused_port();
        let daemon = loopback_only(port);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        let this = Self {
            daemon,
            port,
            socket,
        };
        this.metrics();
        this
    }

    /// The daemon's metrics. Panics if it does not answer within two seconds.
    fn metrics(&self) -> HashMap<String, i64> {
        let reply = self.daemon.get_metrics().unwrap();
        reply
            .recv_timeout(Duration::from_secs(2))
            .expect("the daemon answers")
    }

    /// Browse for `TYPE`, started when this returns: commands run in order.
    fn browse(&self) -> Receiver<ServiceEvent> {
        let events = self.daemon.browse(TYPE).unwrap();
        self.metrics();
        events
    }

    fn cached(&self) -> i64 {
        let metrics = self.metrics();
        let cached = metrics.iter().filter(|(k, _)| k.starts_with("cached-"));
        cached.map(|(_, count)| count).sum()
    }

    fn wait_until_cached(&self, records: i64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.cached() < records {
            assert!(Instant::now() < deadline, "records are cached");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for LoopbackDaemon {
    fn drop(&mut self) {
        super::shutdown_daemons([self.daemon.clone()]);
    }
}

/// Send an mDNS response with the encoded `answers`.
fn send(socket: &UdpSocket, answers: &[Vec<u8>]) {
    let count = u16::try_from(answers.len()).unwrap().to_be_bytes();
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, count[0], count[1], 0, 0, 0, 0];
    packet.extend(answers.concat());
    // A full loopback buffer drops packets, as a busy network does.
    let _ = socket.send(&packet);
}

/// One resource record: class IN, TTL 120.
fn record(name: &[u8], kind: u8, rdata: &[u8]) -> Vec<u8> {
    record_with_ttl(name, kind, 120, rdata)
}

fn record_with_ttl(name: &[u8], kind: u8, ttl: u8, rdata: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(rdata.len()).unwrap().to_be_bytes();
    [name, &[0, kind, 0, 1, 0, 0, 0, ttl, high, low], rdata].concat()
}

/// A query for the `kind` records of each of `names`.
fn query(names: &[(&str, u8)]) -> Vec<u8> {
    let count = u8::try_from(names.len()).unwrap();
    let mut packet = vec![0, 0, 0, 0, 0, count, 0, 0, 0, 0, 0, 0];
    for (dotted, kind) in names {
        packet.extend([name(dotted).as_slice(), &[0, *kind, 0, 1]].concat());
    }
    packet
}

/// Whether the daemon on `port` answers a query for `service_type` with `instance`
/// before `patience` runs out.
fn is_announced(port: u16, service_type: &str, instance: &str, patience: Duration) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let timeout = Some(Duration::from_millis(100));
    socket.set_read_timeout(timeout).unwrap();
    socket.connect(("127.0.0.1", port)).unwrap();
    let query = query(&[(service_type, PTR)]);
    let label = [
        &[u8::try_from(instance.len()).unwrap()],
        instance.as_bytes(),
    ]
    .concat();
    let deadline = Instant::now() + patience;
    let mut reply = [0; 9000];
    while Instant::now() < deadline {
        // Nothing listens on the port of a stopped daemon, which is an error here.
        let _ = socket.send(&query);
        let received = socket.recv(&mut reply).unwrap_or(0);
        if reply[..received].windows(label.len()).any(|w| w == label) {
            return true;
        }
    }
    false
}

/// A dotted name on the wire.
fn name(dotted: &str) -> Vec<u8> {
    let labels = dotted.trim_end_matches('.').split('.');
    let mut wire: Vec<u8> = labels
        .flat_map(|label| [&[u8::try_from(label.len()).unwrap()], label.as_bytes()].concat())
        .collect();
    wire.push(0);
    wire
}

/// The records that announce a complete service.
fn service(instance: &str) -> Vec<Vec<u8>> {
    service_with_ttl(instance, 120)
}

fn service_with_ttl(instance: &str, ttl: u8) -> Vec<Vec<u8>> {
    let (full, host) = (format!("{instance}.{TYPE}"), format!("{instance}.local."));
    let srv = [&[0, 0, 0, 0, 0x1F, 0x49], name(&host).as_slice()].concat();
    vec![
        record_with_ttl(&name(TYPE), PTR, ttl, &name(&full)),
        record_with_ttl(&name(&full), SRV, ttl, &srv),
        record_with_ttl(&name(&full), TXT, ttl, &[3, b'k', b'=', b'v']),
        record_with_ttl(&name(&host), A, ttl, &[127, 0, 0, 1]),
    ]
}

/// Both packets took down the daemon in `mdns-sd` 0.20.1.
#[test]
fn malformed_packets_do_not_take_the_responder_down() {
    let daemon = LoopbackDaemon::start();

    send(&daemon.socket, &[record(&[0], HINFO, &[])]);
    // The second name points at the label just before it: 12 header bytes
    // plus the first record's 11, then its RDATA at offset 23.
    let looping = [record(&[0], TXT, &[1, b'a']), record(&[0xC0, 23], TXT, &[])];
    send(&daemon.socket, &looping);
    // Packets are handled in order: once this one is cached, so were those.
    send(&daemon.socket, &[record(&[1, b'a', 0], TXT, &[1, b'x'])]);
    daemon.wait_until_cached(1);
}

/// Sends without pause for two seconds while the daemon is checked.
#[test]
fn a_daemon_answers_during_a_flood() {
    let daemon = LoopbackDaemon::start();
    let socket = daemon.socket.try_clone().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let flood = std::thread::spawn(move || {
        let mut n = 0u32;
        while !stopped.load(Ordering::Relaxed) {
            // One name with ever new data: each record is compared with all others.
            let records: Vec<_> = (0..400)
                .map(|_| {
                    n += 1;
                    record(&[1, b'a', 0], TXT, &[&[4], &n.to_be_bytes()[..]].concat())
                })
                .collect();
            send(&socket, &records);
        }
    });

    let start = Instant::now();
    let mut slowest = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(2) {
        let asked = Instant::now();
        assert!(daemon.cached() <= MAX_RECORDS_PER_NAME);
        slowest = slowest.max(asked.elapsed());
    }
    stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
    assert!(slowest < Duration::from_secs(1), "{slowest:?}");
    assert_eq!(daemon.cached(), MAX_RECORDS_PER_NAME, "the flood arrived");
}

#[test]
fn records_and_timers_from_other_hosts_are_limited() {
    let daemon = LoopbackDaemon::start();
    let mut most_cached = 0;
    for i in 0..100u8 {
        let names: Vec<_> = (0..100u8)
            .map(|j| record(&[2, i, j, 0], TXT, &[1, b'x']))
            .collect();
        send(&daemon.socket, &names);
        // Repeats grow only the timers.
        send(&daemon.socket, &names);
        let cached = daemon.cached();
        assert!(cached <= MAX_RECORDS);
        most_cached = most_cached.max(cached);
    }
    assert!(most_cached > MAX_RECORDS / 2, "the flood arrived");
    let timers = daemon.metrics()["timer"];
    assert!((8_192..=16_384).contains(&timers), "{timers}");
}

/// Large records count more, so that the limit also bounds the memory.
#[test]
fn large_records_from_other_hosts_are_limited() {
    let daemon = LoopbackDaemon::start();
    let mut most_cached = 0;
    for i in 0..=255u8 {
        let large = record(&name(&format!("{i}.")), TXT, &[1; 8000]);
        send(&daemon.socket, &[large]);
        most_cached = most_cached.max(daemon.cached());
    }
    assert!((32..=128).contains(&most_cached), "{most_cached}");
}

/// Once timers were dropped, the daemon must still wake for the work they were for.
#[test]
fn a_service_expires_on_time_after_timers_were_dropped() {
    let daemon = LoopbackDaemon::start();
    daemon.daemon.set_ip_check_interval(0).unwrap();
    // Browsing also wakes the daemon, after 1, 3 and 7 seconds.
    let start = Instant::now();
    let events = daemon.browse();
    wait_for(
        &events,
        |event| is_resolved(event, "speaker"),
        || send(&daemon.socket, &service_with_ttl("speaker", 4)),
    );
    // Timers that are due earlier than those of the service, which go first.
    let mut names = 0;
    let mut timers = 0;
    let mut dropped = false;
    while !dropped {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timers are dropped"
        );
        let records: Vec<_> = (0..200)
            .map(|_| {
                names += 1;
                record_with_ttl(&name(&format!("{names}.")), TXT, 3, &[1, b'x'])
            })
            .collect();
        send(&daemon.socket, &records);
        let now = daemon.metrics()["timer"];
        dropped = now < timers;
        timers = now;
    }

    let removed = |event| is_removed(&event, "speaker");
    let deadline = start + Duration::from_millis(6_200);
    let wait = || deadline.saturating_duration_since(Instant::now());
    while !removed(events.recv_timeout(wait()).expect("the service expires")) {}
}

/// The daemon remembers the names of services that it has resolved.
#[test]
fn remembered_services_are_limited() {
    let daemon = LoopbackDaemon::start();
    let mut most_resolved = 0;
    for batch in 0..14 {
        let events = daemon.browse();
        for part in 0..12 {
            let services: Vec<_> = (0..30)
                .flat_map(|i| service(&format!("s{batch}x{part}x{i}")))
                .collect();
            send(&daemon.socket, &services);
            let resolved = daemon.metrics()["resolved"];
            // A full event channel would end the browse.
            events.drain();
            // The check runs before the services of a packet are added.
            assert!(resolved <= MAX_RECORDS + 30, "{resolved}");
            most_resolved = most_resolved.max(resolved);
        }
        // Their records then make room for the next ones.
        daemon.daemon.stop_browse(TYPE).unwrap();
    }
    assert!(most_resolved > MAX_RECORDS / 2, "{most_resolved}");
}

/// Wait for an event that `wanted` accepts, calling `resend` until it comes:
/// packets may be lost, and the kernel may deliver them late.
fn wait_for(
    events: &Receiver<ServiceEvent>,
    wanted: impl Fn(&ServiceEvent) -> bool,
    mut resend: impl FnMut(),
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        resend();
        while let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
            if wanted(&event) {
                return;
            }
        }
    }
    panic!("the event comes");
}

fn is_resolved(event: &ServiceEvent, instance: &str) -> bool {
    matches!(event, ServiceEvent::ServiceResolved(info) if info.get_fullname().starts_with(instance))
}

fn is_removed(event: &ServiceEvent, instance: &str) -> bool {
    matches!(event, ServiceEvent::ServiceRemoved(_, name) if name.starts_with(instance))
}

/// Announce `instance` until the daemon has resolved it.
fn announce(daemon: &LoopbackDaemon, events: &Receiver<ServiceEvent>, instance: &str) {
    wait_for(
        events,
        |event| is_resolved(event, instance),
        || send(&daemon.socket, &service(instance)),
    );
}

#[test]
fn a_browsed_service_survives_a_full_cache() {
    let daemon = LoopbackDaemon::start();
    let events = daemon.browse();
    announce(&daemon, &events, "speaker");

    // Records that lead to no browsed service make room for others first.
    for i in 0..60u8 {
        let names: Vec<_> = (0..100u8)
            .map(|j| record(&[2, i, j, 0], TXT, &[1, b'x']))
            .collect();
        send(&daemon.socket, &names);
        assert!(daemon.cached() <= MAX_RECORDS);
    }
    announce(&daemon, &events, "second");
    let cached = daemon.daemon.browse_cache(TYPE).unwrap();
    wait_for(&cached, |event| is_resolved(event, "speaker"), || {});
}

/// Too many services of the browsed type: the oldest is reported as removed, and
/// is found again when it next announces itself.
#[test]
fn an_evicted_service_is_reported_and_found_again() {
    let daemon = LoopbackDaemon::start();
    let events = daemon.browse();
    announce(&daemon, &events, "speaker");

    let mut most_instances = 0;
    let mut batch = 0;
    let fakes = || {
        batch += 1;
        let fakes: Vec<_> = (0..50)
            .map(|i| record(&name(TYPE), PTR, &name(&format!("f{batch}x{i}.{TYPE}"))))
            .collect();
        send(&daemon.socket, &fakes);
        most_instances = most_instances.max(daemon.metrics()["cached-ptr"]);
    };
    wait_for(&events, |event| is_removed(event, "speaker"), fakes);
    assert!((400..=512).contains(&most_instances), "{most_instances}");
    announce(&daemon, &events, "speaker");
}

/// Our own service is not part of the cache, so a full one does not touch it. A
/// question repeated in one packet gets one answer.
#[test]
fn a_registered_service_answers_once_with_a_full_cache() {
    let daemon = LoopbackDaemon::start();
    let info = ServiceInfo::new(TYPE, "own", "own.local.", "127.0.0.1", 8009, None).unwrap();
    daemon.daemon.register(info).unwrap();
    let mut most_cached = 0;
    let flood_deadline = Instant::now() + Duration::from_secs(5);
    let mut i = 0u8;
    while most_cached <= MAX_RECORDS / 2 && Instant::now() < flood_deadline {
        let names: Vec<_> = (0..100u8)
            .map(|j| record(&[2, i, j, 0], TXT, &[1, b'x']))
            .collect();
        send(&daemon.socket, &names);
        most_cached = most_cached.max(daemon.cached());
        i = i.wrapping_add(1);
        if most_cached <= MAX_RECORDS / 2 && i.is_multiple_of(20) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(most_cached > MAX_RECORDS / 2, "the flood arrived");

    // A name is the same in any case.
    let upper = TYPE.to_uppercase();
    let query = query(&[(upper.as_str(), PTR), (TYPE, PTR)].repeat(50));
    let timeout = Some(Duration::from_millis(200));
    daemon.socket.set_read_timeout(timeout).unwrap();
    // The service answers once it has probed for its name, after about a second.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut reply = [0; 9000];
    let mut received = 0;
    while received == 0 {
        assert!(Instant::now() < deadline, "the service answers");
        daemon.socket.send(&query).unwrap();
        received = daemon.socket.recv(&mut reply).unwrap_or(0);
    }
    let answers = u16::from_be_bytes([reply[6], reply[7]]);
    assert_eq!(answers, 1);
}

/// Every new address of a host concerns all services on it.
#[test]
fn many_addresses_of_a_host_with_many_services_do_not_stall_the_daemon() {
    let daemon = LoopbackDaemon::start();
    let srv = [&[0, 0, 0, 0, 0x1F, 0x49], name("h.local.").as_slice()].concat();
    let deadline = Instant::now() + Duration::from_secs(5);
    while daemon.cached() < 3000 {
        assert!(Instant::now() < deadline, "the services are cached");
        for i in 0..30u8 {
            let services: Vec<_> = (0..100u8)
                .map(|j| record(&[2, i, j, 0], SRV, &srv))
                .collect();
            send(&daemon.socket, &services);
            // Wait for the daemon, or packets fill its socket and are dropped.
            daemon.metrics();
        }
    }

    let start = Instant::now();
    for packet in 0..20u8 {
        // The first address has the name; the others point to it, after the header.
        let addresses: Vec<_> = (0..500u16)
            .map(|n| {
                let [high, low] = n.to_be_bytes();
                let host = if n == 0 {
                    name("h.local.")
                } else {
                    vec![0xC0, 12]
                };
                record(&host, A, &[10, packet, high, low])
            })
            .collect();
        send(&daemon.socket, &addresses);
        daemon.metrics();
    }
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    daemon.wait_until_cached(3000 + MAX_RECORDS_PER_NAME);
}

/// Call `flood` until the daemon's `queue` is full, which it must not exceed.
fn assert_queue_is_limited(daemon: &LoopbackDaemon, queue: &str, mut flood: impl FnMut()) {
    const LIMIT: i64 = 256;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut longest = 0;
    while longest < LIMIT {
        assert!(Instant::now() < deadline, "{queue} fills up: {longest}");
        flood();
        longest = daemon.metrics()[queue].max(longest);
        assert!(longest <= LIMIT, "{queue}: {longest}");
    }
}

/// An instance without its other records is asked for again a few times.
#[test]
fn retries_for_incomplete_services_are_limited() {
    let daemon = LoopbackDaemon::start();
    let _events = daemon.browse();
    let mut batch = 0;
    assert_queue_is_limited(&daemon, "resolve-retries", || {
        batch += 1;
        let fakes: Vec<_> = (0..100)
            .map(|i| record(&name(TYPE), PTR, &name(&format!("f{batch}x{i}.{TYPE}"))))
            .collect();
        send(&daemon.socket, &fakes);
    });
}

/// A socket that asks from the mDNS port, whose answers wait a moment. Using that port
/// needs a second loopback address, which only Linux has by default.
#[cfg(target_os = "linux")]
fn mdns_querier(port: u16) -> UdpSocket {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    let from = std::net::SocketAddr::from(([127, 0, 0, 2], port));
    socket.bind(&from.into()).unwrap();
    let socket = UdpSocket::from(socket);
    socket.connect(("127.0.0.1", port)).unwrap();
    socket
}

/// Register instances, given with their service types, and wait until all are announced.
#[cfg(target_os = "linux")]
fn register(daemon: &LoopbackDaemon, services: &[(&str, &str)]) {
    for (service_type, instance) in services {
        let host = format!("{instance}.local.");
        let info = ServiceInfo::new(service_type, instance, &host, "127.0.0.1", 8009, None);
        daemon.daemon.register(info.unwrap()).unwrap();
    }
    let patience = Duration::from_secs(10);
    for (service_type, instance) in services {
        assert!(is_announced(daemon.port, service_type, instance, patience));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn delayed_answers_are_limited() {
    // Register 9 services under `TYPE` so known-answer subsets yield 2^9 - 1 = 511
    // distinct non-empty PTR responses, exceeding the 256-entry queue cap.
    let services: Vec<(&str, String)> = (0..9).map(|i| (TYPE, format!("s{i}"))).collect();
    let refs: Vec<(&str, &str)> = services.iter().map(|(t, n)| (*t, n.as_str())).collect();
    let daemon = LoopbackDaemon::start();
    register(&daemon, &refs);
    let socket = mdns_querier(daemon.port);
    let type_wire = name(TYPE);
    let ptr_records: Vec<Vec<u8>> = services
        .iter()
        .map(|(_, instance)| {
            let full = name(&format!("{instance}.{TYPE}"));
            let [high, low] = u16::try_from(full.len()).unwrap().to_be_bytes();
            // TTL 4500 matches `DNS_OTHER_TTL` so known-answer suppression always applies.
            [
                type_wire.as_slice(),
                &[0, PTR, 0, 1, 0, 0, 0x11, 0x94, high, low],
                full.as_slice(),
            ]
            .concat()
        })
        .collect();
    let mut mask = 0usize;
    assert_queue_is_limited(&daemon, "delayed-responses", || {
        for _ in 0..150 {
            mask = (mask + 1) % ((1 << services.len()) - 1);
            let mut known = Vec::new();
            for (bit, rec) in ptr_records.iter().enumerate() {
                if (mask >> bit) & 1 == 1 {
                    known.push(rec.as_slice());
                }
            }
            let ancount = u16::try_from(known.len()).unwrap().to_be_bytes();
            let mut packet = vec![0, 0, 0, 0, 0, 1, ancount[0], ancount[1], 0, 0, 0, 0];
            packet.extend([type_wire.as_slice(), &[0, PTR, 0, 1]].concat());
            for rec in known {
                packet.extend_from_slice(rec);
            }
            let _ = socket.send(&packet);
        }
    });
}

/// Mixed-case meta-queries canonicalize to one waiting answer instead of filling the queue.
#[cfg(target_os = "linux")]
#[test]
fn mixed_case_meta_queries_share_one_delayed_answer() {
    const ALL_TYPES: &str = "_services._dns-sd._udp.local.";
    let daemon = LoopbackDaemon::start();
    register(&daemon, &[(TYPE, "own")]);
    let socket = mdns_querier(daemon.port);
    let mut longest = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while longest == 0 {
        assert!(Instant::now() < deadline, "a meta-query answer waits");
        for spelling in 1..=64u32 {
            let mut bits = spelling;
            let mut asked = ALL_TYPES.as_bytes().to_vec();
            for letter in asked.iter_mut().filter(|c| c.is_ascii_alphabetic()) {
                if bits & 1 == 1 {
                    letter.make_ascii_uppercase();
                }
                bits >>= 1;
            }
            let asked = String::from_utf8(asked).unwrap();
            let _ = socket.send(&query(&[(&asked, PTR)]));
        }
        longest = daemon.metrics()["delayed-responses"];
    }
    assert_eq!(longest, 1);
}

/// One waiting answer serves every host that asked the same.
#[cfg(target_os = "linux")]
#[test]
fn repeated_queries_share_one_delayed_answer() {
    let daemon = LoopbackDaemon::start();
    register(&daemon, &[(TYPE, "own")]);
    let socket = mdns_querier(daemon.port);
    let mut longest = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while longest == 0 {
        assert!(Instant::now() < deadline, "an answer waits");
        for _ in 0..400 {
            let _ = socket.send(&query(&[(TYPE, PTR)]));
        }
        longest = daemon.metrics()["delayed-responses"];
    }
    assert_eq!(longest, 1);
}

/// The first announcement can get lost, so a second one follows, also on an interface
/// that appears after the start.
#[test]
fn a_later_interface_gets_a_second_announcement() {
    let daemon = ServiceDaemon::new_with_port(unused_port()).unwrap();
    daemon.disable_interface(IfKind::All).unwrap();
    let info = ServiceInfo::new(TYPE, "own", "own.local.", "", 8009, None);
    let mut info = info.unwrap().enable_addr_auto();
    info.set_requires_probe(false);
    daemon.register(info).unwrap();
    daemon.enable_interface(IfKind::LoopbackV4).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics = || daemon.get_metrics().unwrap().recv().unwrap();
    while !metrics().contains_key("register-resend") {
        assert!(Instant::now() < deadline, "it is announced again");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Otherwise nobody could find the receiver, and nothing would say so.
#[test]
fn a_responder_does_not_start_without_its_port() {
    let port = unused_port();
    // Bound without the option to share the port.
    let _other = UdpSocket::bind(("0.0.0.0", port)).unwrap();
    let advertisement = super::CastAdvertisement::new("TV", "Model", "id", 8009)
        .with_bind_ip([127, 0, 0, 1].into());
    let started = super::MdnsResponder::start_with(&advertisement, || Ok(loopback_only(port)));
    assert!(started.is_err());
}

/// Each subtype has its own daemon, all under one instance name.
#[test]
fn a_responder_announces_each_subtype_until_it_stops() {
    let bound_to = |ip: [u8; 4]| {
        super::CastAdvertisement::new("TV", "Model", "id", 8009)
            .with_subtypes(["CC32E753", "DEADBEEF"])
            .with_bind_ip(ip.into())
    };
    let start = |advertisement: &super::CastAdvertisement| {
        let ports = std::cell::RefCell::new(Vec::new());
        let responder = super::MdnsResponder::start_with(advertisement, || {
            let port = unused_port();
            ports.borrow_mut().push(port);
            Ok(loopback_only(port))
        });
        (responder.unwrap(), ports.into_inner())
    };

    let advertisement = bound_to([127, 0, 0, 1]);
    let (mut responder, ports) = start(&advertisement);
    let daemons: Vec<_> = ports
        .into_iter()
        .zip(advertisement.subtype_domains())
        .collect();
    assert_eq!(daemons.len(), 2);
    let answers = |port: u16, name: &str, millis: u64| {
        let patience = Duration::from_millis(millis);
        is_announced(port, name, advertisement.instance(), patience)
    };
    for (port, subtype) in &daemons {
        assert!(answers(*port, subtype, 5_000), "{subtype}");
        assert!(answers(*port, super::SERVICE_TYPE, 5_000), "the base type");
    }
    responder.stop();
    for (port, subtype) in &daemons {
        assert!(!answers(*port, subtype, 300), "{subtype} after the stop");
    }

    // Senders cannot reach a listener that is bound to another address.
    let (_responder, ports) = start(&bound_to([192, 0, 2, 1]));
    assert!(!answers(ports[0], super::SERVICE_TYPE, 500));
}

/// While a name is probed, another host can claim it. The daemon would then try the
/// next name, which the host can claim too.
#[test]
fn claimed_names_do_not_keep_a_receiver_from_being_announced() {
    let daemon = LoopbackDaemon::start();
    let timeout = Some(Duration::from_millis(100));
    daemon.socket.set_read_timeout(timeout).unwrap();
    let advertisement = super::CastAdvertisement::new("TV", "Model", "id", 8009)
        .with_bind_ip([127, 0, 0, 1].into());
    let info = super::service_info_for(&advertisement, super::SERVICE_TYPE).unwrap();
    let instance = advertisement.instance.clone();
    daemon.daemon.register(info).unwrap();
    daemon.metrics(); // The daemon has handled the registration.

    let mut query = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend([name(super::SERVICE_TYPE).as_slice(), &[0, PTR, 0, 1]].concat());
    let srv = [&[0, 0, 0, 0, 0, 1], name("other.local.").as_slice()].concat();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut first = 1;
    let mut reply = [0; 9000];
    let mut received = 0;
    while received == 0 {
        assert!(Instant::now() < deadline, "the receiver answers");
        let claims: Vec<_> = (first..first + 40)
            .map(|n| match n {
                1 => instance.clone(),
                n => format!("{instance} ({n})"),
            })
            .map(|claimed| {
                let name = name(&format!("{claimed}.{}", super::SERVICE_TYPE));
                let mut claim = record(&name, SRV, &srv);
                claim[name.len() + 2] = 0x80; // It is the only owner of the name.
                claim
            })
            .collect();
        send(&daemon.socket, &claims);
        first += 10;
        daemon.socket.send(&query).unwrap();
        received = daemon.socket.recv(&mut reply).unwrap_or(0);
    }
    let label = [
        &[u8::try_from(instance.len()).unwrap()],
        instance.as_bytes(),
    ]
    .concat();
    let named = reply[..received].windows(label.len()).any(|w| w == label);
    assert!(named, "under its own name");
}

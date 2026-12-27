//! `Node` against frames crafted as an iPhone sends them: what it takes a
//! peer for, what it advertises (AWDL-12), when it sends (AWDL-16), and
//! what it hands the IP stack.

use owly_awdl::channel::{Encoding, SLOTS};
use owly_awdl::election::Election;
use owly_awdl::frame::{self, subtype};
use owly_awdl::sync::{AW_PERIOD_TU, SLOT_US, UNICAST_GUARD_US};
use owly_awdl::tlv::{self, HtCapabilities, Own};
use owly_awdl::{
    Action, Channel, Config, Input, Ipv6Packet, MacAddr, Node, Presence, RadioConstraints,
    Sequence, TU, Time,
};

const US: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const PHONE: MacAddr = MacAddr([0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4]);
const START: Time = Time(10_000_000);

fn node(channel: u8, presence: Presence) -> Node {
    let radio = RadioConstraints {
        channel: Channel(channel),
        presence,
    };
    Node::new(Config::new(US, "owly", radio), START)
}

fn seq(channels: [u8; SLOTS]) -> Sequence {
    let mut s = Sequence::empty(Encoding::OpClass);
    for (slot, c) in s.slots.iter_mut().zip(channels) {
        if c != 0 {
            *slot = Channel(c).slot();
        }
    }
    s
}

/// An iPhone's action frame: master of its own tree with metric 600, at the
/// start of its AW `aw_counter`'s slot.
fn phone_frame(kind: u8, sequence: &Sequence, aw_counter: u16, next_tu: u16) -> Vec<u8> {
    frame_from(PHONE, kind, sequence, aw_counter, next_tu)
}

/// The same frame from any address.
fn frame_from(
    mac: MacAddr,
    kind: u8,
    sequence: &Sequence,
    aw_counter: u16,
    next_tu: u16,
) -> Vec<u8> {
    let mut e = Election::own(mac);
    e.self_metric = 600;
    e.master_metric = 600;
    let own = Own {
        addr: mac,
        name: "iPhone",
        devclass: tlv::devclass::IOS,
        channel: sequence.channel(0),
        master_channel: Channel(149),
        next_tu,
        aw_counter,
        psf_interval_tu: 110,
        sequence,
        election: &e,
        ht: Some(HtCapabilities::ONE_STREAM),
    };
    frame::action_frame(mac, 1, kind, 0, |out| {
        tlv::put_all(out, &own, kind == subtype::MIF)
    })
}

fn feed(n: &mut Node, at: Time, bytes: &[u8]) -> Vec<Action> {
    n.handle(Input::Frame {
        rx_time: at,
        rssi: Some(-40),
        bytes,
    })
    .collect()
}

fn tick(n: &mut Node, at: Time) -> Vec<Action> {
    n.handle(Input::Timer(at)).collect()
}

/// Has the phone become our master: a MIF, then the election's tick.
fn meet(n: &mut Node, sequence: &Sequence) -> Time {
    let t = START.plus(100_000);
    let a = feed(n, t, &phone_frame(subtype::MIF, sequence, 400, 64));
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE))
    );
    let t = START.plus(1_000_000);
    // Heard again just before the tick, so its phase is current.
    feed(n, t, &phone_frame(subtype::PSF, sequence, 400 + 4 * 14, 64));
    tick(n, t);
    assert_eq!(n.election().sync, PHONE);
    t
}

fn tcp_syn() -> Ipv6Packet {
    let mut seg = vec![0u8; 20];
    seg[12] = 5 << 4;
    seg[13] = 0x02;
    let mut data = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
    data.extend(PHONE.link_local().octets());
    data.extend(US.link_local().octets());
    data.extend(seg);
    Ipv6Packet {
        dst: US,
        src: PHONE,
        data,
    }
}

fn data_from_phone(p: &Ipv6Packet) -> Vec<u8> {
    frame::data_frame(PHONE, p.dst, 9, 9, &p.data)
}

fn delivered(actions: &[Action]) -> Vec<Ipv6Packet> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Deliver(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn transmits(actions: &[Action]) -> Vec<&frame::Frame> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .collect()
}

const PHONE_SEQ: [u8; SLOTS] = [149, 149, 149, 0, 0, 0, 0, 0, 6, 149, 149, 0, 0, 0, 0, 0];

// spec: AWDL-12
#[test]
fn a_fixed_radio_advertises_its_channel_in_every_slot() {
    let mut n = node(6, Presence::Fixed);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.sequence().channels(), [6; SLOTS]);
}

// spec: AWDL-12
#[test]
fn a_shared_radio_advertises_only_the_masters_slots_on_its_channel() {
    let mut n = node(6, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    let mut want = [0; SLOTS];
    want[8] = 6;
    assert_eq!(n.sequence().channels(), want);
    assert_eq!(n.no_overlap(), None);
    // A master with no slot on our channel: what we had stands, and the
    // host hears which channel the master is on instead.
    let mut n = node(44, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.sequence().channels(), [44; SLOTS]);
    assert!(n.stats().no_overlap > 0);
    assert_eq!(n.no_overlap(), Some((PHONE, 149)));
}

// spec: AWDL-17
#[test]
fn a_peer_is_valid_once_it_has_sent_a_mif_with_its_version() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    let a = feed(&mut n, START, &phone_frame(subtype::PSF, &s, 400, 64));
    assert!(!a.iter().any(|a| matches!(a, Action::PeerUp(_))));
    assert!(!n.peer(PHONE).unwrap().valid);
    let a = feed(
        &mut n,
        START.plus(1000),
        &phone_frame(subtype::MIF, &s, 400, 63),
    );
    let up: Vec<_> = a
        .iter()
        .filter(|a| matches!(a, Action::PeerUp(_)))
        .collect();
    assert_eq!(up.len(), 1);
    let Action::PeerUp(info) = up[0] else {
        unreachable!()
    };
    assert_eq!(
        (info.mac, info.name.as_str(), info.devclass, info.rssi),
        (PHONE, "iPhone", 2, Some(-40))
    );
    // Only once.
    let a = feed(
        &mut n,
        START.plus(2000),
        &phone_frame(subtype::MIF, &s, 400, 62),
    );
    assert!(!a.iter().any(|a| matches!(a, Action::PeerUp(_))));
}

// spec: SEC-11
#[test]
fn spoofed_peers_cannot_fill_the_table() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    let fake = |i: usize| MacAddr([0x02, 0xff, 0, 0, (i >> 8) as u8, i as u8]);
    for i in 0..owly_awdl::MAX_PEERS {
        let at = START.plus(i as u64 * 1000);
        feed(&mut n, at, &frame_from(fake(i), subtype::MIF, &s, 400, 64));
    }
    // The phone takes the place of the fake heard from longest ago.
    let at = START.plus(owly_awdl::MAX_PEERS as u64 * 1000);
    let a = feed(&mut n, at, &phone_frame(subtype::MIF, &s, 400, 64));
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerDown(m) if *m == fake(0)))
    );
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE))
    );
    assert!(n.peer(fake(0)).is_none());
    assert!(n.peer(fake(1)).is_some());
    assert_eq!(n.stats().peers_evicted, 1);
}

// spec: AWDL-18
#[test]
fn a_syn_before_the_mif_is_held_until_the_peer_is_valid() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    feed(&mut n, START, &phone_frame(subtype::PSF, &s, 400, 64));
    let syn = tcp_syn();
    let a = feed(&mut n, START.plus(10), &data_from_phone(&syn));
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))), "{a:?}");
    // Even from a peer we've never heard.
    let a = feed(&mut n, START.plus(20), &data_from_phone(&syn));
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))));
    let a = feed(
        &mut n,
        START.plus(30),
        &phone_frame(subtype::MIF, &s, 400, 63),
    );
    let up = a
        .iter()
        .position(|a| matches!(a, Action::PeerUp(_)))
        .expect("up");
    let delivered: Vec<usize> = a
        .iter()
        .enumerate()
        .filter(|(_, a)| matches!(a, Action::Deliver(p) if *p == syn))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(delivered.len(), 1, "the duplicate is held once");
    assert!(up < delivered[0], "the neighbour entry comes first");
}

// spec: AWDL-18
#[test]
fn held_syns_expire() {
    let mut n = node(6, Presence::Fixed);
    feed(&mut n, START, &data_from_phone(&tcp_syn()));
    tick(&mut n, START.plus(3_000_000));
    let a = feed(
        &mut n,
        START.plus(3_100_000),
        &phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 63),
    );
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))));
}

// spec: AWDL-17, NET-3
#[test]
fn data_reaches_the_stack_only_from_peers_and_only_for_us() {
    let mut n = node(6, Presence::Fixed);
    let mut packet = Ipv6Packet::echo_request(PHONE, US, 1, 1, b"hi");
    // From a stranger: dropped.
    assert!(
        !feed(&mut n, START, &data_from_phone(&packet))
            .iter()
            .any(|a| matches!(a, Action::Deliver(_)))
    );
    meet(&mut n, &seq(PHONE_SEQ));
    let t = START.plus(1_100_000);
    let a = feed(&mut n, t, &data_from_phone(&packet));
    assert!(a.contains(&Action::Deliver(packet.clone())));
    // To someone else, which a monitor overhears.
    packet.dst = MacAddr([0x02, 9, 9, 9, 9, 9]);
    assert!(
        !feed(&mut n, t, &data_from_phone(&packet))
            .iter()
            .any(|a| matches!(a, Action::Deliver(_)))
    );
    // To a multicast group.
    packet.dst = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
    assert!(feed(&mut n, t, &data_from_phone(&packet)).contains(&Action::Deliver(packet.clone())));
    // Data keeps the peer alive without action frames (patch owl-07).
    let late = t.plus(4_500_000);
    feed(&mut n, late, &data_from_phone(&packet));
    assert!(
        !tick(&mut n, late.plus(1_000_000))
            .iter()
            .any(|a| matches!(a, Action::PeerDown(_)))
    );
    assert!(tick(&mut n, late.plus(5_100_000)).contains(&Action::PeerDown(PHONE)));
}

#[test]
fn what_the_stack_sends_to_nobody_is_dropped_and_to_us_comes_back() {
    let mut n = node(6, Presence::Fixed);
    let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"x");
    let a: Vec<Action> = n
        .handle(Input::Outbound {
            now: START,
            packet: p,
        })
        .collect();
    assert!(transmits(&a).iter().all(|f| f.to != PHONE));
    assert_eq!(n.stats().dropped_no_peer, 1);
    let to_self = Ipv6Packet::echo_request(US, US, 1, 1, b"x");
    let a: Vec<Action> = n
        .handle(Input::Outbound {
            now: START,
            packet: to_self.clone(),
        })
        .collect();
    assert!(a.contains(&Action::Deliver(to_self)));
}

// spec: AWDL-16
#[test]
fn unicast_goes_only_in_shared_slots_clear_of_their_edges() {
    let mut n = node(6, Presence::Share);
    let phone = seq(PHONE_SEQ);
    let mut t = meet(&mut n, &phone);
    let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"payload");
    let mut sent_at = None;
    n.handle(Input::Outbound { now: t, packet: p })
        .for_each(drop);
    for _ in 0..(32 * SLOT_US / 256) {
        t = t.plus(256);
        let a = tick(&mut n, t);
        if transmits(&a)
            .iter()
            .any(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
        {
            sent_at = Some(t);
            break;
        }
    }
    let t = sent_at.expect("never sent");
    let c = n.clock();
    assert_eq!(c.slot(t), 8, "slot 8 is the one both are on 6");
    let into = SLOT_US - c.next_slot_us(t);
    assert!(into >= UNICAST_GUARD_US, "{into} µs into the slot");
}

// spec: AWDL-16
#[test]
fn aw_guard_holds_unicast_in_the_last_aw_of_a_slot_the_peer_then_leaves() {
    let radio = RadioConstraints {
        channel: Channel(6),
        presence: Presence::Share,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.aw_guard = true;
    let mut n = Node::new(cfg, START);
    let phone = seq(PHONE_SEQ);
    let mut t = meet(&mut n, &phone);
    let last_aw = AW_PERIOD_TU as u64 * TU;
    // Slot 8 is the only one both are on 6. Its last AW, but well clear of
    // the 3 TU guard.
    while !(n.clock().slot(t) == 8 && n.clock().next_slot_us(t) < last_aw - 4 * TU) {
        t = t.plus(256);
    }
    assert!(n.clock().next_slot_us(t) > UNICAST_GUARD_US);
    let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"payload");
    let a: Vec<Action> = n.handle(Input::Outbound { now: t, packet: p }).collect();
    assert!(
        !transmits(&a).iter().any(|f| f.to == PHONE),
        "held in the last AW"
    );
    let mut sent = None;
    for _ in 0..(32 * SLOT_US / 256) {
        t = t.plus(256);
        if transmits(&tick(&mut n, t)).iter().any(|f| f.to == PHONE) {
            sent = Some(t);
            break;
        }
    }
    let t = sent.expect("never sent");
    assert_eq!(n.clock().slot(t), 8, "the next period's slot 8");
    let into = SLOT_US - n.clock().next_slot_us(t);
    assert!(into >= UNICAST_GUARD_US, "{into} µs into the slot");
    assert!(n.clock().next_slot_us(t) > last_aw);
}

// spec: AWDL-13
#[test]
fn qos_data_sends_a_single_packet_as_qos_data() {
    for qos in [false, true] {
        let radio = RadioConstraints {
            channel: Channel(6),
            presence: Presence::Share,
        };
        let mut cfg = Config::new(US, "owly", radio);
        cfg.qos_data = qos;
        let mut n = Node::new(cfg, START);
        let mut t = meet(&mut n, &seq(PHONE_SEQ));
        let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"payload");
        n.handle(Input::Outbound { now: t, packet: p })
            .for_each(drop);
        let mut sent = None;
        for _ in 0..(32 * SLOT_US / 256) {
            t = t.plus(256);
            let a = tick(&mut n, t);
            if let Some(f) = transmits(&a).into_iter().find(|f| f.to == PHONE) {
                sent = Some(f.bytes.clone());
                break;
            }
        }
        let bytes = sent.expect("never sent");
        assert_eq!(bytes[0], if qos { 0x88 } else { 0x08 });
        assert!(bytes.ends_with(b"payload"));
    }
}

// spec: AWDL-12, AWDL-16
#[test]
fn a_fixed_radio_sends_unicast_in_every_slot_its_peer_is_on_its_channel_without_acks() {
    let mut phone = PHONE_SEQ;
    phone[3] = 6;
    let mut n = node(6, Presence::Fixed);
    let mut t = meet(&mut n, &seq(phone));
    let mut slots = std::collections::BTreeSet::new();
    for i in 0..6 {
        let p = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound { now: t, packet: p })
            .for_each(drop);
        let mut sent = false;
        for _ in 0..(32 * SLOT_US / 256) {
            t = t.plus(256);
            let a = tick(&mut n, t);
            let ours = transmits(&a)
                .into_iter()
                .find(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
                .cloned();
            if let Some(f) = ours {
                assert!(f.no_ack, "patch owl-05: sent once, without an ACK");
                slots.insert(n.clock().slot(t));
                sent = true;
                break;
            }
        }
        assert!(sent, "packet {i} never sent");
        // Into the next slot, so the next packet finds the other one.
        t = t.plus(SLOT_US);
    }
    assert_eq!(slots.into_iter().collect::<Vec<_>>(), [3, 8]);
    // A shared radio waits for ACKs.
    let radio = n.config().radio.clone();
    let shared = RadioConstraints {
        presence: Presence::Share,
        ..radio
    };
    assert!(!Config::new(US, "owly", shared).no_ack);
}

#[test]
fn packets_for_a_peer_that_went_are_dropped_with_it() {
    // On 44, where the phone never is, so nothing goes.
    let mut n = node(44, Presence::Share);
    let t = meet(&mut n, &seq(PHONE_SEQ));
    let queued = t.plus(4_500_000);
    for i in 0..3 {
        let p = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound {
            now: queued,
            packet: p,
        })
        .for_each(drop);
    }
    // Ours, and the node's own neighbour echoes.
    let queued = n.backlog();
    assert!(queued >= 3, "{queued}");
    // The phone times out with them still young: they go with it, rather
    // than holding up the host until they expire.
    assert!(tick(&mut n, t.plus(5_100_000)).contains(&Action::PeerDown(PHONE)));
    assert_eq!(n.backlog(), 0);
    assert_eq!(n.stats().dropped_no_peer, queued as u64);
    assert_eq!(n.stats().dropped_expired, 0);
    assert_eq!(n.no_overlap(), None, "no master, no overlap to miss");
}

// spec: AWDL-16
#[test]
fn multicast_goes_in_slots_0_and_10_or_any_slot_on_a_fixed_radio() {
    for (presence, slots) in [(Presence::Share, &[0usize, 10][..]), (Presence::Fixed, &[])] {
        let mut n = node(6, presence);
        let mut t = START;
        let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
        let mut sent = Vec::new();
        for i in 0..40u64 {
            let mut p = Ipv6Packet::echo_request(US, PHONE, 1, i as u16, b"m");
            p.dst = group;
            n.handle(Input::Outbound { now: t, packet: p })
                .for_each(drop);
            let end = t.plus(SLOT_US);
            while t < end {
                for f in transmits(&tick(&mut n, t)) {
                    if f.to == group {
                        sent.push(n.clock().slot(t));
                    }
                }
                t = t.plus(512);
            }
        }
        assert!(!sent.is_empty());
        if !slots.is_empty() {
            assert!(
                sent.iter().all(|s| slots.contains(s)),
                "{presence:?}: {sent:?}"
            );
        } else {
            let distinct: std::collections::BTreeSet<_> = sent.iter().collect();
            assert!(distinct.len() > 2, "{presence:?}: {sent:?}");
        }
    }
}

#[test]
fn psfs_every_110_tu_and_a_mif_every_slot() {
    let mut n = node(6, Presence::Fixed);
    let mut t = START;
    let (mut psf, mut mif) = (Vec::new(), Vec::new());
    while t < START.plus(1_000_000) {
        let a: Vec<Action> = n.handle(Input::Timer(t)).collect();
        for f in transmits(&a) {
            if let Ok(frame::Received::Action { subtype, .. }) = frame::parse(&f.bytes) {
                if subtype == subtype::PSF {
                    psf.push(t)
                } else {
                    mif.push(t)
                }
            }
        }
        let Some(Action::ArmTimer(next)) = a.last() else {
            panic!("no timer")
        };
        assert!(*next > t);
        t = *next;
    }
    assert_eq!(psf.first(), Some(&START.plus(110 * TU)));
    assert!(psf.windows(2).all(|w| w[1].since(w[0]) == 110 * TU));
    assert!((14..=16).contains(&mif.len()), "{} MIFs", mif.len());
    // The first goes at once, as legacy's did, and the rest mid-slot.
    assert!(
        mif[1..]
            .windows(2)
            .all(|w| w[1].since(w[0]).abs_diff(SLOT_US) < 2 * TU)
    );
}

#[test]
fn mif_only_sends_a_mif_every_110_tu_and_no_psf() {
    let radio = RadioConstraints {
        channel: Channel(6),
        presence: Presence::Fixed,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.mif_only = true;
    let mut n = Node::new(cfg, START);
    let mut t = START;
    let mut mif = Vec::new();
    while t < START.plus(1_000_000) {
        let a: Vec<Action> = n.handle(Input::Timer(t)).collect();
        for f in transmits(&a) {
            if let Ok(frame::Received::Action { subtype, .. }) = frame::parse(&f.bytes) {
                assert_eq!(subtype, subtype::MIF);
                mif.push(t);
            }
        }
        let Some(Action::ArmTimer(next)) = a.last() else {
            panic!("no timer")
        };
        assert!(*next > t);
        t = *next;
    }
    assert_eq!(mif.first(), Some(&START));
    assert!(mif.windows(2).all(|w| w[1].since(w[0]) == 110 * TU));
    assert_eq!(mif.len(), 9);
}

#[test]
fn weak_frames_are_ignored_and_known_peers_kept_a_little_longer() {
    let mut n = node(6, Presence::Fixed);
    let f = phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 64);
    n.handle(Input::Frame {
        rx_time: START,
        rssi: Some(-66),
        bytes: &f,
    })
    .for_each(drop);
    assert!(n.peer(PHONE).is_none());
    n.handle(Input::Frame {
        rx_time: START,
        rssi: Some(-60),
        bytes: &f,
    })
    .for_each(drop);
    n.handle(Input::Frame {
        rx_time: START.plus(1),
        rssi: Some(-69),
        bytes: &f,
    })
    .for_each(drop);
    assert_eq!(n.peer(PHONE).unwrap().rssi, Some(-69));
    n.handle(Input::Frame {
        rx_time: START.plus(2),
        rssi: Some(-71),
        bytes: &f,
    })
    .for_each(drop);
    assert_eq!(n.peer(PHONE).unwrap().rssi, Some(-69));
}

#[test]
fn a_malformed_frame_changes_nothing() {
    let mut n = node(6, Presence::Fixed);
    let mut f = phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 64);
    f.push(21); // half a TLV header
    f.push(2);
    feed(&mut n, START, &f);
    assert!(n.peer(PHONE).is_none());
    assert_eq!(n.stats().rx_malformed, 1);
}

// spec: AWDL-15
#[test]
fn block_ack_sessions_are_accepted_only_when_asked_to() {
    let mut req = Vec::new();
    frame::put_header(&mut req, frame::fc::ACTION, US, PHONE, 3);
    req.extend_from_slice(&[3, 0, 9, 0x02, 0x10, 0, 0, 0, 0]);
    for accept in [false, true] {
        let mut n = node(6, Presence::Fixed);
        let mut cfg = n.config().clone();
        cfg.accept_addba = accept;
        n = Node::new(cfg, START);
        meet(&mut n, &seq(PHONE_SEQ));
        let a = feed(&mut n, START.plus(1_200_000), &req);
        let answered = transmits(&a)
            .iter()
            .any(|f| f.to == PHONE && f.bytes[24] == 3 && f.bytes[25] == 1);
        assert_eq!(answered, accept);
    }
}

// spec: AWDL-15
#[test]
fn frames_of_a_block_ack_session_are_delivered_in_order() {
    let mut cfg = node(6, Presence::Fixed).config().clone();
    cfg.accept_addba = true;
    let mut n = Node::new(cfg, START);
    let t = meet(&mut n, &seq(PHONE_SEQ));
    let mut req = Vec::new();
    frame::put_header(&mut req, frame::fc::ACTION, US, PHONE, 3);
    // Dialog 9, TID 0, window 64, timeout 0, first sequence number 4095.
    req.extend_from_slice(&[3, 0, 9, 0x02, 0x10, 0, 0, 0xf0, 0xff]);
    feed(&mut n, t, &req);
    let data = |seq: u16| {
        let packet = Ipv6Packet::echo_request(PHONE, US, 1, seq, b"payload");
        frame::qos_data_frame(PHONE, US, seq, seq, &packet.data)
    };
    let got = |n: &mut Node, t: Time, seqs: &[u16]| -> Vec<u16> {
        let mut out = Vec::new();
        for s in seqs {
            out.extend(delivered(&feed(n, t, &data(*s))));
        }
        out.iter()
            .map(|p| u16::from_be_bytes([p.data[46], p.data[47]]))
            .collect()
    };
    // 0 got lost, and comes again after 1 and 2.
    assert_eq!(got(&mut n, t, &[4095, 1, 2, 0]), [4095, 0, 1, 2]);
    assert_eq!(n.stats().rx_reordered, 2);
    // 3 never comes. What's behind it goes on when the timer says so.
    let a = feed(&mut n, t, &data(4));
    assert!(delivered(&a).is_empty());
    let due = a
        .iter()
        .find_map(|a| match a {
            Action::ArmTimer(at) => Some(*at),
            _ => None,
        })
        .unwrap();
    assert!(due <= t.plus(50_000));
    assert_eq!(delivered(&tick(&mut n, t.plus(50_000))).len(), 1);
    // The request sent again changes nothing, another one starts over.
    feed(&mut n, t.plus(50_000), &req);
    assert_eq!(got(&mut n, t.plus(50_000), &[5]), [5]);
    req[26] = 10;
    req[31..33].copy_from_slice(&(100u16 << 4).to_le_bytes());
    feed(&mut n, t.plus(50_000), &req);
    assert_eq!(got(&mut n, t.plus(50_000), &[101, 100]), [100, 101]);
}

// spec: AWDL-14
#[test]
fn unicast_waits_for_room_in_the_radios_queue_and_then_goes_as_one_amsdu() {
    let radio = RadioConstraints {
        channel: Channel(149),
        presence: Presence::Fixed,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.amsdu = true;
    cfg.tx_queue = Some(10_000);
    let mut n = Node::new(cfg, START);
    let mut t = meet(&mut n, &seq([149; SLOTS]));
    while n.clock().next_slot_us(t) < SLOT_US / 2 {
        t = t.plus(256);
    }
    n.set_queued(10_000);
    for i in 0..3 {
        let packet = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        let a: Vec<Action> = n.handle(Input::Outbound { now: t, packet }).collect();
        assert!(!transmits(&a).iter().any(|f| f.to == PHONE), "no room");
        let soon = a
            .iter()
            .any(|a| matches!(a, Action::ArmTimer(at) if *at <= t.plus(1000)));
        assert!(soon, "looks again soon");
    }
    assert_eq!(n.backlog(), 3);
    n.set_queued(0);
    let a = tick(&mut n, t.plus(500));
    assert_eq!(transmits(&a).iter().filter(|f| f.to == PHONE).count(), 1);
    assert_eq!(n.stats().tx_amsdu, 1);
    assert_eq!(n.backlog(), 0);
}

// spec: AWDL-16
#[test]
fn a_neighbour_echo_never_takes_the_place_of_the_hosts_packets() {
    let mut n = node(149, Presence::Fixed);
    // Never on our channel, so everything waits.
    meet(&mut n, &seq([44; SLOTS]));
    let t = START.plus(2_900_000);
    for i in 0..owly_awdl::UNICAST_QUEUE as u16 {
        let packet = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound { now: t, packet }).for_each(drop);
    }
    assert_eq!(n.backlog(), owly_awdl::UNICAST_QUEUE);
    // The next echo is due 3 s after the start.
    tick(&mut n, START.plus(3_100_000));
    assert_eq!(n.stats().dropped_queue_full, 0);
    assert_eq!(n.backlog(), owly_awdl::UNICAST_QUEUE);
}

// spec: AWDL-14
#[test]
fn an_amsdu_with_space_left_waits_while_the_radio_is_busy() {
    let radio = RadioConstraints {
        channel: Channel(149),
        presence: Presence::Fixed,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.amsdu = true;
    cfg.tx_queue = Some(40_000);
    cfg.max_frame = 8_000;
    let mut n = Node::new(cfg, START);
    let mut t = meet(&mut n, &seq([149; SLOTS]));
    while n.clock().next_slot_us(t) < SLOT_US / 2 {
        t = t.plus(256);
    }
    let send = |n: &mut Node, seq| {
        let packet = Ipv6Packet::echo_request(US, PHONE, 1, seq, &[0; 1300]);
        let a: Vec<Action> = n.handle(Input::Outbound { now: t, packet }).collect();
        transmits(&a).iter().filter(|f| f.to == PHONE).count()
    };
    // Little waits in the radio: at once, alone.
    n.set_queued(10_000);
    assert_eq!(send(&mut n, 0), 1);
    // Enough does: only as a full frame, the phone taking 3,839 bytes.
    n.set_queued(30_000);
    assert_eq!(send(&mut n, 1), 0);
    assert_eq!(send(&mut n, 2), 1);
    assert_eq!(n.stats().tx_amsdu, 1);
    assert_eq!(n.backlog(), 0);
    // What's left goes once the radio has little to do, in order.
    assert_eq!(send(&mut n, 3), 0);
    n.set_queued(0);
    let a = tick(&mut n, t.plus(500));
    assert_eq!(transmits(&a).iter().filter(|f| f.to == PHONE).count(), 1);
    assert_eq!(n.backlog(), 0);
}

/// A Block Ack from the phone.
fn block_ack() -> Vec<u8> {
    let mut f = vec![0x94, 0, 0, 0];
    f.extend_from_slice(&US.0);
    f.extend_from_slice(&PHONE.0);
    f.extend_from_slice(&[0; 12]);
    f
}

/// Reports `count` ACKed QoS data frames to the phone, numbered from
/// `first` by the radio, and returns the start of each session asked for.
fn sent(n: &mut Node, now: Time, first: u16, count: u16) -> Vec<u16> {
    let mut asked = Vec::new();
    for seq in first..first + count {
        let bytes = frame::qos_data_frame(US, PHONE, seq & 0x0fff, 0, &[0x60; 40]);
        let input = Input::Sent {
            now,
            acked: true,
            bytes: &bytes,
        };
        let a: Vec<Action> = n.handle(input).collect();
        asked.extend(session_requests(&a));
    }
    asked
}

/// The starts of the sessions `actions` ask the phone for.
fn session_requests(actions: &[Action]) -> Vec<u16> {
    transmits(actions)
        .into_iter()
        .filter(|f| f.to == PHONE && f.is_action())
        .map(|f| match frame::parse(&f.bytes).unwrap() {
            frame::Received::AddBaRequest {
                header,
                token,
                params,
                timeout,
                start,
            } => {
                assert_eq!(header.bssid, owly_awdl::BSSID);
                assert_eq!((token, params, timeout), (1, 0x1002, 0));
                start
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

fn asking_node() -> (Node, Time) {
    let radio = RadioConstraints {
        channel: Channel(149),
        presence: Presence::Fixed,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.request_addba = true;
    cfg.qos_data = true;
    let mut n = Node::new(cfg, START);
    let mut t = meet(&mut n, &seq([149; SLOTS]));
    while n.clock().next_slot_us(t) < SLOT_US / 2 {
        t = t.plus(256);
    }
    (n, t)
}

// spec: AWDL-15
#[test]
fn a_session_towards_a_peer_is_asked_for_until_it_sends_block_acks() {
    let (mut n, t) = asking_node();
    // It hasn't sent us anything yet, so it wouldn't answer.
    assert_eq!(sent(&mut n, t, 4094, 2), []);
    // It has: from the number the radio gives the next frame, which wraps.
    let a = feed(&mut n, t, &data_from_phone(&tcp_syn()));
    assert_eq!(session_requests(&a), [0]);
    // Again after 30 ms, from where the numbers are by then.
    assert_eq!(sent(&mut n, t.plus(10_000), 0, 3), []);
    let a = tick(&mut n, t.plus(29_000));
    assert_eq!(session_requests(&a), []);
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::ArmTimer(at) if *at <= t.plus(30_000)))
    );
    assert_eq!(session_requests(&tick(&mut n, t.plus(30_000))), [3]);
    // The phone sends Block Acks: enough.
    feed(&mut n, t.plus(35_000), &block_ack());
    assert_eq!(sent(&mut n, t.plus(200_000), 3, 100), []);
    feed(&mut n, t.plus(200_000), &block_ack());
    assert_eq!(sent(&mut n, t.plus(210_000), 103, 100), []);
    // ACKed one by one for more than 100 frames, the session is over.
    assert_eq!(sent(&mut n, t.plus(220_000), 203, 1), [204]);
    assert_eq!(n.stats().tx_addba, 3);
}

// spec: AWDL-15
#[test]
fn a_session_is_asked_for_only_while_frames_go_to_the_peer() {
    let (mut n, t) = asking_node();
    feed(&mut n, t, &data_from_phone(&tcp_syn()));
    assert_eq!(sent(&mut n, t, 7, 1), [8]);
    let later = t.plus(1_100_000);
    feed(
        &mut n,
        later,
        &phone_frame(subtype::PSF, &seq([149; SLOTS]), 700, 64),
    );
    assert_eq!(session_requests(&tick(&mut n, later)), []);
    // Never for a frame it doesn't concern: someone else's Block Ack,
    // plain data, another TID.
    let mut other = block_ack();
    other[4..10].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    feed(&mut n, later, &other);
    let mut voice = frame::qos_data_frame(US, PHONE, 9, 0, &[0x60; 40]);
    voice[24] = 6;
    let plain = frame::data_frame(US, PHONE, 9, 0, &[0x60; 40]);
    for bytes in [&voice, &plain] {
        let input = Input::Sent {
            now: later,
            acked: true,
            bytes,
        };
        let a: Vec<Action> = n.handle(input).collect();
        assert_eq!(session_requests(&a), []);
    }
}

// spec: AWDL-15
#[test]
fn no_session_is_asked_for_by_default() {
    let mut n = node(149, Presence::Fixed);
    let t = meet(&mut n, &seq([149; SLOTS]));
    feed(&mut n, t, &data_from_phone(&tcp_syn()));
    assert_eq!(sent(&mut n, t, 7, 200), []);
}

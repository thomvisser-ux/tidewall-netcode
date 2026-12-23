//! The byte meter (docs/m2/CONTRACTS.md C16 › Meter, C17). Owned by M2-WP4.
//!
//! Per node and directed link, in virtual time: datagrams and bytes sent, delivered and
//! dropped (by cause), binned into the 1-second windows C17 reports, and the model payload
//! bytes by message kind as submitted at the C13 seam. Two runs of one seed give identical
//! meter records.

use std::collections::BTreeMap;

use netcore_proto::Time;
use netcore_proto::conn::Reliability;

use crate::{DstError, NodeName};

/// C17's window: one second of virtual time.
pub const WINDOW_US: u64 = 1_000_000;

/// The window `t` falls in: ⌊t ÷ 1 s⌋. Windows start at virtual 0, so C17's 10 s warm-up
/// ends on a window boundary.
#[must_use]
pub const fn window_of(t: Time) -> u64 {
    t.as_micros() / WINDOW_US
}

/// A count of items (datagrams, or messages for payload) and their bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Count {
    /// Items.
    pub datagrams: u64,
    /// Bytes.
    pub bytes: u64,
}

impl Count {
    /// Adds one item of `bytes` bytes.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`]; nothing changes.
    pub fn add(&mut self, bytes: usize) -> Result<(), DstError> {
        let b = u64::try_from(bytes).map_err(|_| DstError::MeterOverflow)?;
        let datagrams = self
            .datagrams
            .checked_add(1)
            .ok_or(DstError::MeterOverflow)?;
        let bytes = self.bytes.checked_add(b).ok_or(DstError::MeterOverflow)?;
        *self = Self { datagrams, bytes };
        Ok(())
    }
}

/// Why a datagram was not delivered (C16 › Meter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropCause {
    /// A loss draw.
    Loss,
    /// Over the network's MTU; drew nothing.
    Oversize,
    /// To an address no node holds; drew nothing.
    UnknownNode,
    /// The destination node was closed when the datagram arrived (TS's `undeliverable`).
    Undeliverable,
}

/// One directed link's traffic in one window. Sent is counted when a datagram enters the
/// network, at its send time; delivered and undeliverable at arrival; the other drops and
/// duplication at the send time. A duplicate is one more delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinkWindow {
    /// Datagrams that entered the network.
    pub sent: Count,
    /// Copies handed to the destination's endpoint.
    pub delivered: Count,
    /// Datagrams a duplication draw doubled.
    pub duplicated: Count,
    /// Dropped by a loss draw.
    pub lost: Count,
    /// Dropped as oversize.
    pub oversize: Count,
    /// Dropped as addressed to no node.
    pub unknown_node: Count,
    /// Dropped at a closed destination.
    pub undeliverable: Count,
}

impl LinkWindow {
    const fn drop_count(&mut self, cause: DropCause) -> &mut Count {
        match cause {
            DropCause::Loss => &mut self.lost,
            DropCause::Oversize => &mut self.oversize,
            DropCause::UnknownNode => &mut self.unknown_node,
            DropCause::Undeliverable => &mut self.undeliverable,
        }
    }
}

/// A model message's key at the C13 seam: its kind (the first byte, `None` for an empty
/// message) and its channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PayloadKey {
    /// The message kind byte.
    pub kind: Option<u8>,
    /// Whether it went on the reliable channel.
    pub reliable: bool,
}

/// What a node's model submitted at the C13 seam in one window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PayloadWindow {
    /// Messages `send` accepted, and their bytes.
    pub accepted: Count,
    /// Messages `send` refused, and their bytes.
    pub refused: Count,
}

/// A link's destination: a node, or `None` for an address no node holds.
pub type Destination = Option<NodeName>;

/// A directed link's windows.
pub type LinkRecord = BTreeMap<u64, LinkWindow>;

/// A node's seam submissions, by (window, destination, key). The destination is the node
/// the message is for: a server's peer, through its address, or a client's server; `None`
/// for a peer the endpoint does not hold (a refused send to a closed handle).
pub type PayloadRecord = BTreeMap<(u64, Destination, PayloadKey), PayloadWindow>;

/// The run's byte meter (C16 › Meter): per directed link and per node's seam, binned into
/// C17's 1-second windows. Ordered maps throughout, so two runs of one seed compare equal
/// and [`Meter::encode`] to the same bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meter {
    links: BTreeMap<(NodeName, Destination), LinkRecord>,
    payload: BTreeMap<NodeName, PayloadRecord>,
}

impl Meter {
    /// An empty meter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            links: BTreeMap::new(),
            payload: BTreeMap::new(),
        }
    }

    fn link(&mut self, src: &NodeName, dst: Option<&NodeName>, t: Time) -> &mut LinkWindow {
        self.links
            .entry((src.clone(), dst.cloned()))
            .or_default()
            .entry(window_of(t))
            .or_default()
    }

    /// A datagram of `len` bytes entered the network at `t`.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`].
    pub fn sent(
        &mut self,
        src: &NodeName,
        dst: Option<&NodeName>,
        t: Time,
        len: usize,
    ) -> Result<(), DstError> {
        self.link(src, dst, t).sent.add(len)
    }

    /// A datagram was doubled at `t`.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`].
    pub fn duplicated(
        &mut self,
        src: &NodeName,
        dst: &NodeName,
        t: Time,
        len: usize,
    ) -> Result<(), DstError> {
        self.link(src, Some(dst), t).duplicated.add(len)
    }

    /// A copy was delivered at `t`.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`].
    pub fn delivered(
        &mut self,
        src: &NodeName,
        dst: &NodeName,
        t: Time,
        len: usize,
    ) -> Result<(), DstError> {
        self.link(src, Some(dst), t).delivered.add(len)
    }

    /// A datagram was dropped at `t`.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`].
    pub fn dropped(
        &mut self,
        src: &NodeName,
        dst: Option<&NodeName>,
        t: Time,
        len: usize,
        cause: DropCause,
    ) -> Result<(), DstError> {
        self.link(src, dst, t).drop_count(cause).add(len)
    }

    /// A model message for `dst` was submitted at `node`'s seam at `t`, and `send` accepted
    /// it or refused it.
    ///
    /// # Errors
    /// [`DstError::MeterOverflow`].
    pub fn payload(
        &mut self,
        node: &NodeName,
        dst: Option<&NodeName>,
        t: Time,
        reliability: Reliability,
        msg: &[u8],
        accepted: bool,
    ) -> Result<(), DstError> {
        let key = PayloadKey {
            kind: msg.first().copied(),
            reliable: matches!(reliability, Reliability::Reliable),
        };
        let w = self
            .payload
            .entry(node.clone())
            .or_default()
            .entry((window_of(t), dst.cloned(), key))
            .or_default();
        if accepted {
            w.accepted.add(msg.len())
        } else {
            w.refused.add(msg.len())
        }
    }

    /// Every directed link's windows, by (source, destination).
    #[must_use]
    pub const fn links(&self) -> &BTreeMap<(NodeName, Destination), LinkRecord> {
        &self.links
    }

    /// Every node's seam submissions.
    #[must_use]
    pub const fn payload_record(&self) -> &BTreeMap<NodeName, PayloadRecord> {
        &self.payload
    }

    /// The record's canonical bytes: every entry in map order, integers little-endian,
    /// names length-prefixed. Two meters are equal exactly when their encodings are.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        fn name(out: &mut Vec<u8>, n: &NodeName) {
            out.extend_from_slice(&n.len32().to_le_bytes());
            out.extend_from_slice(n.as_bytes());
        }
        fn count(out: &mut Vec<u8>, c: &Count) {
            out.extend_from_slice(&c.datagrams.to_le_bytes());
            out.extend_from_slice(&c.bytes.to_le_bytes());
        }
        fn len(out: &mut Vec<u8>, n: usize) {
            // usize is at most 64 bits on every target this test crate builds for.
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
        let mut out = Vec::new();
        out.push(b'L');
        len(&mut out, self.links.len());
        for ((src, dst), windows) in &self.links {
            name(&mut out, src);
            match dst {
                Some(d) => {
                    out.push(1);
                    name(&mut out, d);
                }
                None => out.push(0),
            }
            len(&mut out, windows.len());
            for (w, l) in windows {
                out.extend_from_slice(&w.to_le_bytes());
                for c in [
                    &l.sent,
                    &l.delivered,
                    &l.duplicated,
                    &l.lost,
                    &l.oversize,
                    &l.unknown_node,
                    &l.undeliverable,
                ] {
                    count(&mut out, c);
                }
            }
        }
        out.push(b'P');
        len(&mut out, self.payload.len());
        for (node, entries) in &self.payload {
            name(&mut out, node);
            len(&mut out, entries.len());
            for ((w, dst, key), p) in entries {
                out.extend_from_slice(&w.to_le_bytes());
                match dst {
                    Some(d) => {
                        out.push(1);
                        name(&mut out, d);
                    }
                    None => out.push(0),
                }
                match key.kind {
                    Some(k) => out.extend_from_slice(&[1, k]),
                    None => out.push(0),
                }
                out.push(u8::from(key.reliable));
                count(&mut out, &p.accepted);
                count(&mut out, &p.refused);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_bin_into_one_second_windows_and_overflow_is_typed() {
        let a = NodeName::new("a").unwrap();
        let b = NodeName::new("b").unwrap();
        let mut m = Meter::new();
        m.sent(&a, Some(&b), Time::from_micros(999_999), 10)
            .unwrap();
        m.sent(&a, Some(&b), Time::from_micros(1_000_000), 20)
            .unwrap();
        m.dropped(&a, None, Time::ZERO, 5, DropCause::UnknownNode)
            .unwrap();
        m.payload(
            &a,
            Some(&b),
            Time::ZERO,
            Reliability::Reliable,
            &[7, 1],
            true,
        )
        .unwrap();
        m.payload(&a, None, Time::ZERO, Reliability::Unreliable, &[], false)
            .unwrap();
        let w = &m.links()[&(a.clone(), Some(b.clone()))];
        assert_eq!(
            w[&0].sent,
            Count {
                datagrams: 1,
                bytes: 10
            }
        );
        assert_eq!(
            w[&1].sent,
            Count {
                datagrams: 1,
                bytes: 20
            }
        );
        assert_eq!(
            m.links()[&(a.clone(), None)][&0].unknown_node,
            Count {
                datagrams: 1,
                bytes: 5
            }
        );
        let p = &m.payload_record()[&a];
        let key = PayloadKey {
            kind: Some(7),
            reliable: true,
        };
        assert_eq!(
            p[&(0, Some(b.clone()), key)].accepted,
            Count {
                datagrams: 1,
                bytes: 2
            }
        );
        let empty = PayloadKey {
            kind: None,
            reliable: false,
        };
        assert_eq!(
            p[&(0, None, empty)].refused,
            Count {
                datagrams: 1,
                bytes: 0
            }
        );

        let mut c = Count {
            datagrams: u64::MAX,
            bytes: 0,
        };
        assert_eq!(c.add(1), Err(DstError::MeterOverflow));
        assert_eq!(c.datagrams, u64::MAX, "an Err changes nothing");

        let mut n = m.clone();
        assert_eq!(n.encode(), m.encode());
        n.sent(&b, Some(&a), Time::ZERO, 1).unwrap();
        assert_ne!(n.encode(), m.encode());
        assert_ne!(n, m);
    }
}

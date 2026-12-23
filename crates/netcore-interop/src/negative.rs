//! C10's negative cases against a running server: a wrong-key token, a wrong-address token
//! and a two-address token are refused, and a 1201-byte datagram is ignored. Each is sent
//! from a separate socket and must draw no reply.
//!
//! A silent server would pass that test vacuously, so the cases end with a positive
//! control: a valid token from the same socket, which must draw a Challenge. The server's
//! call log then confirms the dispositions ([`check_server_log`]): `ignore` for each
//! negative case, `accept` for the control.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use netcore_proto::base::codec::Writer;
use netcore_proto::token::{ClientToken, IssueParams, issue, seal_token};
use netcore_proto::wire::{ConnectRequest, KEY_LEN, Key, MAX_DATAGRAM, NONCE_LEN, PacketType};
use netcore_proto::{Entropy, UnixMs};

use crate::calllog::read_lines;
use crate::clock::unix_now;
use crate::error::InteropError;
use crate::json;
use crate::transcript::PROTOCOL_ID;

/// How long a negative case waits for a reply that must not come.
const QUIET: Duration = Duration::from_millis(300);
/// How long the control waits for its Challenge.
const CONTROL_WAIT: Duration = Duration::from_secs(3);
/// The token lifetime, seconds; under both servers' 30 s `maxTtl`.
pub const TOKEN_TTL_S: u64 = 20;
/// The address bytes no test server is configured with.
const ELSEWHERE: &[u8] = b"netcore-interop:elsewhere";

/// One case's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// Its name.
    pub name: &'static str,
    /// The disposition the server must log for it.
    pub expect: &'static str,
    /// Whether a reply was expected (only the control).
    pub expect_reply: bool,
    /// Whether one came.
    pub replied: bool,
}

/// The negative cases' results.
#[derive(Clone, Debug)]
pub struct NegativeReport {
    /// The socket they were sent from, which the server's log names.
    pub from: SocketAddr,
    /// Each case, in order.
    pub cases: Vec<Case>,
}

impl NegativeReport {
    /// Whether every negative case drew no reply and the control drew one.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.cases.iter().all(|c| c.replied == c.expect_reply)
    }
}

/// A token's expiry, `TOKEN_TTL_S` from now, in Unix seconds.
///
/// # Errors
/// [`InteropError::Clock`].
pub fn expiry() -> Result<(UnixMs, u32), InteropError> {
    let now = unix_now()?;
    let s = (now.as_millis() / 1000)
        .checked_add(TOKEN_TTL_S)
        .and_then(|s| u32::try_from(s).ok())
        .ok_or(InteropError::Clock)?;
    Ok((now, s))
}

/// Issues a client token for `address` under `key`.
///
/// # Errors
/// [`InteropError::Issue`], [`InteropError::Clock`].
pub fn issue_token<E: Entropy + ?Sized>(
    entropy: &mut E,
    key: &Key,
    address: &[u8],
    client_id: u32,
) -> Result<ClientToken, InteropError> {
    let (now, expires_at) = expiry()?;
    Ok(issue(
        entropy,
        key,
        &IssueParams {
            protocol_id: PROTOCOL_ID,
            client_id,
            expires_at,
            address,
            user_data: &[],
        },
        now,
        netcore_proto::token::DEFAULT_MAX_TTL_MS,
    )?)
}

fn request_bytes(token: &ClientToken) -> Result<Vec<u8>, InteropError> {
    let req = token.connect_request();
    let mut out = vec![0u8; req.encoded_len()];
    let n = req
        .encode(&mut out)
        .map_err(|e| InteropError::Wire(e.into()))?;
    out.truncate(n);
    Ok(out)
}

/// A ConnectRequest whose sealed token holds two addresses, both the server's own: a
/// decoder that read the first and ignored the count would accept it.
fn two_address_request<E: Entropy + ?Sized>(
    entropy: &mut E,
    key: &Key,
    address: &[u8],
) -> Result<Vec<u8>, InteropError> {
    let (_, expires_at) = expiry()?;
    let mut nonce = [0u8; NONCE_LEN];
    entropy
        .fill(&mut nonce)
        .map_err(|e| InteropError::Usage(format!("entropy: {e}")))?;
    let mut keys = [0u8; 2 * KEY_LEN];
    entropy
        .fill(&mut keys)
        .map_err(|e| InteropError::Usage(format!("entropy: {e}")))?;
    let mut plain = [0u8; 1008];
    let max = u32::try_from(address.len()).map_err(|_| InteropError::Usage("address".into()))?;
    let mut w = Writer::new(&mut plain);
    let len = (|| {
        w.write_u32(9)?;
        w.write_var_u32(2)?;
        w.write_var_bytes(address, max)?;
        w.write_var_bytes(address, max)?;
        w.write_bytes(&keys)?;
        w.write_var_bytes(&[], 0)?;
        w.written().map(<[u8]>::len)
    })()
    .map_err(|_| InteropError::Usage("the two-address plaintext does not fit".into()))?;
    let plain = plain
        .get(..len)
        .ok_or(InteropError::Usage("plaintext".into()))?;
    let mut sealed = [0u8; 1024];
    let n = seal_token(key, &nonce, PROTOCOL_ID, expires_at, plain, &mut sealed)?;
    let sealed = sealed
        .get(..n)
        .ok_or(InteropError::Usage("sealed".into()))?;
    let req = ConnectRequest::new(PROTOCOL_ID, expires_at, nonce, sealed)?;
    let mut out = vec![0u8; req.encoded_len()];
    let n = req
        .encode(&mut out)
        .map_err(|e| InteropError::Wire(e.into()))?;
    out.truncate(n);
    Ok(out)
}

/// Sends the cases to `server` and records the replies.
///
/// # Errors
/// [`InteropError`] for a socket or token failure.
pub fn run<E: Entropy + ?Sized>(
    server: SocketAddr,
    key: &Key,
    address: &[u8],
    entropy: &mut E,
) -> Result<NegativeReport, InteropError> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| InteropError::io("bind the negative-case socket", &e))?;
    let from = socket
        .local_addr()
        .map_err(|e| InteropError::io("read the negative-case address", &e))?;
    let wrong_key =
        Key::generate(entropy).map_err(|e| InteropError::Usage(format!("entropy: {e}")))?;
    let mut oversize = request_bytes(&issue_token(entropy, key, address, 10)?)?;
    oversize.resize(MAX_DATAGRAM.wrapping_add(1), 0);
    let cases: Vec<(&'static str, Vec<u8>)> = vec![
        (
            "wrong_key",
            request_bytes(&issue_token(entropy, &wrong_key, address, 11)?)?,
        ),
        (
            "wrong_address",
            request_bytes(&issue_token(entropy, key, ELSEWHERE, 12)?)?,
        ),
        ("two_addresses", two_address_request(entropy, key, address)?),
        ("datagram_1201", oversize),
    ];
    let mut report = NegativeReport {
        from,
        cases: Vec::new(),
    };
    for (name, bytes) in cases {
        socket
            .send_to(&bytes, server)
            .map_err(|e| InteropError::io("send a negative case", &e))?;
        let replied = reply_within(&socket, QUIET)?.is_some();
        report.cases.push(Case {
            name,
            expect: "ignore",
            expect_reply: false,
            replied,
        });
    }
    // The positive control: a valid token from the same socket draws a Challenge.
    let control = request_bytes(&issue_token(entropy, key, address, 13)?)?;
    socket
        .send_to(&control, server)
        .map_err(|e| InteropError::io("send the control", &e))?;
    let reply = reply_within(&socket, CONTROL_WAIT)?;
    report.cases.push(Case {
        name: "control_valid_token",
        expect: "accept",
        expect_reply: true,
        replied: reply.is_some_and(|r| r.first() == Some(&PacketType::Challenge.to_byte())),
    });
    Ok(report)
}

fn reply_within(socket: &UdpSocket, wait: Duration) -> Result<Option<Vec<u8>>, InteropError> {
    let until = Instant::now()
        .checked_add(wait)
        .ok_or(InteropError::Clock)?;
    let mut buf = [0u8; 2048];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        socket
            .set_read_timeout(Some(left))
            .map_err(|e| InteropError::io("set a read timeout", &e))?;
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => return Ok(buf.get(..n).map(<[u8]>::to_vec)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(InteropError::io("wait for a reply", &e)),
        }
    }
}

/// Checks the server's call log (Rust's or TS's: both log `handle_datagram` with `from`,
/// then `disposition`): the datagrams from the negative-case socket got the dispositions
/// the cases expect, in order. Returns a description of each mismatch.
///
/// # Errors
/// [`InteropError`] when the log cannot be read or parsed.
pub fn check_server_log(log: &Path, report: &NegativeReport) -> Result<Vec<String>, InteropError> {
    let from = report.from.to_string();
    let mut got = Vec::new();
    let mut pending = false;
    for line in read_lines(log)? {
        let obj = json::parse(&line)?;
        match obj.str("call")? {
            "handle_datagram" => pending = obj.str("from")? == from,
            "disposition" if pending => {
                got.push(obj.str("disposition")?.to_owned());
                pending = false;
            }
            _ => {}
        }
    }
    let want: Vec<&str> = report.cases.iter().map(|c| c.expect).collect();
    let mut problems = Vec::new();
    if got != want {
        problems.push(format!(
            "server logged dispositions {got:?} for the negative cases, expected {want:?}"
        ));
    }
    for c in &report.cases {
        if c.replied != c.expect_reply {
            problems.push(format!(
                "{}: {}",
                c.name,
                if c.expect_reply {
                    "no Challenge"
                } else {
                    "drew a reply"
                }
            ));
        }
    }
    Ok(problems)
}

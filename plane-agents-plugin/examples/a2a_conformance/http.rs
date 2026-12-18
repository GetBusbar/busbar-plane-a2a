// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Just enough HTTP over `std::net` for the suite's own calls and its fronts. Every exchange is one
//! request per connection (`connection: close` both ways); a body is read by `content-length`,
//! `chunked` or the end of the stream.
//!
//! A FRONT is a loopback listener that carries each connection to one upstream port, byte for byte,
//! with at most these changes, each the job of the party it stands in for:
//!   * `bearer`: the caller's credential, attached to a request that carries none (HTTP/1.1), or
//!     appended to the header block that opens each HTTP/2 stream (gRPC, prior knowledge). The TCK
//!     takes `--sut-host` and nothing else, so its credential has to live here.
//!   * `card`: the agent card paths answered by the front itself (the vendor's signed card).
//!   * `corrupt_version`: every JSON-RPC `"jsonrpc":"2.0"` in an answer rewritten to `"1.0"` (the
//!     negative control's injected violation; the same length, so no framing changes).

mod acts_grpc;

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// The largest message head either side may send.
const HEAD_CAP: usize = 64 * 1024;

/// The paths an A2A client reads an agent card from.
const CARD_PATHS: [&str; 2] = ["/.well-known/agent-card.json", "/.well-known/agent.json"];

/// The HTTP/2 connection preface after its first line (`PRI * HTTP/2.0`) and the blank line.
const H2_PREFACE_TAIL: &[u8] = b"SM\r\n\r\n";

/// The two spellings of the JSON-RPC version member an answer may carry, and their corruption.
const VERSION_SPELLINGS: [(&[u8], &[u8]); 2] = [
    (br#""jsonrpc":"2.0""#, br#""jsonrpc":"1.0""#),
    (br#""jsonrpc": "2.0""#, br#""jsonrpc": "1.0""#),
];

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_owned())
}

/// Read up to the end of a message head, starting from any buffered bytes already read.
/// Returns `Ok(None)` on a clean EOF before any byte of the next head arrives.
fn read_head_from(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(String, Vec<u8>)>> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(i) = find(buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).into_owned();
            let rest = buf.split_off(i + 4);
            buf.clear();
            return Ok(Some((head, rest)));
        }
        if buf.len() > HEAD_CAP {
            return Err(bad("the message head is over 64 KiB"));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(bad("the stream ended inside the message head"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Read up to the end of a message head: the head's text and the bytes already read past it.
fn read_head(stream: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    read_head_from(stream, &mut buf)?.ok_or_else(|| bad("the stream ended inside the message head"))
}

fn dechunk(mut raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end =
            find(raw, b"\r\n").ok_or_else(|| bad("a chunk size line is unterminated"))?;
        let size_line = String::from_utf8_lossy(&raw[..line_end]).into_owned();
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| bad("a chunk size is not hex"))?;
        raw = &raw[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < size + 2 {
            return Err(bad("a chunk is truncated"));
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

fn parse_response(raw: &[u8]) -> io::Result<Response> {
    let end = find(raw, b"\r\n\r\n").ok_or_else(|| bad("the answer has no complete head"))?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| bad("the answer has no status code"))?;
    let (mut chunked, mut length) = (false, None);
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if name == "content-length" {
                length = value.parse::<usize>().ok();
            }
        }
    }
    let rest = &raw[end + 4..];
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = length {
        rest.get(..n)
            .ok_or_else(|| bad("the body is shorter than its content-length"))?
            .to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Response { status, body })
}

/// One request to `127.0.0.1:port`, answered whole.
pub(crate) fn call(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout_secs: u64,
) -> io::Result<Response> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    let timeout = Some(Duration::from_secs(timeout_secs));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    parse_response(&raw)
}

/// A whole answer the front gives itself.
fn answer(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = if status == 200 { "OK" } else { "Bad Gateway" };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The card a front answers on the card paths, or why it has none.
pub(crate) type CardFn = dyn Fn() -> Result<Vec<u8>, String> + Send + Sync;

pub(crate) struct Front {
    pub(crate) upstream: u16,
    pub(crate) grpc_upstream: u16,
    pub(crate) bearer: Option<String>,
    pub(crate) card: Option<Box<CardFn>>,
    pub(crate) corrupt_version: bool,
    /// Drop a credential the caller itself sends on an HTTP/1.1 request, so `bearer` is the only one (a tool that
    /// has a fixed token of its own and no option to change it). Not applied to HTTP/2.
    pub(crate) replace_authorization: bool,
    pub(crate) acts_grpc: bool,
}

/// Serve `front` on `listener` for the life of the process.
pub(crate) fn serve(listener: TcpListener, front: Front) {
    let front = Arc::new(front);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            let front = Arc::clone(&front);
            std::thread::spawn(move || {
                if let Err(e) = carry(conn, &front) {
                    eprintln!("a2a: front for port {}: {e}", front.upstream);
                }
            });
        }
    });
}

/// Read exactly `need` body bytes from `early` (leaving any pipelined tail in `pending`) and `stream`.
fn take_exact_body(
    stream: &mut TcpStream,
    early: Vec<u8>,
    need: usize,
    pending: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    if early.len() >= need {
        let mut body = early;
        *pending = body.split_off(need);
        return Ok(body);
    }
    let mut body = Vec::with_capacity(need);
    body.extend_from_slice(&early);
    body.resize(need, 0);
    stream.read_exact(&mut body[early.len()..])?;
    Ok(body)
}

fn carry(mut client: TcpStream, front: &Front) -> io::Result<()> {
    let mut pending = Vec::new();
    let mut first = true;
    loop {
        let Some((head, early)) = read_head_from(&mut client, &mut pending)? else {
            return Ok(());
        };
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default().to_owned();
        if first && start == "PRI * HTTP/2.0" {
            return carry_h2(client, front, early);
        }
        first = false;
        let mut words = start.split(' ');
        let (method, target, version) = (
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default(),
        );
        let path = target.split('?').next().unwrap_or_default();
        if let Some(card) = &front.card {
            if method == "GET" && CARD_PATHS.contains(&path) {
                let whole = match card() {
                    Ok(body) => answer(200, &body),
                    Err(why) => answer(502, why.as_bytes()),
                };
                client.write_all(&whole)?;
                let _ = client.flush();
                let _ = client.shutdown(Shutdown::Write);
                return Ok(());
            }
        }
        let mut out = format!("{start}\r\n");
        let mut authorized = false;
        let mut content_length: Option<usize> = None;
        let mut chunked_req = false;
        let mut client_wants_close = version.eq_ignore_ascii_case("HTTP/1.0");
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim();
            match lower.as_str() {
                "host" | "keep-alive" | "proxy-connection" => continue,
                "connection" => {
                    if val
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                    {
                        client_wants_close = true;
                    }
                    continue;
                }
                "authorization" if front.replace_authorization && front.bearer.is_some() => {
                    continue;
                }
                "authorization" => authorized = true,
                "content-length" => {
                    content_length = val.parse::<usize>().ok();
                }
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    chunked_req = true;
                }
                _ => {}
            }
            out.push_str(line);
            out.push_str("\r\n");
        }
        out.push_str(&format!(
            "host: 127.0.0.1:{}\r\nconnection: close\r\n",
            front.upstream
        ));
        if let (Some(token), false) = (&front.bearer, authorized) {
            out.push_str(&format!("authorization: Bearer {token}\r\n"));
        }
        out.push_str("\r\n");
        let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, front.upstream))?;
        upstream.write_all(out.as_bytes())?;
        let framed_request = !chunked_req;
        if framed_request {
            let body_len = content_length.unwrap_or(0);
            let body = take_exact_body(&mut client, early, body_len, &mut pending)?;
            if !body.is_empty() {
                upstream.write_all(&body)?;
            }
        } else {
            upstream.write_all(&early)?;
            let (mut up_writer, mut client_reader) = (upstream.try_clone()?, client.try_clone()?);
            std::thread::spawn(move || {
                let _ = io::copy(&mut client_reader, &mut up_writer);
                let _ = up_writer.shutdown(Shutdown::Write);
            });
        }
        let allow_keep_alive = framed_request && !client_wants_close && !front.corrupt_version;
        let keep_alive = carry_answer(
            &mut upstream,
            &mut client,
            front.corrupt_version,
            allow_keep_alive,
        )?;
        let _ = client.flush();
        let _ = upstream.shutdown(Shutdown::Both);
        if !keep_alive {
            let _ = client.shutdown(Shutdown::Write);
            let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
            let mut drain = [0u8; 256];
            while matches!(client.read(&mut drain), Ok(n) if n > 0) {}
            return Ok(());
        }
    }
}

/// The upstream's answer to the client: keeps the client connection alive when the response is
/// explicitly framed (`content-length` or `transfer-encoding: chunked`) and `allow_keep_alive` is set;
/// otherwise writes `connection: close`. Returns whether the connection stays open for another request.
fn carry_answer(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    corrupt: bool,
    allow_keep_alive: bool,
) -> io::Result<bool> {
    let (head, early) = read_head(upstream)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut out = format!("{status_line}\r\n");
    let mut has_framing = false;
    let mut is_sse = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let val = value.trim().to_ascii_lowercase();
            if name == "connection" || name == "keep-alive" {
                continue;
            }
            if name == "content-length" || (name == "transfer-encoding" && val.contains("chunked"))
            {
                has_framing = true;
            }
            if name == "content-type" && val.contains("text/event-stream") {
                is_sse = true;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    let keep_alive = allow_keep_alive && has_framing && !is_sse;
    if keep_alive {
        out.push_str("connection: keep-alive\r\n\r\n");
    } else {
        out.push_str("connection: close\r\n\r\n");
    }
    client.write_all(out.as_bytes())?;
    if corrupt {
        copy_corrupting(upstream, client, early)?;
    } else {
        client.write_all(&early)?;
        io::copy(upstream, client)?;
    }
    Ok(keep_alive)
}

fn corrupt_in_place(buf: &mut [u8]) {
    for (from, to) in VERSION_SPELLINGS {
        let mut i = 0;
        while i + from.len() <= buf.len() {
            if buf[i..i + from.len()] == *from {
                buf[i..i + from.len()].copy_from_slice(to);
                i += from.len();
            } else {
                i += 1;
            }
        }
    }
}

/// Copy `r` to `w`, corrupting the version member; a spelling split across reads is held back.
fn copy_corrupting(r: &mut TcpStream, w: &mut TcpStream, mut pending: Vec<u8>) -> io::Result<()> {
    let keep = VERSION_SPELLINGS
        .iter()
        .map(|(from, _)| from.len())
        .max()
        .unwrap_or(1);
    let mut chunk = [0u8; 8192];
    loop {
        corrupt_in_place(&mut pending);
        if pending.len() > keep {
            let flush = pending.len() - keep;
            w.write_all(&pending[..flush])?;
            pending.drain(..flush);
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            corrupt_in_place(&mut pending);
            return w.write_all(&pending);
        }
        pending.extend_from_slice(&chunk[..n]);
    }
}

/// An HPACK integer with a 7-bit prefix (RFC 7541 5.1), the string's Huffman bit clear.
fn hpack_int(out: &mut Vec<u8>, mut value: usize) {
    if value < 127 {
        out.push(value as u8);
        return;
    }
    out.push(127);
    value -= 127;
    while value >= 128 {
        out.push((value % 128 + 128) as u8);
        value /= 128;
    }
    out.push(value as u8);
}

/// A literal header field without indexing, new name (RFC 7541 6.2.2): it leaves both dynamic
/// tables as they were, so appending it to a header block changes nothing else in the stream.
fn hpack_field(name: &str, value: &str) -> Vec<u8> {
    let mut out = vec![0x00];
    hpack_int(&mut out, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_int(&mut out, value.len());
    out.extend_from_slice(value.as_bytes());
    out
}

const H2_HEADERS: u8 = 0x1;
const H2_CONTINUATION: u8 = 0x9;
const H2_END_HEADERS: u8 = 0x4;
const H2_PADDED: u8 = 0x8;

/// `frame` with `field` appended to its header block fragment (before any padding).
fn with_field(frame: &[u8], field: &[u8]) -> io::Result<Vec<u8>> {
    let (kind, flags, payload) = (frame[3], frame[4], &frame[9..]);
    let pad = if kind == H2_HEADERS && flags & H2_PADDED != 0 {
        usize::from(
            *payload
                .first()
                .ok_or_else(|| bad("a padded HEADERS frame has no pad length"))?,
        )
    } else {
        0
    };
    if pad != 0 && pad + 1 > payload.len() {
        return Err(bad("a HEADERS frame's padding is longer than its payload"));
    }
    let split = payload.len() - pad;
    let len = payload.len() + field.len();
    if len > 0x00ff_ffff {
        return Err(bad("a header block outgrew its frame"));
    }
    let mut out = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        frame[3],
        frame[4],
        frame[5],
        frame[6],
        frame[7],
        frame[8],
    ];
    out.extend_from_slice(&payload[..split]);
    out.extend_from_slice(field);
    out.extend_from_slice(&payload[split..]);
    Ok(out)
}

/// The client's frames to the upstream, the credential appended to the header block that opens
/// each stream.
fn inject_h2(
    mut from: TcpStream,
    mut to: TcpStream,
    mut buf: Vec<u8>,
    field: &[u8],
) -> io::Result<()> {
    let mut opened: HashSet<u32> = HashSet::new();
    let mut open_block: Option<u32> = None;
    let mut chunk = [0u8; 16384];
    loop {
        while buf.len() >= 9 {
            let len =
                (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let (kind, flags) = (buf[3], buf[4]);
            let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            let frame: Vec<u8> = buf.drain(..9 + len).collect();
            if kind == H2_HEADERS && opened.insert(stream) {
                open_block = Some(stream);
            }
            let ends_block = (kind == H2_HEADERS || kind == H2_CONTINUATION)
                && flags & H2_END_HEADERS != 0
                && open_block == Some(stream);
            if ends_block {
                open_block = None;
                to.write_all(&with_field(&frame, field)?)?;
            } else {
                to.write_all(&frame)?;
            }
        }
        let n = from.read(&mut chunk)?;
        if n == 0 {
            to.write_all(&buf)?;
            return to.shutdown(Shutdown::Write);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// `first`, then everything `from` sends, to `to`; then `to`'s write side closed.
fn pipe(mut from: TcpStream, mut to: TcpStream, first: &[u8]) -> io::Result<()> {
    to.write_all(first)?;
    io::copy(&mut from, &mut to)?;
    to.shutdown(Shutdown::Write)
}

/// HTTP/2 with prior knowledge (the gRPC binding): the preface, then frames.
fn carry_h2(mut client: TcpStream, front: &Front, mut early: Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; 64];
    while early.len() < H2_PREFACE_TAIL.len() {
        let n = client.read(&mut chunk)?;
        if n == 0 {
            return Err(bad("the stream ended inside the HTTP/2 preface"));
        }
        early.extend_from_slice(&chunk[..n]);
    }
    if !early.starts_with(H2_PREFACE_TAIL) {
        return Err(bad("not an HTTP/2 connection preface"));
    }
    let frames = early.split_off(H2_PREFACE_TAIL.len());
    let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, front.grpc_upstream))?;
    upstream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")?;
    let (up_writer, client_reader) = (upstream.try_clone()?, client.try_clone()?);
    let dispatcher = front
        .bearer
        .as_ref()
        .filter(|_| front.acts_grpc)
        .map(|token| format!("Bearer {token}"));
    let field = front
        .bearer
        .as_ref()
        .map(|token| hpack_field("authorization", &format!("Bearer {token}")));
    std::thread::spawn(move || {
        let carried = match (dispatcher, field) {
            (Some(bound), _) => acts_grpc::carry(client_reader, up_writer, frames, &bound),
            (None, Some(field)) => inject_h2(client_reader, up_writer, frames, &field),
            (None, None) => pipe(client_reader, up_writer, &frames),
        };
        if let Err(e) = carried {
            eprintln!("a2a: HTTP/2 front: {e}");
        }
    });
    let carried = io::copy(&mut upstream, &mut client).map(|_| ());
    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    carried
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_front_preserves_an_unrecognized_authorization_without_adding_another() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("upstream");
        let port = listener.local_addr().expect("address").port();
        let front = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("front");
        let address = front.local_addr().expect("address");
        serve(
            front,
            Front {
                upstream: port,
                grpc_upstream: port,
                bearer: Some("bound-test-value".into()),
                replace_authorization: true,
                acts_grpc: true,
                card: None,
                corrupt_version: false,
            },
        );
        let mut client = TcpStream::connect(address).expect("client");
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .expect("preface");
        let field = hpack_field("authorization", "Bearer other-test-value");
        let mut headers = vec![
            0,
            0,
            field.len() as u8,
            H2_HEADERS,
            H2_END_HEADERS,
            0,
            0,
            0,
            1,
        ];
        headers.extend_from_slice(&field);
        client.write_all(&headers).expect("headers");
        client.shutdown(Shutdown::Write).expect("finish");
        let (mut upstream, _) = listener.accept().expect("upstream connection");
        upstream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut wire = Vec::new();
        upstream.read_to_end(&mut wire).expect("request");
        assert_eq!(wire.get(24..), Some(headers.as_slice()));
    }
}

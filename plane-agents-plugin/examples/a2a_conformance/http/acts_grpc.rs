// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Translate the pinned ACTS dispatcher's ordinary fixture identity to this deployment's
//! audience-bound credential. Missing, conflicting and unrecognized identities pass through.

use super::{bad, hpack_int, H2_CONTINUATION, H2_END_HEADERS, H2_HEADERS, H2_PADDED, HEAD_CAP};
use httlib_hpack::Decoder;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};

// SHA-256 of the full Authorization value used by build_dispatcher in a2a-itk at 604239c6.
const DISPATCH_AUTH: &str = "60cd888de9db554b93b3ed743841fdce4b53fea16b2ebd5c7ff331304182b86a";
const MAX_FRAME: usize = 16384;
const PRIORITY: u8 = 0x20;

struct Http2Frame {
    head: [u8; 9],
    payload: Vec<u8>,
}

impl Http2Frame {
    fn read(input: &mut impl Read) -> io::Result<Option<Self>> {
        let mut head = [0; 9];
        if input.read(&mut head[..1])? == 0 {
            return Ok(None);
        }
        input.read_exact(&mut head[1..])?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0; len];
        input.read_exact(&mut payload)?;
        Ok(Some(Self { head, payload }))
    }

    fn fragment(&self) -> io::Result<&[u8]> {
        if self.head[3] == H2_CONTINUATION {
            return Ok(&self.payload);
        }
        let flags = self.head[4];
        let padded = flags & H2_PADDED != 0;
        let start = usize::from(padded) + if flags & PRIORITY != 0 { 5 } else { 0 };
        let padding = if padded {
            usize::from(
                *self
                    .payload
                    .first()
                    .ok_or_else(|| bad("missing HEADERS padding length"))?,
            )
        } else {
            0
        };
        self.payload
            .get(start..self.payload.len().saturating_sub(padding))
            .ok_or_else(|| bad("invalid HEADERS fragment"))
    }
}

fn translate(
    block: &mut Vec<u8>,
    decoder: &mut Decoder<'_>,
    bound: &[u8],
    expected: &str,
) -> io::Result<Vec<u8>> {
    // Each outbound field uses a literal, so downstream never refers to the client's dynamic table.
    let resize = block.first().is_some_and(|byte| byte & 0xe0 == 0x20);
    let mut fields = Vec::new();
    let mut size = 0;
    let mut next = Vec::with_capacity(1);
    while !block.is_empty() {
        decoder
            .decode_exact(block, &mut next)
            .map_err(|_| bad("invalid ACTS HPACK block"))?;
        if let Some((name, value, flags)) = next.pop() {
            size += name.len() + value.len() + 32;
            if size > HEAD_CAP {
                return Err(bad("ACTS header list too large"));
            }
            fields.push((name, value, flags));
        }
    }
    let single = fields
        .iter()
        .filter(|(name, _, _)| name.as_slice() == b"authorization")
        .count()
        == 1;
    let mut bytes = Vec::new();
    if resize {
        bytes.push(0x20);
    }
    for (name, value, flags) in fields {
        let replace = single
            && name.as_slice() == b"authorization"
            && super::super::sha256_hex(&value) == expected;
        let value = if replace { bound } else { &value };
        bytes.push(if replace || flags & Decoder::NEVER_INDEXED != 0 {
            0x10
        } else {
            0
        });
        for text in [name.as_slice(), value] {
            hpack_int(&mut bytes, text.len());
            bytes.extend_from_slice(text);
        }
    }
    Ok(bytes)
}

fn headers(out: &mut impl Write, mut head: [u8; 9], block: &[u8]) -> io::Result<()> {
    head[4] &= 1; // END_STREAM belongs to the opening HEADERS only.
    let mut chunks = block.chunks(MAX_FRAME).peekable();
    loop {
        let chunk = chunks.next().unwrap_or_default();
        let len = (chunk.len() as u32).to_be_bytes();
        head[..3].copy_from_slice(&len[1..]);
        if chunks.peek().is_none() {
            head[4] |= H2_END_HEADERS;
        }
        out.write_all(&head)?;
        out.write_all(chunk)?;
        if chunks.peek().is_none() {
            return Ok(());
        }
        head[3] = H2_CONTINUATION;
        head[4] = 0;
    }
}

pub(super) fn carry(
    client: TcpStream,
    mut upstream: TcpStream,
    early: Vec<u8>,
    bound: &str,
) -> io::Result<()> {
    let mut input = io::Cursor::new(early).chain(client);
    let mut decoder = Decoder::default();
    while let Some(mut frame) = Http2Frame::read(&mut input)? {
        if frame.head[3] != H2_HEADERS {
            upstream.write_all(&frame.head)?;
            upstream.write_all(&frame.payload)?;
            continue;
        }
        let head = frame.head;
        let mut block = Vec::new();
        loop {
            let fragment = frame.fragment()?;
            if fragment.len() > HEAD_CAP - block.len() {
                return Err(bad("ACTS header block too large"));
            }
            block.extend_from_slice(fragment);
            if frame.head[4] & H2_END_HEADERS != 0 {
                break;
            }
            frame =
                Http2Frame::read(&mut input)?.ok_or_else(|| bad("incomplete ACTS header block"))?;
            if frame.head[3] != H2_CONTINUATION || frame.head[5..] != head[5..] {
                return Err(bad("invalid ACTS continuation"));
            }
        }
        let encoded = translate(&mut block, &mut decoder, bound.as_bytes(), DISPATCH_AUTH)?;
        headers(&mut upstream, head, &encoded)?;
    }
    upstream.shutdown(Shutdown::Write)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::hpack_field;

    #[test]
    fn only_the_ordinary_fixture_identity_is_translated() {
        let ordinary = "Bearer ordinary-test-value";
        let bound = b"Bearer bound-test-value";
        let expected = crate::sha256_hex(ordinary.as_bytes());
        for (values, translated) in [
            (vec![ordinary], vec![bound.as_slice()]),
            (vec![], vec![]),
            (vec!["invalid"], vec![b"invalid".as_slice()]),
            (
                vec![ordinary, "other"],
                vec![ordinary.as_bytes(), b"other".as_slice()],
            ),
        ] {
            let mut input = vec![0x83]; // indexed :method POST
            for value in values {
                input.extend(hpack_field("authorization", value));
            }
            let mut output = translate(&mut input, &mut Decoder::default(), bound, &expected)
                .expect("translate headers");
            let mut decoded = Vec::new();
            Decoder::default()
                .decode(&mut output, &mut decoded)
                .expect("headers");
            let authorization: Vec<_> = decoded
                .iter()
                .filter(|(name, _, _)| name.as_slice() == b"authorization")
                .map(|(_, value, _)| value.as_slice())
                .collect();
            assert_eq!(authorization, translated);
        }
    }
}

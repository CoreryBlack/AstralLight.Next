use super::{Address, Custody, Error, Instance, Roster};
use crate::{book::PART, network::unix_ms, signed::frame};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const DOMAIN: &[u8] = b"astral/body/transfer/v3\0";
pub(super) const LIMIT: usize = PART + 8 * 1024;
const HEADER_LIMIT: usize = 8 * 1024;
pub(super) const MAX_SPAN: usize = 16;
pub(super) const FANOUT: usize = 4;
pub(super) type Target = (Instance, Uuid);

// Keep each part independently verifiable and repairable. The uncompressed
// slice, not its encoding, is bound into the complete address and receipt.
fn append_chunk(frame: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > PART * MAX_SPAN {
        return Err(Error::Invalid);
    }
    if bytes.len() >= 256 {
        let compact = miniz_oxide::deflate::compress_to_vec(bytes, 1);
        if compact.len() < bytes.len() && compact.len() <= PART {
            // The signed first byte is the exact number of consecutive
            // logical parts. The final length follows from offset and size.
            frame.push(bytes.len().div_ceil(PART) as u8);
            frame.extend_from_slice(&compact);
            return Ok(());
        }
    }
    if bytes.len() > PART {
        return Err(Error::Capacity);
    }
    frame.push(0);
    frame.extend_from_slice(bytes);
    Ok(())
}

fn read_chunk(bytes: &[u8], expected: usize) -> Result<Vec<u8>, Error> {
    use miniz_oxide::inflate::{
        core::{
            decompress, inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF, DecompressorOxide,
        },
        TINFLStatus,
    };
    if !(1..=PART * MAX_SPAN).contains(&expected) {
        return Err(Error::Invalid);
    }
    match bytes.split_first() {
        Some((0, raw)) if raw.len() == expected && expected <= PART => Ok(raw.to_vec()),
        Some((&span, packed))
            if usize::from(span) == expected.div_ceil(PART)
                && (1..=PART).contains(&packed.len())
                && packed.len() < expected
                && expected >= 256 =>
        {
            // No size is taken from the stream. Check the final block, the
            // complete input, and the exact offset-derived output length.
            let mut out = vec![0; expected + 1];
            let (status, consumed, written) = decompress(
                &mut DecompressorOxide::new(),
                packed,
                &mut out,
                0,
                TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
            );
            if status != TINFLStatus::Done || consumed != packed.len() || written != expected {
                return Err(Error::Invalid);
            }
            out.truncate(expected);
            Ok(out)
        }
        _ => Err(Error::Invalid),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Packet {
    Chunk {
        pull: bool,
        offset: u32,
        #[serde(skip)]
        bytes: Vec<u8>,
    },
    /// Empty only for the original read. A repair names exact part indexes.
    Fetch {
        parts: Vec<u16>,
    },
    Probe {
        round: u8,
    },
    Need {
        round: u8,
        parts: Vec<u16>,
    },
    Stored(Custody),
    Missing,
    Window,
    WindowPassed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Transfer {
    cluster: crate::Fingerprint,
    pub sender: Instance,
    pub target: Instance,
    pub copies: Vec<Target>,
    pub at: u64,
    pub nonce: Uuid,
    pub address: Address,
    pub packet: Packet,
}

impl Transfer {
    pub fn new(
        cluster: crate::Fingerprint,
        sender: Instance,
        target: Instance,
        nonce: Uuid,
        address: Address,
        packet: Packet,
    ) -> Result<Self, Error> {
        Ok(Self {
            cluster,
            sender,
            target,
            copies: Vec::new(),
            nonce,
            address,
            packet,
            at: unix_ms()?,
        })
    }
    pub fn encode(&self, signer: &SigningKey) -> Result<Vec<u8>, Error> {
        frame::encode_with(DOMAIN, LIMIT, self.sender.node, signer, |out| {
            let start = out.len();
            out.extend_from_slice(&[0, 0]);
            serde_json::to_writer(&mut *out, self).map_err(|_| Error::Invalid)?;
            let len = out.len() - start - 2;
            if len > HEADER_LIMIT {
                return Err(Error::Capacity);
            }
            out[start..start + 2].copy_from_slice(&(len as u16).to_be_bytes());
            if let Packet::Chunk { bytes, .. } = &self.packet {
                append_chunk(out, bytes)?;
            }
            Ok(())
        })
    }
    pub fn decode(bytes: &[u8], roster: &Roster, me: Instance, now: u64) -> Result<Self, Error> {
        let (sender, payload) = frame::verify(DOMAIN, LIMIT, bytes, roster)?;
        let (len, rest) = payload.split_first_chunk::<2>().ok_or(Error::Invalid)?;
        let len = usize::from(u16::from_be_bytes(*len));
        if len > HEADER_LIMIT {
            return Err(Error::Invalid);
        }
        let (header, data) = rest.split_at_checked(len).ok_or(Error::Invalid)?;
        let mut m: Self = serde_json::from_slice(header).map_err(|_| Error::Invalid)?;
        if sender != m.sender.node
            || m.cluster != roster.cluster
            || me.node == sender
            || !m.address.valid()
            || m.at.abs_diff(now) >= 60_000
            || m.nonce.is_nil()
        {
            return Err(Error::Invalid);
        }
        // Broker headers only route a frame. Every receiving instance must
        // find its own boot and transfer in the signed destination list.
        if !m.copies.is_empty() {
            if m.copies.len() >= FANOUT
                || !matches!(m.packet, Packet::Chunk { pull: false, .. } | Packet::Window)
                || m.target.node == sender
                || !roster.members.contains_key(&m.target.node)
            {
                return Err(Error::Invalid);
            }
            let mut prior = m.target.node;
            for (peer, id) in m.copies.drain(..) {
                if peer.node <= prior
                    || peer.node == sender
                    || id.is_nil()
                    || !roster.members.contains_key(&peer.node)
                {
                    return Err(Error::Invalid);
                }
                prior = peer.node;
                if me == peer {
                    m.target = peer;
                    m.nonce = id;
                }
            }
        }
        if m.target != me {
            return Err(Error::Invalid);
        }
        let valid_selection = |parts: &[u16]| {
            let count = (m.address.size as usize).div_ceil(PART);
            parts.len() <= count
                && parts.last().is_none_or(|&last| usize::from(last) < count)
                && parts.windows(2).all(|p| p[0] < p[1])
        };
        if !data.is_empty() && !matches!(&m.packet, Packet::Chunk { .. }) {
            return Err(Error::Invalid);
        }
        match &mut m.packet {
            Packet::Fetch { parts } if !valid_selection(parts) => return Err(Error::Invalid),
            Packet::Probe { round }
                if m.address.origin != m.sender || !(1..=super::REPAIRS).contains(round) =>
            {
                return Err(Error::Invalid)
            }
            Packet::Need { round, parts }
                if m.address.origin != me
                    || !(1..=super::REPAIRS).contains(round)
                    || parts.is_empty()
                    || !valid_selection(parts) =>
            {
                return Err(Error::Invalid)
            }
            Packet::Chunk {
                pull,
                offset,
                bytes,
            } => {
                let left = (m.address.size as usize)
                    .checked_sub(*offset as usize)
                    .ok_or(Error::Invalid)?;
                if !(*offset as usize).is_multiple_of(PART)
                    || left == 0
                    || (!*pull && m.address.origin != m.sender)
                {
                    return Err(Error::Invalid);
                }
                let span = usize::from(*data.first().ok_or(Error::Invalid)?).max(1);
                *bytes = read_chunk(data, left.min(span * PART))?;
            }
            Packet::Stored(c) if c.holder != m.sender || m.address.origin != me => {
                return Err(Error::Invalid)
            }
            _ => {}
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_runs_are_bounded_and_cannot_cover_unlisted_parts() {
        let payload = vec![55; MAX_SPAN * PART - 3];
        let mut frame = Vec::new();
        append_chunk(&mut frame, &payload).unwrap();
        assert_eq!(frame[0] as usize, MAX_SPAN);
        assert!(frame.len() < PART);
        assert_eq!(read_chunk(&frame, payload.len()).unwrap(), payload);
        assert!(read_chunk(&frame, payload.len() - 1).is_err());
        assert!(read_chunk(&frame, payload.len() + 1).is_err());
        frame[0] -= 1;
        assert!(read_chunk(&frame, payload.len()).is_err());
        let mut out = vec![];
        let raw = super::super::uncompressed_fixture(2 * PART).collect::<Vec<_>>();
        assert_eq!(append_chunk(&mut out, &raw), Err(Error::Capacity));
        assert!(out.is_empty());
        assert!(append_chunk(&mut out, &vec![5; MAX_SPAN * PART + 1]).is_err());
    }

    #[test]
    fn body_codec_rejects_truncated_trailing_and_overlong_blocks() {
        let mut compressed = Vec::new();
        append_chunk(&mut compressed, &vec![91; PART]).unwrap();
        assert_eq!(compressed[0], 1);
        assert!(read_chunk(&compressed, PART - 1).is_err());
        assert!(read_chunk(&compressed, PART + 1).is_err());
        assert!(read_chunk(&compressed[..compressed.len() / 2], PART).is_err());
        compressed.push(7);
        assert!(read_chunk(&compressed, PART).is_err());
        for invalid in [&[][..], &[2, 4], &[0, 1, 2], &[1, 3]] {
            assert!(read_chunk(invalid, 1).is_err());
        }
        assert_eq!(read_chunk(&[0, 93], 1).unwrap(), [93]);
    }
}

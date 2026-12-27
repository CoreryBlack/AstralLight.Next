//! One byte string per RabbitMQ message. Authenticate the exact bytes
//! before decoding its payload, without quoting and reserializing it.
use super::{Error, Roster, Signer, SigningKey};
use serde::{de::DeserializeOwned, Serialize};

const SIGNATURE: usize = 64;

pub(crate) fn encode(
    domain: &[u8],
    limit: usize,
    from: u64,
    payload: &impl Serialize,
    key: &SigningKey,
) -> Result<Vec<u8>, Error> {
    encode_with(domain, limit, from, key, |frame| {
        serde_json::to_writer(frame, payload).map_err(|_| Error::Invalid)
    })
}

pub(crate) fn encode_with(
    domain: &[u8],
    limit: usize,
    from: u64,
    key: &SigningKey,
    append: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let mut frame = vec![0; SIGNATURE];
    frame.extend_from_slice(domain);
    frame.extend_from_slice(&from.to_be_bytes());
    append(&mut frame)?;
    if frame.len() > limit {
        return Err(Error::Capacity);
    }
    let signature = key.sign(&frame[SIGNATURE..]);
    frame[..SIGNATURE].copy_from_slice(&signature.to_bytes());
    Ok(frame)
}

pub(crate) fn decode<T: DeserializeOwned>(
    domain: &[u8],
    limit: usize,
    bytes: &[u8],
    roster: &Roster,
) -> Result<(u64, T), Error> {
    let (node, data) = verify(domain, limit, bytes, roster)?;
    serde_json::from_slice(data)
        .map(|msg| (node, msg))
        .map_err(|_| Error::Invalid)
}

pub(crate) fn verify<'a>(
    domain: &[u8],
    limit: usize,
    bytes: &'a [u8],
    roster: &Roster,
) -> Result<(u64, &'a [u8]), Error> {
    if bytes.len() > limit {
        return Err(Error::Capacity);
    }
    let (signature, signed) = bytes.split_at_checked(SIGNATURE).ok_or(Error::Invalid)?;
    let (sender, data) = signed
        .strip_prefix(domain)
        .and_then(|rest| rest.split_at_checked(8))
        .ok_or(Error::Invalid)?;
    let node = u64::from_be_bytes(sender.try_into().map_err(|_| Error::Invalid)?);
    roster.verify(node, signed, signature)?;
    Ok((node, data))
}

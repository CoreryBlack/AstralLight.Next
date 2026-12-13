//! Structural confirmation references, not approval or policy evidence.
use std::{collections::BTreeSet, time::Instant};

use astral_types::unified_authorization::parse_confirmation_time;

use super::{
    contains, family, parse_id, tick, version_key, CandidateContentImage, ContentFamily as F,
    Error, Id, Reader,
};

pub(super) fn validate(
    image: &CandidateContentImage,
    changes: &CandidateContentImage,
    deadline: Instant,
) -> Result<(), Error> {
    let mut live_bindings = BTreeSet::<Id>::new();
    for kind in [F::BindingConfirmations, F::RuleSetConfirmations] {
        for (key, value) in family(changes, kind)? {
            tick(deadline)?;
            parse_id(key)?;
            let mut r = Reader::new(value, kind)?;
            let binding = if kind == F::BindingConfirmations {
                Some(r.id()?)
            } else {
                None
            };
            let rule = r.id()?;
            let confirmer = r.id()?;
            let version = r.field(255)?;
            r.field(64 * 1024)?; // Original scope, retained verbatim.
            r.field(255)?; // Stable operation identity bytes.
            let confirmed = parse_confirmation_time(r.field(255)?).ok_or(Error::Inconsistent)?;
            let revoker = match r.byte()? {
                0 => None,
                1 => {
                    let at =
                        i64::from_be_bytes(r.take(8)?.try_into().map_err(|_| Error::Inconsistent)?);
                    if at < confirmed {
                        return Err(Error::Inconsistent);
                    }
                    Some(r.id()?)
                }
                _ => return Err(Error::Inconsistent),
            };
            r.end()?;
            if !contains(image, F::Users, &confirmer)
                || revoker.is_some_and(|id| !contains(image, F::Users, &id))
                || image
                    .get(F::RuleSetVersions, &version_key(&rule, version))
                    .is_none()
            {
                return Err(Error::Inconsistent);
            }
            if let Some(binding) = binding {
                let bytes = image
                    .get(F::Bindings, &binding)
                    .ok_or(Error::Inconsistent)?;
                let mut binding_row = Reader::new(bytes, F::Bindings)?;
                binding_row.id()?; // user card
                if binding_row.id()? != rule {
                    return Err(Error::Inconsistent);
                }
                if revoker.is_none() && !live_bindings.insert(binding) {
                    return Err(Error::Inconsistent);
                }
            }
        }
    }
    Ok(())
}

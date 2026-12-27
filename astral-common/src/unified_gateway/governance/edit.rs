//! Canonical, server-derived whole rule-set intent. Its content digest
//! deliberately excludes operation IDs, the submitting user and transport
//! timestamps. These are separately bound by the signed request and receipt.
use super::{
    digest, AuthorizationId as Id, GovernanceAction, GovernanceBatch,
    UnifiedGovernanceRequestError as Error,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Confirmation {
    chosen_digest: String,
    supersedes_operation_id: Option<Id>,
    resolution: Option<Resolution>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Resolution {
    conflict_epoch: u64,
    candidate_set_digest: String,
    release_ids: Vec<Id>,
}

#[derive(Clone, Debug)]
pub struct WholeRuleSetEdit {
    pub rule_set: Id,
    pub base: [u8; 32],
    pub scope: [u8; 32],
    pub chosen: [u8; 32],
    pub supersedes: Option<Id>,
    pub resolution: Option<EditResolution>,
}
#[derive(Clone, Debug)]
pub struct EditResolution {
    pub epoch: u64,
    pub candidates: [u8; 32],
    pub release: Vec<Id>,
}

fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"astral/governance/whole-set/2\0");
    h.update(domain);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

pub(super) fn bind(
    batch: &GovernanceBatch,
    confirmed: Option<Confirmation>,
) -> Result<Option<WholeRuleSetEdit>, Error> {
    let standalone = match batch.changes() {
        [change]
            if matches!(
                change.draft().action,
                GovernanceAction::ReplaceRuleSetVersion { .. }
            ) =>
        {
            change.draft()
        }
        _ if confirmed.is_some() => return Err(Error::InvalidBatch),
        _ => return Ok(None),
    };
    let GovernanceAction::ReplaceRuleSetVersion {
        rule_set_id,
        version,
        confirmation,
    } = &standalone.action
    else {
        return Err(Error::InvalidBatch);
    };
    let previous = standalone
        .expected_rule_set
        .as_ref()
        .ok_or(Error::InvalidBatch)?;
    let base = hash(
        b"base",
        &[
            standalone.target_tenant_id.as_bytes(),
            rule_set_id.as_bytes(),
            &previous.generation.get().to_be_bytes(),
            &previous.current_version,
            &previous.current_hash,
        ],
    );
    let scope = hash(
        b"scope",
        &[
            standalone.target_tenant_id.as_bytes(),
            rule_set_id.as_bytes(),
            &confirmation.affected_scope,
        ],
    );
    let rules = version
        .rules()
        .to_json_bytes()
        .map_err(|_| Error::InvalidBatch)?;
    let chosen = hash(b"choice", &[&base, &scope, version.version(), &rules]);
    let mut edit = WholeRuleSetEdit {
        rule_set: *rule_set_id,
        base,
        scope,
        chosen,
        supersedes: None,
        resolution: None,
    };
    if let Some(confirmed) = confirmed {
        if digest(&confirmed.chosen_digest)? != chosen
            || (confirmed.supersedes_operation_id.is_none() && confirmed.resolution.is_none())
            || confirmed
                .supersedes_operation_id
                .is_some_and(|id| id == batch.batch_id() || id.as_bytes() == &[0; 16])
        {
            return Err(Error::InvalidBatch);
        }
        edit.supersedes = confirmed.supersedes_operation_id;
        if let Some(view) = confirmed.resolution {
            let ids = view.release_ids;
            if ids.is_empty()
                || ids.len() > 1024
                || ids.windows(2).any(|w| w[0] >= w[1])
                || ids
                    .iter()
                    .any(|id| *id == batch.batch_id() || id.as_bytes() == &[0; 16])
                || view.conflict_epoch == 0
            {
                return Err(Error::InvalidBatch);
            }
            edit.resolution = Some(EditResolution {
                epoch: view.conflict_epoch,
                candidates: digest(&view.candidate_set_digest)?,
                release: ids,
            });
        }
    }
    Ok(Some(edit))
}

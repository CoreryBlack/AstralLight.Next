//! Signed, instance-bound observations. Replaying a lost RPC may only
//! acknowledge the original observation. It never runs the business command.
use super::Cluster;
use crate::{Book, Command, EntryStatus, Error, Fingerprint, Id, Instance};
use std::time::Duration;

#[derive(Clone, Copy)]
enum Evidence {
    Drain(Fingerprint, crate::EffectDrain),
    Install {
        proof: Fingerprint,
        result: Fingerprint,
        edit_outcome: Option<crate::EditOutcome>,
    },
}

impl Evidence {
    fn record(self, op: Id) -> Command {
        match self {
            Self::Drain(proposal, effects) => Command::Drained {
                op,
                proposal,
                effects,
            },
            Self::Install {
                proof,
                result,
                edit_outcome,
            } => Command::Applied {
                op,
                proof,
                result,
                edit_outcome,
            },
        }
    }
    /// `true` means no more acknowledgement is needed. A terminal
    /// disposition is not a drain proof for another attempt.
    fn settled(self, b: &Book, local: Instance, op: Id) -> Result<bool, Error> {
        let r = b.receipt(op).ok_or(Error::Isolated)?;
        if !b.admitted(local) || r.divergence.is_some() {
            return Err(Error::Isolated);
        }
        match self {
            Self::Drain(proposal, _) if r.proposal == proposal => {
                Ok(r.status.terminal() || b.drained_by(op, local))
            }
            Self::Install {
                proof,
                result,
                edit_outcome,
            } if r.edit_outcome == edit_outcome
                && r.installation == Some(proof)
                && r.result.is_none_or(|got| got == result) =>
            {
                match r.status {
                    EntryStatus::Activated(_) if r.result == Some(result) => Ok(true),
                    EntryStatus::Decided(_) => Ok(b.installed_by(op, local)),
                    _ => Err(Error::Conflict),
                }
            }
            _ => Err(Error::Conflict),
        }
    }
}
impl Cluster {
    pub(crate) async fn acknowledge_drain(
        &self,
        op: Id,
        proposal: Fingerprint,
        effects: crate::EffectDrain,
    ) -> Result<(), Error> {
        let b = self.book();
        if !Evidence::Drain(proposal, effects).settled(&b, self.instance(), op)? {
            self.ensure_content(&b, op).await?;
        }
        self.acknowledge(op, Evidence::Drain(proposal, effects))
            .await
    }
    pub async fn acknowledge_install(
        &self,
        op: Id,
        proof: Fingerprint,
        result: Fingerprint,
        edit_outcome: Option<crate::EditOutcome>,
    ) -> Result<(), Error> {
        self.acknowledge(
            op,
            Evidence::Install {
                proof,
                result,
                edit_outcome,
            },
        )
        .await
    }
    async fn acknowledge(&self, op: Id, evidence: Evidence) -> Result<(), Error> {
        let local = self.instance();
        // Always submit the first authentic observation, even if it
        // disagrees. The replicated book records divergence permanently.
        for _ in 0..2 {
            match self.propose(evidence.record(op)).await {
                Ok(_) => return Ok(()),
                Err(Error::Pending | Error::Conflict | Error::Unknown | Error::Transport) => {}
                Err(e) => return Err(e),
            }
            // A missing reply is not permission to repeat. Verify a
            // linearizable prefix, allowing for an in-progress election.
            let mut verified = None;
            for delay in [0, 200, 700] {
                if !self.streaming() {
                    return Err(Error::Isolated);
                }
                tokio::time::sleep(Duration::from_millis(delay)).await;
                if let Ok(state) = self.barrier().await {
                    verified = Some(state);
                    break;
                }
            }
            let prefix = verified.ok_or(Error::Unknown)?;
            if evidence.settled(&prefix, local, op)? {
                return Ok(());
            }
        }
        Err(Error::Unknown)
    }
}

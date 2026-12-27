//! Cold facts are never accepted as command, authorization, or install proof.
//! A deterministic id survives new AMQP channels and a different custodian.
//! The outer attestation identifies the actual transmitter, not the actor.
use crate::{book::Address, EntryStatus, Error, Fingerprint, Id, Proposal, Roster};
use astral_types::unified_authorization::SensitiveReadAuditIntent;
use ed25519_dalek::{Signer, SigningKey};
use lapin::{
    options::QueueDeclareOptions,
    types::{AMQPValue, FieldTable},
    Channel, Connection,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub(crate) const CHUNK: usize = 256 * 1024;
const VERSION: &str = "astral.generation.archive.v3";
const MAX_FRAME: usize = 1024 * 1024;

pub(crate) fn queue(cluster: Fingerprint) -> String {
    format!("{}.{}", VERSION, hex::encode(cluster))
}
pub(crate) fn witness_queue(cluster: Fingerprint) -> String {
    format!("{}.witness", queue(cluster))
}
pub(crate) async fn channel(
    connection: &Connection,
    cluster: Fingerprint,
) -> Result<Channel, Error> {
    let channel = connection
        .create_channel()
        .await
        .map_err(|_| Error::Transport)?;
    let mut args = FieldTable::default();
    args.insert(
        "x-queue-type".into(),
        AMQPValue::LongString("quorum".into()),
    );
    args.insert(
        "x-overflow".into(),
        AMQPValue::LongString("reject-publish".into()),
    );
    args.insert(
        "x-max-length-bytes".into(),
        AMQPValue::LongInt(512 * 1024 * 1024),
    );
    // Never depend on a broker-version-specific interpretation of an
    // unlimited delivery count. Preserve exhausted deliveries in a separate
    // quorum queue, with reliable dead lettering and no automatic replay.
    let parked = format!("{}.quarantine", queue(cluster));
    channel
        .queue_declare(
            parked.clone().into(),
            QueueDeclareOptions {
                durable: true,
                ..Default::default()
            },
            args.clone(),
        )
        .await
        .map_err(|_| Error::Transport)?;
    args.insert("x-delivery-limit".into(), AMQPValue::LongInt(12));
    args.insert(
        "x-dead-letter-exchange".into(),
        AMQPValue::LongString("".into()),
    );
    args.insert(
        "x-dead-letter-routing-key".into(),
        AMQPValue::LongString(parked.into()),
    );
    args.insert(
        "x-dead-letter-strategy".into(),
        AMQPValue::LongString("at-least-once".into()),
    );
    for destination in [queue(cluster), witness_queue(cluster)] {
        channel
            .queue_declare(
                destination.into(),
                QueueDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                args.clone(),
            )
            .await
            .map_err(|_| Error::Transport)?;
    }
    Ok(channel)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Fact {
    cluster: Fingerprint,
    operation: Id,
    proposal: Fingerprint,
    position: u64,
    payload: Payload,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Payload {
    Drain {
        instance: crate::Instance,
        effects: crate::EffectDrain,
    },
    Effect {
        instance: crate::Instance,
        key: Fingerprint,
        sequence: u64,
        dependencies: Fingerprint,
        committed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dispatch: Option<Box<crate::recovery::Dispatch>>,
    },
    ReadAudit(Box<SensitiveReadAuditIntent>),
    DenyAudit(Box<policy_engine::UnifiedDenyAuditIntent>),
    IdentityAudit {
        user: Id,
        credential: Id,
        discovery: bool,
        commitment: Fingerprint,
        at: i64,
    },
    Opened(Box<crate::signed::Record>),
    Intent {
        plan: Box<Proposal>,
        address: Address,
    },
    Part {
        address: Address,
        index: u32,
        #[serde(with = "crate::book::binary")]
        bytes: Vec<u8>,
    },
    Blocked {
        drain: Fingerprint,
    },
    Decided,
    Terminal {
        status: EntryStatus,
        result: Option<Fingerprint>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    schema_version: u8,
    message_id: String,
    trace_id: Id,
    source: u64,
    kind: String,
    message_type: String,
    payload: Fact,
    signature: Vec<u8>,
}

impl Fact {
    pub(crate) fn new(
        cluster: Fingerprint,
        operation: Id,
        proposal: Fingerprint,
        position: u64,
        payload: Payload,
    ) -> Self {
        Self {
            cluster,
            operation,
            proposal,
            position,
            payload,
        }
    }
    pub(crate) fn denial(
        cluster: Fingerprint,
        position: u64,
        intent: &policy_engine::UnifiedDenyAuditIntent,
    ) -> Result<Self, Error> {
        let payload = Payload::DenyAudit(Box::new(intent.clone()));
        let proposal =
            Sha256::digest(serde_json::to_vec(&payload).map_err(|_| Error::Invalid)?).into();
        Ok(Self::new(
            cluster,
            intent.audit_id,
            proposal,
            position,
            payload,
        ))
    }
    pub(crate) fn identity_audit(
        cluster: Fingerprint,
        position: u64,
        operation: Id,
        action: (Id, Id, bool, Fingerprint, i64),
    ) -> Result<Self, Error> {
        let (user, credential, discovery, commitment, at) = action;
        let payload = Payload::IdentityAudit {
            user,
            credential,
            discovery,
            commitment,
            at,
        };
        let proof =
            Sha256::digest(serde_json::to_vec(&payload).map_err(|_| Error::Invalid)?).into();
        Ok(Self::new(cluster, operation, proof, position, payload))
    }
    pub(crate) fn read_audit(
        cluster: Fingerprint,
        position: u64,
        intent: SensitiveReadAuditIntent,
    ) -> Result<Self, Error> {
        let commitment = Self::audit_digest(&intent)?;
        let fact = Self::new(
            cluster,
            intent.input.audit_id,
            commitment,
            position,
            Payload::ReadAudit(Box::new(intent)),
        );
        if !fact.valid() {
            return Err(Error::Invalid);
        }
        Ok(fact)
    }
    fn audit_digest(a: &SensitiveReadAuditIntent) -> Result<Fingerprint, Error> {
        Ok(Sha256::digest(serde_json::to_vec(a).map_err(|_| Error::Invalid)?).into())
    }
    pub(crate) fn is_read_audit(&self, cluster: Fingerprint) -> bool {
        self.cluster == cluster
            && matches!(
                self.payload,
                Payload::Drain { .. }
                    | Payload::Effect { .. }
                    | Payload::ReadAudit(_)
                    | Payload::IdentityAudit { .. }
                    | Payload::DenyAudit(_)
            )
            && self.valid()
    }
    fn label(&self) -> &'static str {
        match &self.payload {
            Payload::Drain { .. } => "EFFECT_DRAIN",
            Payload::Effect { committed, .. } => match committed {
                None => "EFFECT_INTENT",
                Some(true) => "EFFECT_COMMIT",
                Some(false) => "EFFECT_ABORT",
            },
            Payload::DenyAudit(_) => "DENIED",
            Payload::ReadAudit(_) => "READ_ATTEMPT",
            Payload::IdentityAudit { discovery, .. } => {
                if *discovery {
                    "CARD_OPTIONS"
                } else {
                    "ISSUED"
                }
            }
            Payload::Opened(_) => "OPENED",
            Payload::Intent { .. } => "INTENT_RECORDED",
            Payload::Part { .. } => "CONTENT_PART",
            Payload::Blocked { .. } => "BLOCKED",
            Payload::Decided => "DECIDED",
            Payload::Terminal {
                status: EntryStatus::Activated(_),
                ..
            } => "ACTIVATED",
            Payload::Terminal { .. } => "DISPOSITION",
        }
    }
    fn part(&self) -> u32 {
        match &self.payload {
            Payload::Part { index, .. } => *index,
            // One signed slot per holder of this exact proposal. valid()
            // rejects non-canonical node numbers before storage or emission.
            Payload::Drain { instance, .. } => u32::try_from(instance.node).unwrap_or_default(),
            _ => 0,
        }
    }
    fn id(&self) -> Result<Fingerprint, Error> {
        let identity = (
            VERSION,
            self.cluster,
            self.operation,
            self.proposal,
            self.label(),
            self.part(),
            self.position,
        );
        Ok(Sha256::digest(serde_json::to_vec(&identity).map_err(|_| Error::Invalid)?).into())
    }
    fn canonical(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|_| Error::Invalid)
    }
    fn valid(&self) -> bool {
        let binds = |a: &Address| {
            a.valid() && a.op == self.operation && a.proposal == self.proposal && self.position == 0
        };
        match &self.payload {
            Payload::IdentityAudit {
                user,
                credential,
                commitment,
                at,
                ..
            } => {
                *at > 0
                    && user.as_bytes() != &[0; 16]
                    && credential.as_bytes() != &[0; 16]
                    && *commitment != [0; 32]
                    && self.position > 0
                    && serde_json::to_vec(&self.payload).is_ok_and(|bytes| {
                        Fingerprint::from(Sha256::digest(bytes)) == self.proposal
                    })
            }
            Payload::Drain { instance, effects } => {
                (1..=256).contains(&instance.node)
                    && effects.complete()
                    && self.position > 0
                    && self.proposal != [0; 32]
            }
            Payload::Effect {
                instance,
                key,
                sequence,
                dependencies,
                committed,
                dispatch,
            } => {
                matches!((committed, dispatch), (Some(_), None) | (None, Some(_)))
                    && dispatch.as_ref().is_none_or(|d| {
                        d.key() == *key && d.writer != [0; 32] && d.result_digest != [0; 32]
                    })
                    && instance.node > 0
                    && *sequence > 0
                    && *key != [0; 32]
                    && self.operation.as_bytes()[..] == key[..16]
                    && *dependencies != [0; 32]
                    && self.position > 0
                    && serde_json::to_vec(&self.payload).is_ok_and(|bytes| {
                        Fingerprint::from(Sha256::digest(bytes)) == self.proposal
                    })
            }
            Payload::DenyAudit(a) => {
                a.audit_id == self.operation
                    && a.decided_at > 0
                    && self.position > 0
                    && a.request_digest != [0; 32]
                    && a.evidence_digest != [0; 32]
                    && serde_json::to_vec(&self.payload).is_ok_and(|bytes| {
                        Fingerprint::from(Sha256::digest(bytes)) == self.proposal
                    })
            }
            Payload::ReadAudit(a) => {
                self.operation == a.input.audit_id
                    && self.position > 0
                    && a.created_at > 0
                    && a.input.valid()
                    && a.input.action == "read"
                    && matches!(a.input.resource.as_str(), "user_card" | "rule_set")
                    && Self::audit_digest(a).ok() == Some(self.proposal)
            }
            Payload::Opened(record) => {
                matches!(&record.command,crate::Command::Open{header,custody} if self.position>0 && record.by==header.origin && header.id==self.operation && custody.key.proposal==self.proposal && custody.key.binds(header))
            }
            Payload::Intent { plan, address } => binds(address) && address.binds(plan),
            Payload::Part {
                address,
                index,
                bytes,
            } => {
                let start = (*index as usize).checked_mul(CHUNK);
                binds(address)
                    && !bytes.is_empty()
                    && start
                        .and_then(|n| (address.size as usize).checked_sub(n))
                        .is_some_and(|n| bytes.len() == n.min(CHUNK))
            }
            Payload::Blocked { drain } => self.position > 0 && *drain != [0; 32],
            Payload::Decided => self.position > 0,
            Payload::Terminal { status, result } => {
                self.position > 0
                    && match *status {
                        EntryStatus::Activated(at) => {
                            at == self.position && result.is_some_and(|r| r != [0; 32])
                        }
                        EntryStatus::Aborted(at)
                        | EntryStatus::Satisfied(at)
                        | EntryStatus::Superseded(at) => at == self.position && result.is_none(),
                        _ => false,
                    }
            }
        }
    }
    fn signed_bytes(&self, source: u64) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(VERSION, source, self)).map_err(|_| Error::Invalid)
    }
    pub(crate) fn sign(self, node: u64, key: &SigningKey) -> Result<(String, Vec<u8>), Error> {
        if !self.valid() {
            return Err(Error::Invalid);
        }
        let id = hex::encode(self.id()?);
        let signature = key.sign(&self.signed_bytes(node)?).to_bytes().to_vec();
        let envelope = Envelope {
            schema_version: 3,
            message_id: id.clone(),
            trace_id: self.operation,
            source: node,
            kind: VERSION.to_owned(),
            message_type: self.label().to_owned(),
            payload: self,
            signature,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Invalid)?;
        if bytes.len() > MAX_FRAME {
            return Err(Error::Capacity);
        }
        Ok((id, bytes))
    }
}

/// Only the archive receiver can construct this type. Never replay a mutation
/// from it. A receipt or fragment is just one independently identified fact.
#[non_exhaustive]
pub struct VerifiedFact {
    pub cluster: Fingerprint,
    pub operation: Id,
    pub message: Fingerprint,
    pub digest: Fingerprint,
    pub proposal: Fingerprint,
    pub phase: &'static str,
    pub position: u64,
    pub part: u32,
    pub wire: Vec<u8>,
    pub read_audit: Option<Box<SensitiveReadAuditIntent>>,
}
impl VerifiedFact {
    pub(crate) fn dispatch(
        roster: &Roster,
        id: &str,
        wire: &[u8],
    ) -> Result<
        (
            Self,
            crate::Instance,
            Fingerprint,
            u64,
            crate::recovery::Dispatch,
        ),
        Error,
    > {
        let fact = Self::verify(roster, id, wire)?;
        let Payload::Effect {
            instance,
            key,
            sequence,
            committed: None,
            dispatch: Some(binding),
            ..
        } = serde_json::from_slice::<Envelope>(wire)
            .map_err(|_| Error::Invalid)?
            .payload
            .payload
        else {
            return Err(Error::Invalid);
        };
        Ok((fact, instance, key, sequence, *binding))
    }
    /// Verify both WAL facts for the same business dispatch. A positive
    /// result is historical evidence, never permission to execute the key.
    pub fn verify_effect(
        &self,
        roster: &Roster,
        outcome: &Self,
    ) -> Result<(crate::Instance, u64, bool), Error> {
        let decode = |f: &Self| -> Result<_, Error> {
            let v = Self::verify(roster, &hex::encode(f.message), &f.wire)?;
            if (v.operation, v.digest, v.position) != (f.operation, f.digest, f.position) {
                return Err(Error::Conflict);
            }
            let Payload::Effect {
                instance,
                key,
                sequence,
                dependencies,
                committed,
                ..
            } = serde_json::from_slice::<Envelope>(&f.wire)
                .map_err(|_| Error::Invalid)?
                .payload
                .payload
            else {
                return Err(Error::Invalid);
            };
            Ok(((instance, key, sequence, dependencies), committed))
        };
        let (intent, status) = decode(self)?;
        let (result, committed) = decode(outcome)?;
        if status.is_some() || intent != result || self.position > outcome.position {
            return Err(Error::Conflict);
        }
        Ok((intent.0, intent.2, committed.ok_or(Error::Invalid)?))
    }
    /// Recompute the T1 commitment from the signatures of the exact boots.
    /// The caller supplies the BLOCKED frame and only its holder frames.
    pub fn verify_drain<'a>(
        &self,
        roster: &Roster,
        frames: impl IntoIterator<Item = &'a VerifiedFact>,
    ) -> Result<Vec<(crate::Instance, crate::EffectDrain)>, Error> {
        let checked = |f: &VerifiedFact| -> Result<Fact, Error> {
            let v = Self::verify(roster, &hex::encode(f.message), &f.wire)?;
            if v.operation != self.operation
                || v.digest != f.digest
                || v.position != f.position
                || v.proposal != f.proposal
            {
                return Err(Error::Conflict);
            }
            Ok(serde_json::from_slice::<Envelope>(&f.wire)
                .map_err(|_| Error::Invalid)?
                .payload)
        };
        let Payload::Blocked { drain } = checked(self)?.payload else {
            return Err(Error::Invalid);
        };
        let mut holders = im::OrdMap::new();
        let mut summaries = std::collections::BTreeMap::new();
        let mut opened = None;
        for f in frames {
            let Payload::Drain { instance, effects } = checked(f)?.payload else {
                return Err(Error::Invalid);
            };
            if f.proposal != self.proposal
                || f.position >= self.position
                || opened.replace(f.position).is_some_and(|p| p != f.position)
                || holders.insert(instance.node, instance.boot).is_some()
            {
                return Err(Error::Conflict);
            }
            summaries.insert(instance.node, effects);
        }
        let preimage = (
            self.operation,
            self.proposal,
            opened.ok_or(Error::Invalid)?,
            &holders,
            &summaries,
        );
        if Fingerprint::from(Sha256::digest(
            serde_json::to_vec(&preimage).map_err(|_| Error::Invalid)?,
        )) != drain
        {
            return Err(Error::Conflict);
        }
        Ok(summaries
            .into_iter()
            .map(|(node, effects)| {
                (
                    crate::Instance {
                        node,
                        boot: holders[&node],
                    },
                    effects,
                )
            })
            .collect())
    }

    /// Offline integrity check. Accept exactly one ordered, complete set of
    /// parts for this origin-signed manifest. Never returns a serving grant.
    pub fn verify_body<'a>(
        &self,
        roster: &Roster,
        parts: impl IntoIterator<Item = &'a VerifiedFact>,
    ) -> Result<(), Error> {
        let checked = |f: &VerifiedFact| -> Result<Payload, Error> {
            let actual = Self::verify(roster, &hex::encode(f.message), &f.wire)?;
            if actual.digest != f.digest
                || actual.operation != self.operation
                || actual.proposal != self.proposal
            {
                return Err(Error::Conflict);
            }
            Ok(serde_json::from_slice::<Envelope>(&f.wire)
                .map_err(|_| Error::Invalid)?
                .payload
                .payload)
        };
        let address = match checked(self)? {
            Payload::Intent { address, .. } => address,
            Payload::Opened(record) => match record.command {
                crate::Command::Open { custody, .. } => custody.key,
                _ => return Err(Error::Invalid),
            },
            _ => return Err(Error::Invalid),
        };
        let mut digest = Sha256::new();
        let mut total = 0;
        for (i, f) in parts.into_iter().enumerate() {
            let Payload::Part {
                address: a,
                index,
                bytes,
            } = checked(f)?
            else {
                return Err(Error::Invalid);
            };
            if index as usize != i || a != address {
                return Err(Error::Conflict);
            }
            total += bytes.len();
            digest.update(bytes);
        }
        if total != address.size as usize || Fingerprint::from(digest.finalize()) != address.digest
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn verify(roster: &Roster, message_id: &str, wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > MAX_FRAME {
            return Err(Error::Invalid);
        }
        let e: Envelope = serde_json::from_slice(wire).map_err(|_| Error::Invalid)?;
        let p = &e.payload;
        if e.schema_version != 3
            || e.kind != VERSION
            || p.cluster != roster.cluster
            || e.trace_id != p.operation
            || e.message_type != p.label()
            || message_id != e.message_id
            || e.message_id != hex::encode(p.id()?)
            || !p.valid()
            || matches!(&p.payload,Payload::Effect{instance,..}|Payload::Drain{instance,..} if instance.node!=e.source)
            || matches!(&p.payload,Payload::Intent{address,..} if address.origin.node!=e.source)
        {
            return Err(Error::Invalid);
        }
        roster.verify(e.source, &p.signed_bytes(e.source)?, &e.signature)?;
        if let Payload::Opened(record) = &p.payload {
            record.verify(roster)?;
        }
        Ok(Self {
            cluster: p.cluster,
            operation: p.operation,
            message: p.id()?,
            digest: Sha256::digest(p.canonical()?).into(),
            proposal: p.proposal,
            phase: p.label(),
            position: p.position,
            part: p.part(),
            wire: wire.to_vec(),
            read_audit: match e.payload.payload {
                Payload::ReadAudit(a) => Some(a),
                _ => None,
            },
        })
    }
}
pub async fn consumer(
    connection: &Connection,
    roster: &Roster,
    witness: bool,
) -> Result<(Channel, lapin::Consumer), Error> {
    let ch = channel(connection, roster.cluster).await?;
    ch.basic_qos(8, Default::default())
        .await
        .map_err(|_| Error::Transport)?;
    let stream = ch
        .basic_consume(
            if witness {
                witness_queue(roster.cluster)
            } else {
                queue(roster.cluster)
            }
            .into(),
            "".into(),
            Default::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|_| Error::Transport)?;
    Ok((ch, stream))
}

// The independent archive target only learns the scoped fact id and
// commitment. It never receives rule bodies, credentials or session data.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Attestation {
    schema_version: u8,
    cluster: Fingerprint,
    source: u64,
    operation_id: Id,
    message_id: Fingerprint,
    content_digest: Fingerprint,
    signature: Vec<u8>,
}
impl Attestation {
    fn protected(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "astral.generation.archive.witness.v3",
            self.cluster,
            self.source,
            self.operation_id,
            self.message_id,
            self.content_digest,
        ))
        .map_err(|_| Error::Invalid)
    }
}
impl Fact {
    pub(crate) fn witness(&self, node: u64, key: &SigningKey) -> Result<Vec<u8>, Error> {
        let mut a = Attestation {
            schema_version: 3,
            cluster: self.cluster,
            source: node,
            operation_id: self.operation,
            message_id: self.id()?,
            content_digest: Sha256::digest(self.canonical()?).into(),
            signature: vec![],
        };
        a.signature = key.sign(&a.protected()?).to_bytes().to_vec();
        serde_json::to_vec(&a).map_err(|_| Error::Invalid)
    }
}
#[non_exhaustive]
pub struct VerifiedAttestation {
    pub cluster: Fingerprint,
    pub operation: Id,
    pub message: Fingerprint,
    pub digest: Fingerprint,
}
impl VerifiedAttestation {
    pub fn verify(roster: &Roster, id: &str, wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > 2048 {
            return Err(Error::Invalid);
        }
        let a: Attestation = serde_json::from_slice(wire).map_err(|_| Error::Invalid)?;
        if a.schema_version != 3
            || a.cluster != roster.cluster
            || hex::encode(a.message_id) != id
            || a.content_digest == [0; 32]
        {
            return Err(Error::Invalid);
        }
        roster.verify(a.source, &a.protected()?, &a.signature)?;
        Ok(Self {
            cluster: a.cluster,
            operation: a.operation_id,
            message: a.message_id,
            digest: a.content_digest,
        })
    }
}

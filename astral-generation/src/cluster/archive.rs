//! The archive connection is independent of the vote, cut and body streams.
//! The publishing task owns the channel. Each confirmation future is tied
//! to precisely one mandatory publish on that channel by lapin.
use super::Cluster;
use crate::{
    archive::{channel, queue, Fact, Payload, CHUNK},
    store::Ticket,
    Book, EntryStatus, Error, Id, Roster,
};
use futures_util::future::try_join_all;
use lapin::{options::BasicPublishOptions, BasicProperties, Channel, Confirmation, Connection};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

struct Publisher<'a>(&'a AtomicBool);
impl Drop for Publisher<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
use tokio::time::timeout;

pub(super) async fn send(
    ch: &Channel,
    target: &str,
    id: String,
    wire: Vec<u8>,
) -> Result<(), Error> {
    let publish = async {
        let confirm = ch
            .basic_publish(
                "".into(),
                target.into(),
                BasicPublishOptions {
                    mandatory: true,
                    ..Default::default()
                },
                &wire,
                BasicProperties::default()
                    .with_delivery_mode(2)
                    .with_content_type("application/json".into())
                    .with_message_id(id.into()),
            )
            .await
            .map_err(|_| Error::Transport)?;
        match confirm.await {
            Ok(Confirmation::Ack(None)) => Ok(()),
            _ => Err(Error::Transport),
        }
    };
    timeout(Duration::from_secs(12), publish)
        .await
        .map_err(|_| Error::Unknown)?
}

impl Cluster {
    pub(crate) async fn record_read_attempt(&self, fact: Fact) -> Result<(), Error> {
        if !fact.is_read_audit(self.cluster_id()) {
            return Err(Error::Invalid);
        }
        self.store.content.append_attempt(fact).await
    }
    pub fn archive_roster(&self) -> &Roster {
        &self.roster
    }
    async fn emit(&self, ch: &Channel, fact: Fact) -> Result<(), Error> {
        let witness = fact.witness(self.identity.node, &self.signer)?;
        let (id, wire) = fact.sign(self.identity.node, &self.signer)?;
        #[cfg(feature = "test-support")]
        let observed = crate::recovery::observe_intent(&self.roster, &id, &wire);
        let primary = queue(self.cluster_id());
        let secondary = crate::archive::witness_queue(self.cluster_id());
        tokio::try_join!(
            send(ch, &primary, id.clone(), wire),
            send(ch, &secondary, id, witness)
        )?;
        #[cfg(feature = "test-support")]
        if let Some(publish) = observed {
            publish();
        }
        Ok(())
    }
    async fn handoff(&self, ch: &Channel, ticket: Ticket) -> Result<(), Error> {
        let store = &self.store.content;
        let key = ticket.address;
        let body = store.load_body(key).await?.ok_or(Error::Storage)?;
        let timer = crate::Phase::start("publish_confirm", key.op);
        let make = |payload| Fact::new(self.cluster_id(), key.op, key.proposal, 0, payload);
        // A partial ACK, returned mandatory message or lost channel never
        // advances the record. Redelivery uses the exact same part ids.
        let mut batch = Vec::with_capacity(8);
        for (index, part) in body.bytes().chunks(CHUNK).enumerate() {
            batch.push(self.emit(
                ch,
                make(Payload::Part {
                    address: key,
                    index: index as u32,
                    bytes: part.to_vec(),
                }),
            ));
            if batch.len() == 8 {
                try_join_all(batch.drain(..)).await?;
            }
        }
        try_join_all(batch).await?;
        if let Some(header) = store.intent_header(key).await? {
            let (address, plan) = serde_json::from_slice(&header).map_err(|_| Error::Storage)?;
            self.emit(ch, make(Payload::Intent { address, plan }))
                .await?;
        }
        timer.finish();
        let sync = crate::Phase::start("confirm_commit", key.op);
        store.confirm_archive(ticket).await?;
        sync.finish();
        store.release_bodies(self.book(), Some(vec![key.op])).await
    }
    async fn publish_receipt(
        &self,
        ch: &Channel,
        b: &Book,
        op: Id,
        after: u64,
    ) -> Result<(), Error> {
        let r = b.receipt(op).ok_or(Error::Storage)?;
        let fact = |pos, event| Fact::new(self.cluster_id(), op, r.proposal, pos, event);
        if r.opened > after {
            if let Some(record) = self.store.manifest(r.opened).await? {
                record.verify(&self.roster)?;
                self.emit(ch, fact(r.opened, Payload::Opened(Box::new(record))))
                    .await?;
            }
        }
        if let Some(at) = r.blocked_position().filter(|n| *n > after) {
            self.emit(
                ch,
                fact(
                    at,
                    Payload::Blocked {
                        drain: r.drain_commitment.ok_or(Error::Storage)?,
                    },
                ),
            )
            .await?;
        }
        if let Some(at) = r.decided.filter(|n| *n > after) {
            self.emit(ch, fact(at, Payload::Decided)).await?;
        }
        if let EntryStatus::Activated(at)
        | EntryStatus::Aborted(at)
        | EntryStatus::Satisfied(at)
        | EntryStatus::Superseded(at) = r.status
        {
            if at > after {
                self.emit(
                    ch,
                    fact(
                        at,
                        Payload::Terminal {
                            status: r.status,
                            result: r.result,
                        },
                    ),
                )
                .await?;
            }
        }
        Ok(())
    }
    /// Cold replay derives missing facts from the replicated receipt index.
    /// The durable cursor may trail a publish but can never precede its ACK.
    pub async fn relay_archive(&self, connection: &Connection) -> Result<(), Error> {
        self.publish_pending(connection, false).await
    }
    /// An excluded boot can still discharge its own cold delivery duties.
    /// This does not acquire a recovery slot, vote, or submit a mutation.
    pub async fn flush_archive(&self, connection: &Connection) -> Result<(), Error> {
        self.publish_pending(connection, true).await
    }
    async fn publish_pending(&self, connection: &Connection, drain: bool) -> Result<(), Error> {
        self.archive_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Conflict)?;
        let _exclusive = Publisher(&self.archive_active);
        let ch = channel(connection, self.cluster_id()).await?;
        ch.confirm_select(Default::default())
            .await
            .map_err(|_| Error::Transport)?;
        let mut watch = self.subscribe();
        let mut after = self.store.archive_cursor().await?;
        let mut previous = None;
        loop {
            let b = watch.borrow_and_update().clone();
            if b.position() >= after {
                let ops = match &previous {
                    None => b.archive_ids().collect(),
                    Some(prior) => b.changes_since(prior)?,
                };
                let changed = !ops.is_empty();
                for op in ops {
                    self.publish_receipt(&ch, &b, op, after).await?;
                }
                if changed && b.position() > after {
                    self.store.archive_advance(b.position()).await?;
                    after = b.position();
                }
                previous = Some((*b).clone());
            }
            let attempt = self.store.content.next_attempt().await?;
            let advanced = attempt.is_some();
            if let Some(head) = attempt {
                self.emit(&ch, head.fact(self.cluster_id())?).await?;
                self.store.content.confirm_attempt(head).await?;
            }
            if let Some(ticket) = self.store.content.next_archive().await? {
                self.handoff(&ch, ticket).await?;
                continue;
            }
            if advanced {
                continue;
            }
            if drain {
                return Ok(());
            }
            tokio::select! {
                changed=watch.changed()=>changed.map_err(|_|Error::Isolated)?,
                _=self.store.content.1.notified()=>{},
                _=tokio::time::sleep(Duration::from_secs(10))=>{
                    if !ch.status().connected(){return Err(Error::Transport)}
                }
            }
        }
    }
}

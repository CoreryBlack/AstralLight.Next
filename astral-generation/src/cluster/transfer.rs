//! Planned, cooperative writer handoff only. The owner is a pinned
//! infrastructure instance, never a business role. No timeout, election,
//! operator assertion or absence of an HTTP request can take its place.
use super::Cluster;
use crate::{Assignment, Command, Control, Error, Instance, Object, Stamp, Writer};

impl Control {
    /// Stop new decisions for exactly the inspected predecessor. Does not
    /// cancel committed decisions, release a holder or undo a restriction.
    pub async fn seal_writer(
        &self,
        key: Object,
        base: Stamp,
        writer: Writer,
    ) -> Result<Writer, Error> {
        self.admitted()?;
        self.cluster().seal_writer(key, base, writer).await
    }

    /// The sealed writer must explicitly sign away its own authority. The
    /// destination is another *already admitted* boot on the same book.
    pub async fn transfer_writer(
        &self,
        key: Object,
        base: Stamp,
        sealed: Writer,
        to: Instance,
    ) -> Result<Assignment, Error> {
        self.admitted()?;
        self.cluster().transfer_writer(key, base, sealed, to).await
    }
}

impl Cluster {
    async fn read_after_handoff(
        &self,
        command: Command,
    ) -> Result<std::sync::Arc<crate::Book>, Error> {
        match self.propose(command).await {
            Ok(_) => Ok(self.book()),
            Err(Error::Unknown | Error::Transport | Error::Pending) => {
                // Never resubmit on a missing reply.
                self.barrier().await.map_err(|_| Error::Unknown)
            }
            Err(e) => Err(e),
        }
    }
    pub(super) async fn seal_writer(
        &self,
        key: Object,
        base: Stamp,
        writer: Writer,
    ) -> Result<Writer, Error> {
        if writer.instance != self.instance() || writer.sealed {
            return Err(Error::Conflict);
        }
        let old = self.barrier().await?;
        if !old.admitted(writer.instance) || old.stamp(key) != base || old.writer(key)? != writer {
            return Err(Error::Conflict);
        }
        let state = self
            .read_after_handoff(Command::Seal { key, base, writer })
            .await?;
        let expected = Writer {
            sealed: true,
            ..writer
        };
        if state.writer(key)? != expected {
            return Err(Error::Unknown);
        }
        tracing::info!(object = %hex::encode(key.bytes()), epoch=writer.epoch, owner=writer.instance.node, boot=%writer.instance.boot, "generation writer sealed");
        Ok(expected)
    }
    pub(super) async fn transfer_writer(
        &self,
        key: Object,
        base: Stamp,
        writer: Writer,
        to: Instance,
    ) -> Result<Assignment, Error> {
        if writer.instance != self.instance() || !writer.sealed || writer.instance == to {
            return Err(Error::Conflict);
        }
        let old = self.barrier().await?;
        if !old.admitted(writer.instance)
            || !old.admitted(to)
            || old.stamp(key) != base
            || old.writer(key)? != writer
        {
            return Err(Error::Conflict);
        }
        let state = self
            .read_after_handoff(Command::Transfer {
                key,
                base,
                writer,
                to,
            })
            .await?;
        let proof = state
            .assignment(key)
            .filter(|a| {
                a.previous == writer
                    && a.base == base
                    && a.assigned.instance == to
                    && a.assigned.epoch > writer.epoch
                    && !a.assigned.sealed
            })
            .ok_or(Error::Unknown)?;
        tracing::info!(object=%hex::encode(key.bytes()), previous=writer.epoch, epoch=proof.assigned.epoch, owner=to.node, boot=%to.boot, "generation writer assigned");
        Ok(proof)
    }
}

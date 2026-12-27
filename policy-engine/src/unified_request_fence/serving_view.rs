//! The root, local sessions and generation index are fields of the very
//! same immutable State. The payload type is installed once by the owner.
//! A typed handle does not hold any version of the actual root.
use super::{AuthorizationId, GenerationOwner, LocalFenceError as Error, MemoryCheckpoint, State};
use std::{marker::PhantomData, sync::Arc};

pub struct ServingView<T> {
    owner: GenerationOwner,
    marker: PhantomData<fn() -> T>,
}
impl GenerationOwner {
    pub fn install_view<T: Send + Sync + 'static>(
        &self,
        image: T,
    ) -> Result<ServingView<T>, Error> {
        let image = Arc::new(image);
        self.fence().transform(|next| {
            if !self.current(next) || next.view.is_some() {
                return Err(Error::Changed);
            }
            next.view = Some(image.clone());
            Ok(())
        })?;
        Ok(ServingView {
            owner: self.clone(),
            marker: PhantomData,
        })
    }
}
impl<T: Send + Sync + 'static> ServingView<T> {
    fn get(state: &State) -> Option<Arc<T>> {
        state.view.as_ref()?.clone().downcast::<T>().ok()
    }
    /// The handle can inspect the current version during isolation, for
    /// recovery only. Request admission also requires a live observation.
    pub fn load(&self) -> Arc<T> {
        // install_view is the only constructor and no transition can
        // change the payload type or remove an installed view.
        Self::get(&self.owner.fence().snapshot.load()).expect("installed serving view")
    }
    /// Pure, incremental transformations only. Any concurrent cut, session
    /// update or other registration invalidates this compare-exchange.
    pub fn update(&self, mut transform: impl FnMut(&T) -> Option<T>) -> Result<(), Error> {
        self.owner.fence().transform(|state| {
            if !self.owner.current(state) {
                return Err(Error::Blocked);
            }
            let current = Self::get(state).ok_or(Error::Changed)?;
            state.view = Some(Arc::new(transform(&current).ok_or(Error::Changed)?));
            Ok(())
        })
    }
    /// Rebind the immutable image and invalidate all issuer sessions in the
    /// same CAS that opens a new delivery epoch. Old permits cannot migrate.
    pub fn readmit(
        &self,
        pause: super::DeliveryPause,
        mut refresh: impl FnMut(&T, MemoryCheckpoint) -> Option<T>,
    ) -> Result<(), Error> {
        if !pause.belongs_to(&self.owner) {
            return Err(Error::Changed);
        }
        pause.resume_with(|state| {
            let previous = Self::get(state).ok_or(Error::Changed)?;
            let checkpoint = self
                .owner
                .fence()
                .checkpoint_in(state)
                .ok_or(Error::Changed)?;
            state.view = Some(Arc::new(
                refresh(&previous, checkpoint).ok_or(Error::Changed)?,
            ));
            Ok(())
        })
    }
    /// ACTIVATE consumes only the exact operation. Every CAS retry recomputes
    /// from the latest immutable state, preserving newer independent holds.
    pub fn conclude(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        activated: bool,
        mut publish: impl FnMut(&T, MemoryCheckpoint) -> Option<T>,
    ) -> Result<(), Error> {
        let fence = self.owner.fence();
        let _cut = fence.cut()?;
        fence.transform(|state| {
            self.owner.end_in(state, op, digest, activated)?;
            let current = Self::get(state).ok_or(Error::Changed)?;
            let checkpoint = fence.checkpoint_in(state).ok_or(Error::Changed)?;
            state.view = Some(Arc::new(
                publish(&current, checkpoint).ok_or(Error::Changed)?,
            ));
            Ok(())
        })
    }
}

//! The published image, local sessions and admission terms have one linearization
//! point. A candidate has no serving terms and cannot be selected by a request.
use super::{Id, Image, Serving, Session};
use im::{HashMap, OrdSet};
use policy_engine::unified_request_fence::{GenerationOwner, LocalFenceError, ServingView};
use std::sync::Arc;

const SESSION_LIMIT: usize = 65536;

#[derive(Clone)]
pub(super) struct Snapshot {
    pub(super) serving: Arc<Serving>,
    pending: Option<(Id, Arc<Image>)>,
    sessions: Sessions<Arc<Session>>,
}

#[derive(Clone)]
struct Sessions<T: Clone> {
    tokens: HashMap<Id, (Id, i64, T)>,
    owners: HashMap<Id, Id>,
    expiry: OrdSet<(i64, Id)>,
}

impl<T: Clone> Default for Sessions<T> {
    fn default() -> Self {
        Self {
            tokens: HashMap::new(),
            owners: HashMap::new(),
            expiry: OrdSet::new(),
        }
    }
}
impl<T: Clone> Sessions<T> {
    fn remove(&mut self, token: Id) {
        if let Some((owner, expiry, _)) = self.tokens.remove(&token) {
            self.owners.remove(&owner);
            self.expiry.remove(&(expiry, token));
        }
    }

    fn insert(&mut self, now: i64, owner: Id, token: Id, expiry: i64, value: T) -> Option<()> {
        if expiry <= now {
            return None;
        }
        while let Some(&(at, key)) = self.expiry.get_min() {
            if at > now {
                break;
            }
            self.remove(key);
        }
        if self
            .tokens
            .get(&token)
            .is_some_and(|(other, _, _)| *other != owner)
        {
            return None;
        }
        if let Some(old) = self.owners.get(&owner).copied() {
            self.remove(old);
        }
        if self.tokens.len() >= SESSION_LIMIT {
            return None;
        }
        self.owners.insert(owner, token);
        self.tokens.insert(token, (owner, expiry, value));
        self.expiry.insert((expiry, token));
        Some(())
    }
}

impl Snapshot {
    pub(super) fn session(&self, token: &Id) -> Option<Arc<Session>> {
        self.sessions.tokens.get(token).map(|(_, _, s)| s.clone())
    }
    pub(super) fn staged(&self, operation: Id) -> Option<&Arc<Image>> {
        self.pending
            .as_ref()
            .filter(|(id, _)| *id == operation)
            .map(|(_, image)| image)
    }
}

pub(super) enum Current {
    Live(ServingView<Snapshot>),
    #[cfg(feature = "test-support")]
    Fixture(Arc<Snapshot>),
}
impl Current {
    fn initial(serving: Serving) -> Snapshot {
        Snapshot {
            serving: Arc::new(serving),
            pending: None,
            sessions: Sessions {
                tokens: HashMap::new(),
                owners: HashMap::new(),
                expiry: OrdSet::new(),
            },
        }
    }
    pub(super) fn new(owner: &GenerationOwner, serving: Serving) -> Result<Self, LocalFenceError> {
        owner.install_view(Self::initial(serving)).map(Self::Live)
    }
    #[cfg(feature = "test-support")]
    pub(super) fn fixture(serving: Serving, session: Arc<Session>, now: i64) -> Option<Self> {
        let mut state = Self::initial(serving);
        let dep = &session.facts.dependency;
        state.sessions.insert(
            now,
            dep.token.binding.session_id,
            dep.token.binding.token_id,
            dep.valid_until,
            session,
        )?;
        Some(Self::Fixture(Arc::new(state)))
    }
    pub(super) fn load(&self) -> Arc<Snapshot> {
        match self {
            Self::Live(current) => current.load(),
            #[cfg(feature = "test-support")]
            Self::Fixture(view) => view.clone(),
        }
    }
    fn update(&self, mut apply: impl FnMut(&mut Snapshot) -> Option<()>) -> bool {
        match self {
            Self::Live(current) => current
                .update(|old| {
                    let mut next = old.clone();
                    apply(&mut next)?;
                    Some(next)
                })
                .is_ok(),
            #[cfg(feature = "test-support")]
            Self::Fixture(_) => false,
        }
    }
    pub(super) fn readmit(
        &self,
        pause: policy_engine::unified_request_fence::DeliveryPause,
        base: &Arc<Image>,
        replacement: Option<&Arc<super::PublishedReplica>>,
    ) -> Result<(), LocalFenceError> {
        let view = match self {
            Self::Live(view) => view,
            #[cfg(feature = "test-support")]
            Self::Fixture(_) => return Err(LocalFenceError::Invalid),
        };
        view.readmit(pause, |previous, checkpoint| {
            if !Arc::ptr_eq(&previous.serving.image.root, &base.root)
                || (previous.pending.is_some() && replacement.is_some())
            {
                return None;
            }
            let root = replacement.unwrap_or(&base.root).clone();
            Some(Snapshot {
                serving: Arc::new(Serving {
                    image: Arc::new(Image {
                        root,
                        checkpoint: checkpoint.into(),
                    }),
                }),
                pending: previous.pending.clone(),
                sessions: Sessions::default(),
            })
        })
    }
    pub(super) fn register(
        &self,
        now: i64,
        session: Arc<Session>,
        check: impl Fn() -> bool,
    ) -> bool {
        let dep = &session.facts.dependency;
        self.update(|next| {
            next.sessions.insert(
                now,
                dep.token.binding.session_id,
                dep.token.binding.token_id,
                dep.valid_until,
                session.clone(),
            )?;
            check().then_some(())
        })
    }

    pub(super) fn stage(&self, operation: Id, base: &Image, image: Arc<Image>) -> bool {
        self.update(|next| {
            if next.pending.is_some() || !Arc::ptr_eq(&next.serving.image.root, &base.root) {
                return None;
            }
            next.pending = Some((operation, image.clone()));
            Some(())
        })
    }
    /// A terminal operation and the resulting serving checkpoint are one
    /// publication. A non-winner must preserve any unrelated staged delta.
    pub(super) fn conclude(
        &self,
        op: Id,
        digest: [u8; 32],
        activated: bool,
        candidate: Option<&Arc<Image>>,
    ) -> Result<(), LocalFenceError> {
        let current = match self {
            Self::Live(current) => current,
            #[cfg(feature = "test-support")]
            Self::Fixture(_) => return Err(LocalFenceError::Invalid),
        };
        current.conclude(op, digest, activated, |old, checkpoint| {
            let mut next = old.clone();
            let root = match candidate {
                Some(image) => {
                    let expected = old.staged(op)?;
                    if !Arc::ptr_eq(&expected.root, &image.root) {
                        return None;
                    }
                    next.pending = None;
                    image.root.clone()
                }
                None => old.serving.image.root.clone(),
            };
            next.serving = Arc::new(Serving {
                image: Arc::new(Image {
                    root,
                    checkpoint: checkpoint.into(),
                }),
            });
            Some(next)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refresh_replaces_one_session_and_expiry_removes_both_indexes() {
        let id = |v| Id::from_bytes([v; 16]);
        let mut state = Sessions::<u8>::default();
        state.insert(1, id(1), id(2), 8, 1).unwrap();
        state.insert(1, id(3), id(4), 6, 2).unwrap();
        let before = state.clone();
        state.insert(3, id(1), id(5), 10, 3).unwrap();
        assert!(state.tokens.get(&id(2)).is_none());
        assert_eq!(before.tokens[&id(2)].2, 1);
        assert!(state.insert(4, id(3), id(5), 11, 4).is_none());
        state.insert(6, id(6), id(7), 12, 5).unwrap();
        assert!(!state.owners.contains_key(&id(3)));
        assert_eq!(
            (state.tokens.len(), state.owners.len(), state.expiry.len()),
            (2, 2, 2)
        );
        assert_eq!(state.expiry.get_min(), Some(&(10, id(5))));
    }
}

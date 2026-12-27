//! Issuer-local session ownership. Only commitments, issuer identity and
//! the exact invalidation scopes cross the process boundary.
use super::{
    card_options::{UnifiedCardOption, UnifiedCardOptions},
    *,
};
use astral_db::unified_rollback_request_guard::replica::{online, PublishedReplica};
use astral_generation::{Change, Control, Id, Intent, Object, Scope, SessionTransition};
use im::{HashMap, OrdSet};
use UnifiedLoginError::{Conflict, InvalidCredentials, Unknown};
type Result<T> = std::result::Result<T, UnifiedLoginError>;

#[derive(Clone)]
struct Issued {
    issue: Issue,
    principal: u64,
    revision: u64,
}
#[derive(Clone)]
struct Outcome {
    source: [u8; 32],
    kind: Change,
    target: Option<(Id, Id)>,
    next: Option<Arc<Issued>>,
    proof: [u8; 32],
    actor: Id,
}
#[derive(Clone, Default)]
pub(super) struct Local {
    tokens: HashMap<[u8; 32], Arc<Issued>>,
    operations: HashMap<Id, Outcome>,
    expiry: OrdSet<(i64, Id)>,
}
impl Local {
    fn insert(&mut self, now: i64, op: Id, until: i64, value: Outcome) -> Result<()> {
        while let Some(&(time, key)) = self.expiry.get_min() {
            if time > now {
                break;
            }
            self.expiry.remove(&(time, key));
            if let Some(old) = self.operations.remove(&key).and_then(|v| v.next) {
                self.tokens.remove(&old.issue.refresh_digest);
            }
        }
        if self.operations.len() >= 65536 || until <= now || self.operations.contains_key(&op) {
            return Err(Conflict);
        }
        self.tokens.remove(&value.source);
        if let Some(row) = &value.next {
            self.tokens.insert(row.issue.refresh_digest, row.clone());
        }
        self.operations.insert(op, value);
        self.expiry.insert((until, op));
        Ok(())
    }
}
fn control() -> Result<Arc<Control>> {
    astral_generation::request_control().ok_or(Unknown)
}
fn root() -> Result<Arc<PublishedReplica>> {
    online().and_then(|o| o.current()).ok_or(Unknown)
}
fn time(c: &Control) -> Result<(i64, i64)> {
    c.clock().now().and_then(|t| t.seconds()).ok_or(Unknown)
}
fn revision(c: &Control, scope: Scope) -> Result<u64> {
    Ok(c.admitted()
        .map_err(unknown)?
        .stamp(Object::scope(scope))
        .generation)
}
fn active(c: &Control, id: Id) -> Result<()> {
    if revision(c, SessionTransition::revocation_scope(id))? != 0 {
        return Err(InvalidCredentials);
    }
    Ok(())
}
pub(super) fn lookup(login: &[u8]) -> Result<Option<Credential>> {
    let c = control()?;
    let account = root()?.credentials().lookup(login);
    account
        .map(|a| {
            Ok(Credential {
                id: a.id,
                user: a.user,
                login: a.login.clone(),
                hash: a.verifier.clone(),
                generation: a.generation,
                active: a.active && revision(&c, SessionTransition::revocation_scope(a.id))? == 0,
                mfa_required: a.mfa,
            })
        })
        .transpose()
}
impl Issued {
    fn current(&self, c: &Control) -> Result<()> {
        let i = &self.issue;
        let (lower, upper) = time(c)?;
        active(c, i.credential)?;
        if upper >= i.refresh_expires
            || lower < i.issued_at
            || revision(
                c,
                Scope::PrincipalSessions {
                    user: i.identity.user_id,
                },
            )? != self.principal
            || revision(c, Scope::Session { session: i.session })? != self.revision
            || root()?.identify(i.identity.user_id, i.identity.user_card_id, lower)
                != Some(i.identity)
        {
            return Err(InvalidCredentials);
        }
        Ok(())
    }
    fn binding(&self) -> Result<CandidateSessionBinding> {
        let i = &self.issue;
        Ok(CandidateSessionBinding {
            session_id: i.session,
            token_id: i.access_token,
            family_id: i.family,
            generation: NonZeroU64::new(self.revision.checked_add(1).ok_or(Unknown)?)
                .ok_or(Unknown)?,
            epoch: NonZeroU64::MIN,
        })
    }
}
impl UnifiedLoginService {
    fn write_local(&self, expected: &Arc<Local>, op: Id, until: i64, value: Outcome) -> Result<()> {
        let mut base = expected.clone();
        for _ in 0..32 {
            let mut next = (*base).clone();
            if value.source != [0; 32] && !next.tokens.contains_key(&value.source) {
                return Err(Conflict);
            }
            next.insert(time(control()?.as_ref())?.1, op, until, value.clone())?;
            let previous = self.issued.compare_and_swap(&base, Arc::new(next));
            if Arc::ptr_eq(&*previous, &base) {
                return Ok(());
            }
            base = (*previous).clone()
        }
        Err(Unknown)
    }
    fn mint(&self, row: &Issued) -> Result<(PreparedUnifiedAccess, PreparedUnifiedRefresh)> {
        let i = &row.issue;
        let session = row.binding()?;
        let refresh = self
            .refresh
            .prepare_capped(
                i.identity.user_id,
                session,
                i.refresh_token,
                i.issued_at as u64,
                i.refresh_expires as u64,
            )
            .map_err(unknown)?;
        let access = self
            .access
            .prepare_capped(i.identity, session, i.issued_at as u64, refresh.claims.exp)
            .map_err(unknown)?;
        Ok((access, refresh))
    }
    fn prepare_local(
        &self,
        c: &Control,
        operation: Id,
        identity: CandidateIdentity,
        credential: (Id, NonZeroU64),
        old: Option<&Issued>,
    ) -> Result<Arc<Issued>> {
        let (at, upper) = time(c)?;
        let root = root()?;
        let cap = root
            .subject_expiry(identity, at)
            .ok_or(InvalidCredentials)?;
        if upper >= cap {
            return Err(InvalidCredentials);
        }
        let mut row = Issued {
            principal: revision(
                c,
                Scope::PrincipalSessions {
                    user: identity.user_id,
                },
            )?,
            revision: old
                .map_or(Some(0), |o| o.revision.checked_add(1))
                .ok_or(Unknown)?,
            issue: Issue {
                operation,
                identity,
                credential: credential.0,
                credential_generation: credential.1,
                session: old.map_or_else(id, |o| o.issue.session),
                family: old.map_or_else(id, |o| o.issue.family),
                access_token: id(),
                refresh_token: id(),
                issued_at: at,
                access_expires: 0,
                refresh_expires: old.map_or(cap, |o| o.issue.refresh_expires.min(cap)),
                access_digest: [0; 32],
                refresh_digest: [0; 32],
            },
        };
        let (a, r) = self.mint(&row)?;
        row.issue.access_expires = a.claims.exp as i64;
        row.issue.refresh_expires = r.claims.exp as i64;
        row.issue.access_digest = digest(&a.token);
        row.issue.refresh_digest = digest(&r.token);
        Ok(Arc::new(row))
    }
    fn deliver(&self, c: &Control, row: &Issued) -> Result<IssuedUnifiedSession> {
        let start = generation::Issuance::start()?.ok_or(Unknown)?;
        row.current(c)?;
        let (access, refresh) = self.mint(row)?;
        let issue = &row.issue;
        if !constant_time_eq(&digest(&access.token), &issue.access_digest)
            || !constant_time_eq(&digest(&refresh.token), &issue.refresh_digest)
        {
            return Err(Unknown);
        }
        let issuance = Some(start.register(issue)?);
        Ok(IssuedUnifiedSession {
            identity: issue.identity,
            issuance,
            access,
            refresh,
        })
    }
    pub(super) async fn live_issue(
        &self,
        op: Id,
        login: &[u8],
        password: String,
        card: Id,
        reconcile: bool,
    ) -> Result<IssuedUnifiedSession> {
        let c = control()?;
        let start = generation::Issuance::start()?.ok_or(Unknown)?;
        let a = self.authenticate(login, password).await?;
        let base = self.issued.load_full();
        if let Some(result) = base.operations.get(&op) {
            let row = result.next.as_ref().ok_or(Conflict)?;
            if result.source != [0; 32]
                || row.issue.credential != a.id
                || row.issue.identity.user_card_id != card
            {
                return Err(Conflict);
            }
            return self.deliver(&c, row);
        }
        if reconcile || c.admitted().map_err(unknown)?.receipt(op).is_some() {
            return Err(Conflict);
        }
        let identity = root()?
            .identify(a.user, card, time(&c)?.0)
            .ok_or(InvalidCredentials)?;
        let next = self.prepare_local(&c, op, identity, (a.id, a.generation), None)?;
        let retained = start.register(&next.issue)?;
        c.record_identity(op, a.user, a.id, false, next.issue.access_digest)
            .await
            .map_err(unknown)?;
        c.owner().fence().recheck(&retained).map_err(unknown)?;
        self.write_local(
            &base,
            op,
            next.issue.refresh_expires,
            Outcome {
                source: [0; 32],
                kind: Change::Session,
                target: None,
                next: Some(next.clone()),
                proof: next.issue.access_digest,
                actor: a.user,
            },
        )?;
        self.deliver(&c, &next)
    }
    pub(super) async fn live_options(
        &self,
        op: Id,
        a: Credential,
        after: Option<Id>,
    ) -> Result<UnifiedCardOptions> {
        let c = control()?;
        let root = root()?;
        let (now, upper) = time(&c)?;
        let cards = root
            .root()
            .relations()
            .objects()
            .user_cards(*a.user.as_bytes())
            .map_err(unknown)?;
        let mut cards: Vec<_> = cards
            .into_iter()
            .flatten()
            .filter_map(|key| {
                let user_card_id = Id::from_bytes(*key);
                if after.is_some_and(|v| v >= user_card_id) {
                    return None;
                }
                let id = root.identify(a.user, user_card_id, now)?;
                (root.subject_expiry(id, now)? > upper).then_some(UnifiedCardOption {
                    user_card_id,
                    tenant_id: id.tenant_id,
                })
            })
            .collect();
        cards.sort_by_key(|v| v.user_card_id);
        cards.truncate(32);
        let next_after_user_card_id = (cards.len() == 32).then(|| cards[31].user_card_id);
        let options = UnifiedCardOptions {
            cards,
            next_after_user_card_id,
        };
        let commitment = Sha256::digest(serde_json::to_vec(&options).map_err(unknown)?).into();
        c.record_identity(op, a.user, a.id, true, commitment)
            .await
            .map_err(unknown)?;
        active(&c, a.id)?;
        if !Arc::ptr_eq(&root, &online().and_then(|o| o.current()).ok_or(Unknown)?) {
            return Err(Unknown);
        }
        Ok(options)
    }
    pub(crate) async fn apply_session_change(
        &self,
        op: Id,
        token: &str,
        kind: Change,
        target: Option<(Id, Id)>,
    ) -> Result<Option<IssuedUnifiedSession>> {
        self.live_change(op, token, kind, target, false).await
    }

    pub(super) async fn live_change(
        &self,
        op: Id,
        token: &str,
        kind: Change,
        target: Option<(Id, Id)>,
        reconcile: bool,
    ) -> Result<Option<IssuedUnifiedSession>> {
        let c = control()?;
        let deadline = Instant::now() + self.timeout;
        let checkpoint = c.owner().fence().memory_checkpoint().ok_or(Unknown)?;
        let verified = self
            .refresh_verifier
            .verify(token)
            .map_err(|_| InvalidCredentials)?;
        let source = digest(token);
        if reconcile
            && c.cluster()
                .book()
                .receipt(op)
                .is_some_and(|r| r.origin != c.cluster().instance())
        {
            return Err(InvalidCredentials);
        }
        let base = self.issued.load_full();
        if let Some(outcome) = base.operations.get(&op) {
            if outcome.kind != kind || outcome.source != source || outcome.target != target {
                return Err(Conflict);
            }
            c.confirm_issuer(op, outcome.actor, kind, outcome.proof)
                .map_err(unknown)?;
            return outcome
                .next
                .as_ref()
                .map(|row| self.deliver(&c, row))
                .transpose();
        }
        let old = base.tokens.get(&source).ok_or(InvalidCredentials)?;
        old.current(&c)?;
        let i = &old.issue;
        if reconcile || i.session != verified.claims().session_id || op.as_bytes() == &[0; 16] {
            return Err(Conflict);
        }
        let user = i.identity.user_id;
        let mut depends = vec![
            Scope::PrincipalSessions { user },
            Scope::Card {
                tenant: i.identity.tenant_id,
                card: i.identity.user_card_id,
            },
        ];
        let next = if kind == Change::Rotation {
            let identity = match target {
                None => i.identity,
                Some((card, tenant)) => root()?
                    .identify(user, card, time(&c)?.0)
                    .filter(|id| id.tenant_id == tenant)
                    .ok_or(InvalidCredentials)?,
            };
            depends.push(Scope::Card {
                tenant: identity.tenant_id,
                card: identity.user_card_id,
            });
            Some(self.prepare_local(
                &c,
                op,
                identity,
                (i.credential, i.credential_generation),
                Some(old),
            )?)
        } else {
            None
        };
        let plan = SessionTransition {
            operation: op,
            user,
            credential: i.credential,
            session: i.session,
            family: i.family,
            predecessor: source,
            successor: next.as_ref().map(|row| row.issue.refresh_digest),
            kind,
            target,
            expires: i.refresh_expires,
        };
        let (material, proof) = plan.encode().map_err(unknown)?;
        let scopes = plan.scopes();
        depends.extend_from_slice(&scopes);
        depends.sort_unstable();
        depends.dedup();
        let observed = c
            .owner()
            .fence()
            .observe_since(&checkpoint, &depends)
            .ok_or(Unknown)?;
        let reg = c
            .restrict(Intent {
                id: op,
                digest: proof,
                actor: user,
                kind,
                scopes,
                observations: vec![&observed],
                material,
                restriction: true,
                deadline,
                valid_until: i.refresh_expires,
            })
            .map_err(unknown)?;
        drop(observed);
        reg.replicate().await.map_err(unknown)?;
        // Retain the exact issuer-local outcome before FINALIZE can be
        // dispatched. A timeout afterwards can only be reconciled against
        // this digest, origin and activated position. No candidate is
        // delivered while the old revision remains current.
        self.write_local(
            &base,
            op,
            i.refresh_expires,
            Outcome {
                source,
                kind,
                target,
                next: next.clone(),
                proof,
                actor: user,
            },
        )?;
        c.decide(op, deadline, || Some(proof))
            .await
            .map_err(unknown)?;
        c.await_visible(op, deadline).await.map_err(unknown)?;
        next.map(|row| self.deliver(&c, &row)).transpose()
    }
}

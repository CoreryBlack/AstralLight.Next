//! Minimal versioned object, scoped collection and bounded stream for one test.
use astral_sdk_axum::ManifestBuilder;
use astral_sdk_contracts::{
    ApplicationManifest, ExternalSubject, ResourceOperation, ResourceResolver,
    UnifiedAuthorizationRequest, UnifiedResourceFacts,
};
use std::collections::{BTreeMap, VecDeque};

pub const APP: &str = "fixture-app";
pub const TENANT: &str = "tenant-a";
const FOREIGN: &str = "tenant-b";
pub const CAPACITY: usize = 64;

pub fn principal() -> ExternalSubject {
    ExternalSubject {
        issuer: "fixture.example".into(),
        subject: "actor-a".into(),
    }
}

pub fn manifest() -> ApplicationManifest {
    let mut builder = ManifestBuilder::new(APP, "1");
    for (method, path, kind) in [
        ("PUT", "/records/{id}", "record"),
        ("GET", "/streams/{id}/open", "stream"),
        ("POST", "/streams/{id}/frames", "frame"),
        ("GET", "/streams/{id}/frames", "frame"),
    ] {
        builder
            .ordinary(
                method,
                path,
                kind,
                None,
                ResourceOperation::Object,
                ResourceResolver::Object {
                    target_id_path: "/{id}".into(),
                },
            )
            .unwrap();
    }
    builder
        .ordinary(
            "GET",
            "/scopes/{id}/records",
            "record",
            None,
            ResourceOperation::ScopedCollection,
            ResourceResolver::ScopedCollection {
                target_id_path: "/{id}".into(),
            },
        )
        .unwrap();
    builder.build().unwrap()
}

pub struct Receipt {
    pub request_digest: String,
    pub facts_digest: String,
}

#[derive(Default)]
pub struct Owner {
    moved: bool,
    updates: u64,
    revoked: bool,
    frames: VecDeque<(String, Vec<u8>)>,
    effects: BTreeMap<(String, String), Receipt>,
}

fn facts(
    kind: &str,
    id: &str,
    tenant: &str,
    revision: u64,
    op: ResourceOperation,
) -> UnifiedResourceFacts {
    UnifiedResourceFacts {
        resource_type: kind.into(),
        target_id: id.into(),
        external_tenant_id: tenant.into(),
        owner: (op == ResourceOperation::Object).then(principal),
        revision,
        operation: op,
    }
}

impl Owner {
    pub fn record(&self) -> UnifiedResourceFacts {
        facts(
            "record",
            "1",
            if self.moved { FOREIGN } else { TENANT },
            1 + self.updates + u64::from(self.moved),
            ResourceOperation::Object,
        )
    }

    pub fn scope(&self, id: &str) -> UnifiedResourceFacts {
        facts(
            "record",
            id,
            if id == "1" { TENANT } else { FOREIGN },
            1 + self.updates + u64::from(self.moved),
            ResourceOperation::ScopedCollection,
        )
    }

    pub fn move_to_foreign_scope(&mut self) {
        self.moved = true;
    }

    pub fn stream(&self, id: &str, kind: &str) -> UnifiedResourceFacts {
        facts(
            kind,
            id,
            TENANT,
            1 + u64::from(self.revoked),
            ResourceOperation::Object,
        )
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    pub fn acknowledge(&mut self) {
        self.frames.pop_front().unwrap();
    }

    pub fn effects(&self) -> usize {
        self.effects.len()
    }

    pub fn receipt(&self, actor: &str, op: &str) -> Option<&Receipt> {
        self.effects.get(&(actor.into(), op.into()))
    }

    fn current_stream(&self, r: &UnifiedAuthorizationRequest, kind: &str) -> bool {
        let id = &r.facts.target_id;
        !self.revoked
            && matches!(id.as_str(), "1" | "2")
            && r.facts == self.stream(id, kind)
            && r.facts.owner.as_ref() == Some(&r.subject)
    }

    pub(super) fn read(&self, r: &UnifiedAuthorizationRequest) -> Result<Vec<u8>, ()> {
        // The registered route and actor are verified by the server before this owner runs.
        if r.action != "read" {
            return Err(());
        }
        if r.facts == self.scope("1") {
            let ids: &[u8] = if self.moved { &[] } else { &[1] };
            return serde_json::to_vec(ids).map_err(|_| ());
        }
        if self.current_stream(r, "stream") {
            return Ok(b"READY".to_vec());
        }
        if !self.current_stream(r, "frame") {
            return Err(());
        }
        let output: Vec<_> = self
            .frames
            .iter()
            .filter(|(target, _)| *target == r.facts.target_id)
            .map(|(_, data)| data)
            .collect();
        serde_json::to_vec(&output).map_err(|_| ())
    }

    pub(super) fn write(&mut self, r: &UnifiedAuthorizationRequest, body: &[u8]) -> Result<(), ()> {
        let key = (r.subject.subject.clone(), r.operation_id.clone());
        if self.effects.contains_key(&key) || self.effects.len() >= 4096 {
            return Err(());
        }
        let receipt = Receipt {
            request_digest: r.digest().map_err(|_| ())?,
            facts_digest: r.facts_digest().map_err(|_| ())?,
        };
        match r.action.as_str() {
            "update"
                if r.facts == self.record()
                    && r.facts.owner.as_ref() == Some(&r.subject)
                    && body.is_empty() =>
            {
                self.updates += 1;
            }
            "create"
                if self.current_stream(r, "frame")
                    && (1..=4096).contains(&body.len())
                    && self.frames.len() < CAPACITY =>
            {
                self.frames
                    .push_back((r.facts.target_id.clone(), body.to_vec()));
            }
            _ => return Err(()),
        }
        self.effects.insert(key, receipt);
        Ok(())
    }
}

//! Closed rule grammar and DarkStar-compatible rule-set version hashing.

use super::{RegistryLookup, RegistrySnapshot};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const HASH_DOMAIN: &[u8] = b"astrallight/memory-v1/rule-set-version/1\0";
const MAX_RULES: usize = 4096;
pub const MAX_RULE_ID_BYTES: usize = 64;
const MAX_TEXT_BYTES: usize = 256;
const MAX_VERSION_FIELD_BYTES: usize = 255;
const MAX_CONTENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleEffect {
    Allow,
    Deny,
}

/// memory—v1 §4.10: owner visibility scope; absent entries default to the
/// strictest form (`self`), per the fail-closed default.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum OwnerScope {
    /// Only objects whose trusted owner attribute equals the session user.
    #[default]
    #[serde(rename = "self")]
    SelfUser,
    /// No owner constraint.
    #[serde(rename = "all")]
    AllUsers,
}

/// memory—v1 §4.10: tenant visibility scope; absent entries default to the
/// strictest form (`self`). Descendant resolution happens in the root tenant
/// tree, never here.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum TenantScope {
    /// Only objects whose trusted tenant attribute equals the card tenant.
    #[default]
    #[serde(rename = "self")]
    SelfTenant,
    /// The card tenant plus its resolved descendants in the root tenant tree.
    #[serde(rename = "self+descendants")]
    SelfAndDescendants,
}

/// memory—v1 §4.4: entry-level validity window in trusted Unix seconds.
///
/// Both bounds are optional; `from` is inclusive and `until` exclusive. An
/// absent window is an open interval. A window where both bounds are present
/// with `from >= until` fails content parsing.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ValidityWindow {
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub until: Option<i64>,
}

impl ValidityWindow {
    /// SQL stores an unbounded window as two NULLs. Keep one representation
    /// wherever a window is persisted in separate start/end columns.
    pub fn normalize_optional(value: Option<Self>) -> Option<Self> {
        value.filter(|window| window.from.is_some() || window.until.is_some())
    }

    pub fn is_valid(&self) -> bool {
        !matches!((self.from, self.until), (Some(from), Some(until)) if from >= until)
    }

    /// Invalid windows never match, even when constructed outside the parser.
    pub fn contains(&self, at: i64) -> bool {
        self.is_valid()
            && self.from.is_none_or(|from| from <= at)
            && self.until.is_none_or(|until| at < until)
    }
}

/// memory—v1 §4.4: one closed rule entry.
///
/// `rule_id` is required and unique within its rule-set version. Absent
/// `validity` is an open interval; absent scopes default to the strictest
/// `self`/`self` combination.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub resource: String,
    pub action: String,
    pub effect: RuleEffect,
    #[serde(default)]
    pub validity: Option<ValidityWindow>,
    #[serde(default, rename = "ownerScope")]
    pub owner_scope: OwnerScope,
    #[serde(default, rename = "tenantScope")]
    pub tenant_scope: TenantScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSetContentWire {
    rules: Vec<Rule>,
}

#[derive(Serialize)]
struct RuleSetContentEncode<'a> {
    #[serde(serialize_with = "serialize_rules")]
    rules: &'a [Arc<Rule>],
}

fn serialize_rules<S: serde::Serializer>(
    rules: &[Arc<Rule>],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rules.iter().map(Arc::as_ref))
}

/// A rule-set body whose structure has been checked, but not authorized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetContent {
    data: Arc<IndexedRules>,
}

const LINEAR_MAX: usize = 8;
const SORTED_MAX: usize = 128;
type PairIndex = HashMap<String, HashMap<String, Range<usize>>>;

#[derive(Debug)]
enum MatchPlan {
    Linear,
    Indexed {
        positions: Box<[u16]>,
        // First occurrences in canonical order; validates even nonmatching pairs.
        registry_positions: Box<[u16]>,
        ranges: Option<Box<PairIndex>>,
    },
}

// memory—v1: All three lanes match the same exact, case-sensitive key.
fn pair(rule: &Rule) -> (&str, &str) {
    (&rule.resource, &rule.action)
}

#[derive(Debug)]
struct IndexedRules {
    rules: Vec<Arc<Rule>>,
    // Positions only. Keep the wire order and the original strings intact.
    plan: MatchPlan,
    // One immutable registry stamp per parsed version. This is derived state.
    registered: OnceLock<(u64, [u8; 32])>,
}

impl PartialEq for IndexedRules {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
    }
}

impl Eq for IndexedRules {}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleSetContentError {
    #[error("invalid rule-set content: {0}")]
    InvalidContent(String),
    #[error("too many rules")]
    TooManyRules,
    #[error("rule identifier, resource, or action is invalid")]
    InvalidRule,
    #[error("rule identifiers must be unique within a version")]
    DuplicateRuleId,
    #[error("rule validity window is invalid")]
    InvalidValidity,
    #[error("rule-set version, content, and timestamp must be nonempty")]
    EmptyVersionField,
    #[error("rule-set content or version field exceeds its size limit")]
    FieldTooLarge,
    #[error("stored hash input does not match the canonical fields")]
    HashInputMismatch,
    #[error("rule-set version digest does not match the canonical fields")]
    HashMismatch,
}

impl RuleSetContent {
    pub fn parse(bytes: &[u8]) -> Result<Self, RuleSetContentError> {
        Ok(Self::index_validated(Self::parse_entries(bytes)?))
    }

    /// Single grammar for the shared root and distributed rule indexes.
    pub fn parse_entries(bytes: &[u8]) -> Result<Vec<Rule>, RuleSetContentError> {
        if bytes.len() > MAX_CONTENT_BYTES {
            return Err(RuleSetContentError::FieldTooLarge);
        }
        let wire: RuleSetContentWire = serde_json::from_slice(bytes)
            .map_err(|error| RuleSetContentError::InvalidContent(error.to_string()))?;
        Self::validate_rules(&wire.rules)?;
        Ok(wire.rules)
    }

    /// Construct content without allowing a writer to bypass grammar checks.
    pub(super) fn validate_rules(rules: &[Rule]) -> Result<(), RuleSetContentError> {
        if rules.len() > MAX_RULES {
            return Err(RuleSetContentError::TooManyRules);
        }
        let mut ids = BTreeSet::new();
        for rule in rules {
            if rule.rule_id.is_empty()
                || rule.rule_id.len() > MAX_RULE_ID_BYTES
                || rule.resource.is_empty()
                || rule.resource.len() > MAX_TEXT_BYTES
                || rule.action.is_empty()
                || rule.action.len() > MAX_TEXT_BYTES
            {
                return Err(RuleSetContentError::InvalidRule);
            }
            if !ids.insert(rule.rule_id.as_str()) {
                return Err(RuleSetContentError::DuplicateRuleId);
            }
            if rule.validity.is_some_and(|window| !window.is_valid()) {
                return Err(RuleSetContentError::InvalidValidity);
            }
        }
        Ok(())
    }

    pub fn from_rules(rules: Vec<Rule>) -> Result<Self, RuleSetContentError> {
        Self::validate_rules(&rules)?;
        Ok(Self::index_validated(rules))
    }

    fn index_validated(rules: Vec<Rule>) -> Self {
        let plan = if rules.len() <= LINEAR_MAX {
            MatchPlan::Linear
        } else {
            let mut groups = BTreeMap::<(&str, &str), Vec<u16>>::new();
            for (position, rule) in rules.iter().enumerate() {
                groups
                    .entry(pair(rule))
                    .or_default()
                    .push(u16::try_from(position).expect("validated rule count fits u16"));
            }
            let mut positions = Vec::with_capacity(rules.len());
            let mut registry_positions = Vec::with_capacity(groups.len());
            let mut ranges = (rules.len() > SORTED_MAX).then(PairIndex::new);
            for ((resource, action), group) in groups {
                registry_positions.push(group[0]);
                let start = positions.len();
                positions.extend(group);
                if let Some(ranges) = &mut ranges {
                    ranges
                        .entry(resource.to_owned())
                        .or_default()
                        .insert(action.to_owned(), start..positions.len());
                }
            }
            registry_positions.sort_unstable();
            MatchPlan::Indexed {
                positions: positions.into_boxed_slice(),
                registry_positions: registry_positions.into_boxed_slice(),
                ranges: ranges.map(Box::new),
            }
        };
        Self {
            data: Arc::new(IndexedRules {
                rules: rules.into_iter().map(Arc::new).collect(),
                plan,
                registered: OnceLock::new(),
            }),
        }
    }

    /// Move parsed rules into the local publication owner without copying any
    /// rule. Shared snapshots stay immutable and cannot be detached this way.
    pub fn try_into_rules(self) -> Option<Vec<Rule>> {
        Arc::try_unwrap(self.data)
            .ok()?
            .rules
            .into_iter()
            .map(|rule| Arc::try_unwrap(rule).ok())
            .collect()
    }

    /// Handles retain only individual rules, never the entire version.
    pub fn rules(&self) -> &[Arc<Rule>] {
        &self.data.rules
    }

    /// Exact matches in original rule order, including every matching DENY.
    pub fn matching<'a>(
        &'a self,
        resource: &'a str,
        action: &'a str,
    ) -> impl Iterator<Item = &'a Rule> + 'a {
        let rules = &self.data.rules;
        let positions = match &self.data.plan {
            MatchPlan::Linear => None,
            MatchPlan::Indexed {
                positions, ranges, ..
            } => {
                let selected = if let Some(ranges) = ranges {
                    ranges
                        .get(resource)
                        .and_then(|actions| actions.get(action))
                        .cloned()
                } else {
                    let key = (resource, action);
                    let start = positions.partition_point(|&i| pair(&rules[usize::from(i)]) < key);
                    let end = start
                        + positions[start..]
                            .partition_point(|&i| pair(&rules[usize::from(i)]) == key);
                    Some(start..end)
                };
                Some(selected.map_or(&[][..], |range| &positions[range]))
            }
        };
        let mut linear = rules.iter();
        let mut indexed = positions.map(<[_]>::iter);
        std::iter::from_fn(move || {
            let rule = match &mut indexed {
                Some(positions) => &rules[usize::from(*positions.next()?)],
                None => linear.find(|rule| pair(rule) == (resource, action))?,
            };
            Some(rule.as_ref())
        })
    }

    // memory—v1: Deduplication is valid because all checks in a call hold one
    // registry read guard, and only (resource, action) affects registry status.
    pub fn resource_actions(&self) -> impl Iterator<Item = (&str, &str)> {
        let rules = &self.data.rules;
        let mut linear = rules.iter();
        let mut indexed = match &self.data.plan {
            MatchPlan::Linear => None,
            MatchPlan::Indexed {
                registry_positions, ..
            } => Some(registry_positions.iter()),
        };
        std::iter::from_fn(move || {
            let rule = match &mut indexed {
                Some(positions) => &rules[usize::from(*positions.next()?)],
                None => linear.next()?,
            };
            Some(pair(rule))
        })
    }
    /// Reuse the complete registration check only for the same registry.
    /// A changed registry must validate even unrelated keys again.
    pub fn registered_in(&self, registry: &RegistrySnapshot) -> bool {
        let stamp = (registry.generation().get(), *registry.content_hash());
        if self.data.registered.get() == Some(&stamp) {
            return true;
        }
        if self
            .resource_actions()
            .any(|(r, a)| registry.lookup(r, a) != RegistryLookup::Active)
        {
            return false;
        }
        let _ = self.data.registered.set(stamp);
        true
    }

    /// Serialize these validated rules; version hashes bind the returned bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, RuleSetContentError> {
        let bytes = serde_json::to_vec(&RuleSetContentEncode {
            rules: self.rules(),
        })
        .map_err(|error| RuleSetContentError::InvalidContent(error.to_string()))?;
        if bytes.len() > MAX_CONTENT_BYTES {
            return Err(RuleSetContentError::FieldTooLarge);
        }
        Ok(bytes)
    }
}

// One framing contract for persistence, hashing and zero-copy comparison.
fn visit_version_bytes(
    version: &[u8],
    content: &[u8],
    timestamp: &[u8],
    mut visit: impl FnMut(&[u8]),
) {
    visit(HASH_DOMAIN);
    for field in [version, content, timestamp] {
        visit(&(field.len() as u64).to_be_bytes());
        visit(field);
    }
}

/// Encode the first three fields of a rule-set version as DarkStar does.
/// Identity, tenant, confirmation and publication are bound separately.
pub fn canonical_rule_set_version_bytes(
    version: &[u8],
    content: &[u8],
    timestamp: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        HASH_DOMAIN.len() + version.len() + content.len() + timestamp.len() + 24,
    );
    visit_version_bytes(version, content, timestamp, |part| {
        bytes.extend_from_slice(part)
    });
    bytes
}

pub fn rule_set_version_digest(version: &[u8], content: &[u8], timestamp: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    visit_version_bytes(version, content, timestamp, |part| digest.update(part));
    digest.finalize().into()
}

/// A structurally valid, hash-checked version, not a published or approved one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrityCheckedRuleSetVersion {
    version: Vec<u8>,
    content: Arc<[u8]>,
    timestamp: Vec<u8>,
    hash: [u8; 32],
    rules: RuleSetContent,
}

impl IntegrityCheckedRuleSetVersion {
    pub fn verify(
        version: &[u8],
        content: &[u8],
        timestamp: &[u8],
        stored_hash_input: &[u8],
        stored_hash: &[u8],
    ) -> Result<Self, RuleSetContentError> {
        if version.is_empty() || content.is_empty() || timestamp.is_empty() {
            return Err(RuleSetContentError::EmptyVersionField);
        }
        if version.len() > MAX_VERSION_FIELD_BYTES
            || timestamp.len() > MAX_VERSION_FIELD_BYTES
            || content.len() > MAX_CONTENT_BYTES
        {
            return Err(RuleSetContentError::FieldTooLarge);
        }
        // Compare the stored framing without allocating another full body.
        let mut remaining = Some(stored_hash_input);
        visit_version_bytes(version, content, timestamp, |part| {
            remaining = remaining.and_then(|bytes| bytes.strip_prefix(part));
        });
        if remaining != Some(&[][..]) {
            return Err(RuleSetContentError::HashInputMismatch);
        }
        let hash: [u8; 32] = Sha256::digest(stored_hash_input).into();
        if stored_hash != hash {
            return Err(RuleSetContentError::HashMismatch);
        }
        let rules = RuleSetContent::parse(content)?;
        Ok(Self {
            version: version.to_vec(),
            content: Arc::from(content),
            timestamp: timestamp.to_vec(),
            hash,
            rules,
        })
    }

    pub fn version(&self) -> &[u8] {
        &self.version
    }

    pub fn content(&self) -> &[u8] {
        &self.content
    }

    pub fn timestamp(&self) -> &[u8] {
        &self.timestamp
    }

    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    pub fn rules(&self) -> &RuleSetContent {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_memo_is_bound_to_the_complete_registry() {
        use super::super::{RegistrationState, RegistryEntry};
        let rules = RuleSetContent::parse(br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"b","resource":"invoice","action":"write","effect":"DENY"}]}"#).unwrap();
        let registry = |actions| {
            RegistrySnapshot::new(
                std::num::NonZeroU64::new(1).unwrap(),
                [RegistryEntry {
                    resource: "invoice".into(),
                    actions,
                    state: RegistrationState::Active,
                }],
            )
            .unwrap()
        };
        let full = registry(vec!["read".into(), "write".into()]);
        let reduced = registry(vec!["read".into()]);
        assert!(rules.registered_in(&full));
        assert!(rules.clone().registered_in(&full));
        assert!(!rules.registered_in(&reduced));
        assert!(rules.registered_in(&full));
    }

    #[test]
    fn local_install_moves_unique_rules_and_refuses_to_copy_a_shared_version() {
        let content = RuleSetContent::parse(
            br#"{"rules":[{"ruleId":"x","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
        )
        .unwrap();
        let ptr = content.rules()[0].rule_id.as_ptr();
        assert!(content.clone().try_into_rules().is_none());
        let rules = content.try_into_rules().unwrap();
        assert_eq!(rules[0].rule_id.as_ptr(), ptr);
    }

    #[test]
    fn indexed_candidates_match_linear_order_at_capacity() {
        let rules: Vec<_> = (0..MAX_RULES)
            .map(|i| Rule {
                rule_id: i.to_string(),
                resource: format!("resource-{}", i % 19),
                action: format!("action-{}", i % 7),
                effect: if i % 2 == 0 {
                    RuleEffect::Deny
                } else {
                    RuleEffect::Allow
                },
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
            })
            .collect();
        let set = RuleSetContent::from_rules(rules.clone()).unwrap();
        assert!(set.rules().iter().map(Arc::as_ref).eq(&rules));
        assert_eq!(set.resource_actions().count(), 19 * 7);
        for (resource, action) in set.resource_actions() {
            let linear = rules
                .iter()
                .filter(|r| r.resource == resource && r.action == action);
            assert!(set.matching(resource, action).eq(linear));
        }
        assert_eq!(set.matching("resource-1", "missing").count(), 0);
        assert_eq!(set.matching("missing", "action-1").count(), 0);
        assert_eq!(
            RuleSetContent::from_rules(vec![])
                .unwrap()
                .matching("a", "b")
                .count(),
            0
        );
    }

    #[test]
    fn parses_both_effects_with_strict_scope_defaults() {
        let content = RuleSetContent::parse(
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","ownerScope":"all","tenantScope":"self+descendants"}]}"#,
        )
        .unwrap();
        assert_eq!(content.rules().len(), 2);
        assert_eq!(content.rules()[0].effect, RuleEffect::Allow);
        assert_eq!(content.rules()[0].owner_scope, OwnerScope::SelfUser);
        assert_eq!(content.rules()[0].tenant_scope, TenantScope::SelfTenant);
        assert_eq!(content.rules()[1].effect, RuleEffect::Deny);
        assert_eq!(content.rules()[1].owner_scope, OwnerScope::AllUsers);
        assert_eq!(
            content.rules()[1].tenant_scope,
            TenantScope::SelfAndDescendants
        );
    }

    #[test]
    fn rejects_unsupported_fields_effects_and_scopes() {
        for input in [
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","priority":1}]}"#.as_slice(),
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","condition":{}}]}"#.as_slice(),
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"MAYBE"}]}"#.as_slice(),
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","tenantScope":"everyone"}]}"#.as_slice(),
            br#"{"rules":[],"unknown":true}"#.as_slice(),
        ] {
            assert!(matches!(RuleSetContent::parse(input), Err(RuleSetContentError::InvalidContent(_))));
        }
    }

    #[test]
    fn validates_rule_identity_and_validity_before_exposing_content() {
        let duplicate = br#"{"rules":[{"ruleId":"a","resource":"r","action":"read","effect":"ALLOW"},{"ruleId":"a","resource":"r","action":"write","effect":"DENY"}]}"#;
        assert_eq!(
            RuleSetContent::parse(duplicate),
            Err(RuleSetContentError::DuplicateRuleId)
        );
        let invalid_window = br#"{"rules":[{"ruleId":"a","resource":"r","action":"read","effect":"ALLOW","validity":{"from":10,"until":10}}]}"#;
        assert_eq!(
            RuleSetContent::parse(invalid_window),
            Err(RuleSetContentError::InvalidValidity)
        );
        let empty_id =
            br#"{"rules":[{"ruleId":"","resource":"r","action":"read","effect":"ALLOW"}]}"#;
        assert_eq!(
            RuleSetContent::parse(empty_id),
            Err(RuleSetContentError::InvalidRule)
        );
        assert!(RuleSetContent::parse(br#"{"rules":[]}"#)
            .unwrap()
            .rules()
            .is_empty());
    }

    #[test]
    fn validity_window_is_half_open_and_invalid_windows_never_match() {
        let window = ValidityWindow {
            from: Some(10),
            until: Some(20),
        };
        assert!(!window.contains(9));
        assert!(window.contains(10));
        assert!(window.contains(19));
        assert!(!window.contains(20));
        assert!(!ValidityWindow {
            from: Some(20),
            until: Some(10)
        }
        .contains(15));
        assert!(ValidityWindow {
            from: None,
            until: None
        }
        .contains(i64::MIN));
    }

    #[test]
    fn canonical_hash_matches_darkstar_wire_encoding_and_detects_tampering() {
        let version = b"1";
        let content = br#"{"rules":[]}"#;
        let timestamp = b"2";
        let canonical = canonical_rule_set_version_bytes(version, content, timestamp);
        let digest = rule_set_version_digest(version, content, timestamp);
        assert_eq!(
            hex::encode(digest),
            "acfa2484faff30734536148117ab55cce5a3101ffc029ac40ccc6fe2238d1d0a"
        );
        let checked = IntegrityCheckedRuleSetVersion::verify(
            version, content, timestamp, &canonical, &digest,
        )
        .unwrap();
        assert_eq!(checked.version(), version);
        assert_eq!(checked.content(), content);
        let cloned = checked.clone();
        assert!(Arc::ptr_eq(&checked.content, &cloned.content));
        assert!(Arc::ptr_eq(&checked.rules.data, &cloned.rules.data));
        let mut extra = canonical.clone();
        extra.push(0);
        assert_eq!(
            IntegrityCheckedRuleSetVersion::verify(version, content, timestamp, &extra, &digest),
            Err(RuleSetContentError::HashInputMismatch)
        );
        assert!(checked.rules().rules().is_empty());
        assert_eq!(
            IntegrityCheckedRuleSetVersion::verify(
                version,
                br#"{"rules":[ ]}"#,
                timestamp,
                &canonical,
                &digest
            ),
            Err(RuleSetContentError::HashInputMismatch)
        );
        assert_eq!(
            IntegrityCheckedRuleSetVersion::verify(
                version, content, timestamp, &canonical, &[0; 32]
            ),
            Err(RuleSetContentError::HashMismatch)
        );
        assert_ne!(
            canonical_rule_set_version_bytes(b"ab", b"c", b"d"),
            canonical_rule_set_version_bytes(b"a", b"bc", b"d")
        );
    }

    #[test]
    fn rejects_oversized_input_before_decoding_or_hashing() {
        let oversized = vec![b' '; MAX_CONTENT_BYTES + 1];
        assert_eq!(
            RuleSetContent::parse(&oversized),
            Err(RuleSetContentError::FieldTooLarge)
        );
        assert_eq!(
            IntegrityCheckedRuleSetVersion::verify(&[1; 256], b"{}", b"1", &[], &[]),
            Err(RuleSetContentError::FieldTooLarge)
        );
    }

    #[test]
    fn constructed_rules_are_validated_and_round_trip_as_version_content() {
        let rule = Rule {
            rule_id: "invoice_read".into(),
            resource: "invoice".into(),
            action: "read".into(),
            effect: RuleEffect::Deny,
            validity: None,
            owner_scope: OwnerScope::SelfUser,
            tenant_scope: TenantScope::SelfTenant,
        };
        let content = RuleSetContent::from_rules(vec![rule.clone()]).unwrap();
        let bytes = content.to_json_bytes().unwrap();
        assert_eq!(RuleSetContent::parse(&bytes).unwrap(), content);
        assert_eq!(
            RuleSetContent::from_rules(vec![rule.clone(), rule]),
            Err(RuleSetContentError::DuplicateRuleId)
        );
    }
}

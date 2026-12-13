//! Canonical, path-copied Merkle tree over (family, row key). Branches split
//! at the first differing bit, so insertion order never affects the digest.
//! Governance only appends or replaces rows (removal is an encoded state).
use super::{ContentFamily, ContentMirrorError};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};

type Hash = [u8; 32];

#[derive(Clone, Default)]
pub(super) struct Commitment(Option<Arc<Node>>);

#[derive(Clone)]
struct Node {
    path: Hash,
    digest: OnceLock<Hash>,
    branch: Option<(u16, [Arc<Node>; 2])>,
}

fn side(path: &Hash, bit: u16) -> usize {
    usize::from((path[usize::from(bit / 8)] >> (7 - bit % 8)) & 1)
}

impl Node {
    fn hash(&self) -> Hash {
        *self.digest.get_or_init(|| {
            let (bit, children) = self.branch.as_ref().expect("leaf digest initialized");
            Sha256::new()
                .chain_update(b"astrallight/mirror/branch/2\0")
                .chain_update(bit.to_be_bytes())
                .chain_update(children[0].hash())
                .chain_update(children[1].hash())
                .finalize()
                .into()
        })
    }

    fn insert(
        root: &mut Arc<Node>,
        leaf: Arc<Node>,
        replacing: bool,
    ) -> Result<(), ContentMirrorError> {
        let split = root
            .path
            .iter()
            .zip(leaf.path)
            .enumerate()
            .find_map(|(i, (a, b))| {
                (*a != b).then(|| (i * 8) as u16 + (*a ^ b).leading_zeros() as u16)
            })
            .unwrap_or(256);
        let bit = root.branch.as_ref().map_or(256, |(bit, _)| *bit);
        if split < bit {
            if replacing {
                return Err(ContentMirrorError::Invalid);
            }
            let path = leaf.path;
            let mut children = [root.clone(), leaf];
            if side(&path, split) == 0 {
                children.swap(0, 1);
            }
            *root = Arc::new(Node {
                path,
                digest: OnceLock::new(),
                branch: Some((split, children)),
            });
        } else if bit == 256 {
            if !replacing {
                return Err(ContentMirrorError::Invalid);
            }
            *root = leaf;
        } else {
            let node = Arc::make_mut(root);
            node.digest.take();
            let (_, children) = node.branch.as_mut().ok_or(ContentMirrorError::Invalid)?;
            Self::insert(&mut children[side(&leaf.path, bit)], leaf, replacing)?;
        }
        Ok(())
    }
}

impl Commitment {
    pub(super) fn digest(&self) -> Hash {
        self.0.as_ref().map_or_else(
            || Sha256::digest(b"astrallight/mirror/empty/2\0").into(),
            |node| node.hash(),
        )
    }
    pub(super) fn put(
        &mut self,
        family: ContentFamily,
        key: &[u8],
        value: &[u8],
        replacing: bool,
    ) -> Result<(), ContentMirrorError> {
        let path: Hash = Sha256::new()
            .chain_update(b"astrallight/mirror/key/2\0")
            .chain_update([family as u8])
            .chain_update(key)
            .finalize()
            .into();
        let digest: Hash = Sha256::new()
            .chain_update(b"astrallight/mirror/leaf/2\0")
            .chain_update(path)
            .chain_update(value)
            .finalize()
            .into();
        let leaf = Arc::new(Node {
            path,
            digest: OnceLock::from(digest),
            branch: None,
        });
        match &mut self.0 {
            Some(root) => Node::insert(root, leaf, replacing),
            None if replacing => Err(ContentMirrorError::Invalid),
            None => {
                self.0 = Some(leaf);
                Ok(())
            }
        }
    }
}

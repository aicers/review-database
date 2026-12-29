//! The digest of the rule outlines now in use: one hash over the text
//! conditions of the public signature rules that the Unsupervised Engine
//! compares raw events with.
//!
//! Every [`RuleLikeness::Compared`] carries the digest of the outlines it was
//! made with. A reader compares it with the one stored here to tell whether a
//! stored result was made with other rules. This crate computes neither, and
//! compares nothing itself.
//!
//! [`RuleLikeness::Compared`]: review_protocol::types::RuleLikeness::Compared

use anyhow::{Context, Result};
use rocksdb::ColumnFamily;

use crate::{Store, tables};

/// The key of the single row of the `rule outlines digest` family.
const DIGEST_KEY: &[u8] = b"digest";

impl Store {
    /// Returns the digest of the rule outlines now in use, the last one
    /// [`Store::set_rule_outlines_digest`] stored; `None` until one is.
    ///
    /// A [`RuleLikeness::Compared`] stored with a detection or a cluster was
    /// made with other rules than those now in use if its `rules_digest`
    /// differs.
    ///
    /// [`RuleLikeness::Compared`]: review_protocol::types::RuleLikeness::Compared
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored value is
    /// not a digest.
    pub fn rule_outlines_digest(&self) -> Result<Option<[u8; 32]>> {
        self.states
            .db()
            .get_cf(self.rule_outlines_digest_family(), DIGEST_KEY)
            .context("cannot read rule outlines digest")?
            .map(|value| {
                value
                    .as_slice()
                    .try_into()
                    .context("stored rule outlines digest is not 32 bytes")
            })
            .transpose()
    }

    /// Stores `digest` as that of the rule outlines now in use, replacing the
    /// one before.
    ///
    /// The caller computes it. No stored rule likeness is changed or deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn set_rule_outlines_digest(&self, digest: &[u8; 32]) -> Result<()> {
        self.states
            .db()
            .put_cf(self.rule_outlines_digest_family(), DIGEST_KEY, digest)
            .context("cannot write rule outlines digest")
    }

    fn rule_outlines_digest_family(&self) -> &ColumnFamily {
        self.states
            .db()
            .cf_handle(tables::RULE_OUTLINES_DIGEST)
            .expect("StateDb::open creates every family of MAP_NAMES")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::{backup, test::acquire_db_permit};

    #[test]
    fn the_digest_is_none_until_set_and_then_the_last_one_set() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        assert_eq!(store.rule_outlines_digest().unwrap(), None);
        // Bytes that differ, so that a cut or reversed digest shows.
        let first = std::array::from_fn(|i| u8::try_from(i).unwrap());
        for digest in [first, [0; 32], [0xff; 32]] {
            store.set_rule_outlines_digest(&digest).unwrap();
            assert_eq!(store.rule_outlines_digest().unwrap(), Some(digest));
        }
        store.set_rule_outlines_digest(&first).unwrap();
        drop(store);

        let store = Store::new(data.path(), backup.path(), None).unwrap();
        assert_eq!(store.rule_outlines_digest().unwrap(), Some(first));
    }

    #[test]
    fn a_restore_brings_back_the_digest_of_the_backup() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup_dir.path(), None).unwrap();
        let store = Arc::new(RwLock::new(store));
        let digest = || store.read().unwrap().rule_outlines_digest().unwrap();
        let set = |digest| {
            let store = store.read().unwrap();
            store.set_rule_outlines_digest(&digest).unwrap();
        };
        backup::create(&store, true, 3).unwrap();
        set([1; 32]);
        backup::create(&store, true, 3).unwrap();
        set([2; 32]);
        assert_eq!(digest(), Some([2; 32]));

        backup::restore(&store, Some(2)).unwrap();
        assert_eq!(digest(), Some([1; 32]));
        backup::restore(&store, Some(1)).unwrap();
        assert_eq!(digest(), None);
    }

    #[test]
    fn a_stored_value_of_another_length_is_an_error() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        store
            .states
            .db()
            .put_cf(store.rule_outlines_digest_family(), DIGEST_KEY, [1; 31])
            .unwrap();
        assert!(store.rule_outlines_digest().is_err());
    }
}

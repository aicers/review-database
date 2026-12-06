use std::marker::PhantomData;

use rocksdb::OptimisticTransactionDB;

use super::MAP_NAMES;
use crate::test::{DbGuard, acquire_db_permit};

/// A database carrying every column family, with a record type for the suite's helpers.
pub(super) struct TestDatabase<R> {
    pub(super) db: OptimisticTransactionDB,
    _dir: tempfile::TempDir,
    _permit: DbGuard<'static>,
    _record: PhantomData<R>,
}

impl<R> TestDatabase<R> {
    pub(super) fn new() -> Self {
        let permit = acquire_db_permit();
        let dir = tempfile::tempdir().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let db = OptimisticTransactionDB::open_cf(&opts, dir.path().join("states.db"), MAP_NAMES)
            .unwrap();
        Self {
            db,
            _dir: dir,
            _permit: permit,
            _record: PhantomData,
        }
    }
}

pub(super) fn timestamp(secs: i64) -> jiff::Timestamp {
    crate::test::from_second(secs, 0)
}

/// A canonical `UUIDv4` request key derived from a short test name.
///
/// An install records the digest of the request it was submitted with,
/// and a row carrying one is reachable only under a key of that shape, so
/// the tests name their attempts through here rather than with the bare
/// labels they read as. The mapping is a pure function of the name, so a
/// test that stores under one name and asserts under the same one sees
/// the same key.
pub(super) fn key(name: &str) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut state = OFFSET;
    let fold = |state: &mut u64| {
        for byte in name.as_bytes() {
            *state ^= u64::from(*byte);
            *state = state.wrapping_mul(PRIME);
        }
        *state
    };
    let low = fold(&mut state);
    let high = fold(&mut state);
    let mut nibbles: Vec<char> = format!("{low:016x}{high:016x}").chars().collect();
    // The version nibble is `4`, and the variant nibble is one of `8`,
    // `9`, `a` or `b`; every other nibble carries the hash. The string is
    // two `{:016x}` of a `u64` each, so both indexes are in bounds.
    nibbles[12] = '4';
    nibbles[16] = '9';
    let hex: String = nibbles.into_iter().collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

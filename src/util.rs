//! Utility functions for the review database.

use std::net::IpAddr;

pub(crate) trait ContentionError {
    fn is_contention(&self) -> bool;
}

impl ContentionError for rocksdb::Error {
    fn is_contention(&self) -> bool {
        contention_kind(&self.kind())
    }
}

fn contention_kind(kind: &rocksdb::ErrorKind) -> bool {
    matches!(
        kind,
        rocksdb::ErrorKind::Busy | rocksdb::ErrorKind::TryAgain
    )
}

impl ContentionError for anyhow::Error {
    fn is_contention(&self) -> bool {
        if let Some(error) = self
            .chain()
            .find_map(|cause| cause.downcast_ref::<rocksdb::Error>())
        {
            return error.is_contention();
        }
        self.chain()
            .any(|cause| cause.to_string().starts_with("Resource busy:"))
    }
}

pub(crate) fn is_contention<E: ContentionError>(error: &E) -> bool {
    error.is_contention()
}

/// Returns an error that [`is_contention`] recognizes, for a transaction that
/// finds, before its commit would, that somebody else changed what it read.
pub(crate) fn conflict(what: &'static str) -> anyhow::Error {
    anyhow::anyhow!("Resource busy: {what}")
}

/// Repeats the entire operation after a transient transaction conflict.
pub(crate) fn retry_on_contention<T, E: ContentionError>(
    mut operation: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    loop {
        match operation() {
            Err(error) if is_contention(&error) => {}
            result => return result,
        }
    }
}

/// Country code used when a lookup was attempted but found no valid country.
///
/// This follows CLDR's "Unknown or Invalid Territory" code.
pub const COUNTRY_CODE_UNKNOWN: [u8; 2] = *b"ZZ";

/// Country code used when no country lookup was performed.
///
/// This meaning is specific to `review-database`.
pub const COUNTRY_CODE_UNRESOLVED: [u8; 2] = *b"XX";

/// Formats a two-letter country code for display output.
#[must_use]
pub(crate) fn country_code_as_str(code: &[u8; 2]) -> &str {
    std::str::from_utf8(code).unwrap_or("ZZ")
}

/// Looks up the country code for the given IP address.
///
/// # Arguments
///
/// * `locator` - The `IP2Location` database to use for the lookup
/// * `addr` - The IP address to look up
///
/// # Returns
///
/// Returns the two-letter country code for the IP address, or `ZZ` if the lookup fails.
#[must_use]
pub fn find_ip_country(locator: &ip2location::DB, addr: IpAddr) -> String {
    country_code_as_str(&lookup_country_code(locator, addr)).to_owned()
}

/// Looks up and validates a stored two-letter country code.
#[must_use]
pub(crate) fn lookup_country_code(locator: &ip2location::DB, addr: IpAddr) -> [u8; 2] {
    locator
        .ip_lookup(addr)
        .ok()
        .and_then(|record| get_record_country_short_name(&record).and_then(parse_country_code))
        .unwrap_or(COUNTRY_CODE_UNKNOWN)
}

/// Returns whether a stored country code matches a filter value.
///
/// Placeholder codes compare equal to themselves, just like real country codes.
#[must_use]
pub(crate) fn stored_country_code_matches(stored: [u8; 2], filter: [u8; 2]) -> bool {
    stored == filter
}

fn parse_country_code(code: &str) -> Option<[u8; 2]> {
    let bytes = code.as_bytes();
    if bytes.len() == 2 && bytes.iter().all(u8::is_ascii_alphabetic) {
        Some([bytes[0], bytes[1]])
    } else {
        None
    }
}

fn get_record_country_short_name<'a>(record: &'a ip2location::Record<'_>) -> Option<&'a str> {
    use ip2location::Record;
    match record {
        Record::ProxyDb(r) => r.country.as_ref().map(|c| c.short_name.as_ref()),
        Record::LocationDb(r) => r.country.as_ref().map(|c| c.short_name.as_ref()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COUNTRY_CODE_UNKNOWN, COUNTRY_CODE_UNRESOLVED, country_code_as_str, parse_country_code,
        stored_country_code_matches,
    };

    #[test]
    fn country_code_as_str_formats_unresolved_code() {
        assert_eq!(country_code_as_str(&COUNTRY_CODE_UNRESOLVED), "XX");
    }

    #[test]
    fn country_code_as_str_returns_invalid_fallback_for_non_utf8() {
        assert_eq!(country_code_as_str(&[0xFF, 0xFE]), "ZZ");
    }

    #[test]
    fn parse_country_code_rejects_invalid_values() {
        assert_eq!(parse_country_code("US"), Some(*b"US"));
        assert_eq!(parse_country_code("USA"), None);
        assert_eq!(parse_country_code("1A"), None);
    }

    #[test]
    fn stored_country_code_matches_includes_placeholders() {
        assert!(stored_country_code_matches(
            COUNTRY_CODE_UNRESOLVED,
            COUNTRY_CODE_UNRESOLVED
        ));
        assert!(stored_country_code_matches(
            COUNTRY_CODE_UNKNOWN,
            COUNTRY_CODE_UNKNOWN
        ));
        assert!(!stored_country_code_matches(
            COUNTRY_CODE_UNRESOLVED,
            *b"US"
        ));
    }

    #[test]
    fn stored_country_code_matches_is_case_sensitive() {
        assert!(stored_country_code_matches(*b"US", *b"US"));
        assert!(!stored_country_code_matches(*b"US", *b"us"));
    }
}

#[cfg(test)]
mod contention_tests {
    use anyhow::anyhow;
    use rocksdb::{ErrorKind, OptimisticTransactionDB};

    use super::{contention_kind, is_contention, retry_on_contention};

    #[derive(Debug, thiserror::Error)]
    #[error("wrapped database error")]
    struct WrappedError(#[source] rocksdb::Error);

    #[test]
    fn classifies_kinds_and_anyhow_fallback() {
        assert!(contention_kind(&ErrorKind::Busy));
        assert!(contention_kind(&ErrorKind::TryAgain));
        assert!(!contention_kind(&ErrorKind::InvalidArgument));
        assert!(is_contention(&anyhow!("Resource busy: conflict")));
        assert!(is_contention(
            &anyhow!("Resource busy: conflict").context("committing")
        ));
        assert!(!is_contention(&anyhow!("other failure")));
        let file = tempfile::NamedTempFile::new().unwrap();
        let Err(error) =
            OptimisticTransactionDB::<rocksdb::SingleThreaded>::open_default(file.path())
        else {
            panic!("a file cannot be opened as a database directory");
        };
        assert!(!is_contention(&error));
        assert!(!is_contention(&anyhow::Error::new(error)));
    }

    #[test]
    fn retries_a_real_commit_conflict_and_returns_other_errors() -> anyhow::Result<()> {
        fn failing_commit() -> anyhow::Result<()> {
            Err(anyhow!("unrelated commit failure"))
        }
        let dir = tempfile::tempdir()?;
        let db: OptimisticTransactionDB = OptimisticTransactionDB::open_default(dir.path())?;
        let mut attempts = 0;
        let value = retry_on_contention(|| {
            attempts += 1;
            let txn = db.transaction();
            txn.get_for_update(b"key", true)?;
            txn.put(b"key", b"ours")?;
            if attempts == 1 {
                db.put(b"key", b"other")?;
            }
            if let Err(error) = txn.commit() {
                assert!(is_contention(&error));
                let wrapped = anyhow::Error::new(WrappedError(error));
                assert!(is_contention(&wrapped));
                return Err(wrapped.context("committing"));
            }
            Ok::<_, anyhow::Error>(42)
        })?;
        assert_eq!((attempts, value), (2, 42));
        let mut attempts = 0;
        let error = retry_on_contention(|| -> anyhow::Result<()> {
            attempts += 1;
            failing_commit()?;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.to_string(), "unrelated commit failure");
        Ok(())
    }
}

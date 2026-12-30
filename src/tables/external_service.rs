//! The external service table.

use std::mem::size_of;

use anyhow::Result;
use num_derive::{FromPrimitive, ToPrimitive};
use rocksdb::OptimisticTransactionDB;
use serde::{Deserialize, Serialize};
use strum_macros::EnumString;

use super::{ExternalServiceConfig, ExternalServiceStatus, Lifecycle};
use crate::{Map, Table, UniqueKey, tables::Value as ValueTrait, types::FromKeyValue};

#[derive(
    Serialize,
    Deserialize,
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    EnumString,
    FromPrimitive,
    ToPrimitive,
)]
#[repr(u32)]
#[strum(serialize_all = "snake_case")]
pub enum ExternalServiceKind {
    DataStore = 1,
    TiContainer = 2,
    Siro = 3,
    Flared = 4,
    Arc = 5,
}

impl ExternalServiceKind {
    /// Returns the package-id this kind is deployed from, or `None` if no
    /// package deploys it.
    ///
    /// The strings are the canonical package-id registry's literals, which
    /// `aicers/bootler` `core/src/product.rs` is the authority for; each is
    /// paired here with the variant naming the module that package is. A
    /// value changed here without changing it there is a contradiction of
    /// that table, not a local decision.
    ///
    /// [`TiContainer`](Self::TiContainer) is `None` because the registry has
    /// no entry for it: it is a threat-intelligence container that no package
    /// deploys, so the answer is the absence of one rather than a guess.
    ///
    /// [`Siro`](Self::Siro) and [`Flared`](Self::Flared) are `siro` and
    /// `flared`, as listed in the registry. [`Arc`](Self::Arc) is `arc`,
    /// recorded here ahead of the registry; the registry entry that follows
    /// must use this same literal.
    ///
    /// The match is exhaustive with no wildcard arm on purpose: a variant
    /// added later fails to compile until someone decides what deploys it.
    #[must_use]
    pub fn package_id(&self) -> Option<&'static str> {
        match self {
            Self::DataStore => Some("giganto"),
            Self::TiContainer => None,
            Self::Siro => Some("siro"),
            Self::Flared => Some("flared"),
            Self::Arc => Some("arc"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ExternalService {
    pub node_id: u32,
    pub key: String,
    pub kind: ExternalServiceKind,
    pub status: ExternalServiceStatus,
    pub draft: Option<ExternalServiceConfig>,
    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label, not required to be semver. Build identity is
    /// `(installed_version, installed_commit)`; the version alone does not
    /// identify a build.
    pub installed_version: Option<String>,
    /// The commit of the build installed on the host, as the host reports it.
    pub installed_commit: Option<String>,
    /// The install and run state of the build on the host.
    pub lifecycle: Lifecycle,
    /// The addresses this instance actually bound, as `(config key, host:port)`
    /// pairs reported by the host.
    ///
    /// `REview` chooses the addresses and sends them in the install request,
    /// and the host renders them verbatim before the unit starts, so this is
    /// not how the addresses become known — they are known already. What only
    /// the host can say is whether it agrees: that the listener came up on
    /// the address it was given, and an instance that failed to bind reports
    /// nothing here, which is the signal. So this is recorded rather than
    /// derived from `draft`. It is observed state, while `draft` carries
    /// intent; a later configuration edit must not rewrite what the host
    /// reported.
    pub bound_addrs: Vec<(String, String)>,
    /// The instance number this row is, or `None` for a record with no
    /// instance dimension.
    ///
    /// It is the number [`InstanceAllocation`](crate::InstanceAllocation) holds
    /// for the instance this row was created for, never a value parsed out of
    /// `key`, which has no documented format. A core component's class has no
    /// instance dimension, so a row for one carries `None`, on the same terms
    /// as [`OperationAttempt::instance`](crate::OperationAttempt::instance);
    /// so does a row written before any number was recorded.
    ///
    /// Like the install-state fields beside it, this is observed state: it is
    /// written when the row is created for an allocated instance, and an edit
    /// to `draft` never changes it.
    pub instance: Option<u32>,
    /// The digest of the managed config the host last applied and recorded,
    /// as the host reports it, or `None` when nothing was applied or the host
    /// reported none — after an install that ended held, for example.
    ///
    /// Like the install-state fields beside it, this is observed state: the
    /// host reports it and this crate stores what the caller writes, without
    /// computing, validating or comparing it against `draft`. An edit to
    /// `draft` never changes it.
    pub applied_config_digest: Option<String>,
    /// The listen port of the last managed-config apply that passed the
    /// host's health check, as the host reports it, or `None` when the host
    /// reported none.
    ///
    /// Observed state on the same terms as `applied_config_digest`: the host
    /// reports it, this crate stores what the caller writes without checking
    /// it against `draft` or any range, and an edit to `draft` never changes
    /// it.
    pub applied_listen_port: Option<u16>,
}

impl ExternalService {
    /// Creates a newly registered external service, with no build installed yet.
    ///
    /// `installed_version`, `installed_commit`, `lifecycle`, `bound_addrs`,
    /// `applied_config_digest` and `applied_listen_port` describe what a host
    /// reports, and registration precedes any report, so `lifecycle` starts
    /// [`Lifecycle::NotInstalled`] and the others empty. Install state is
    /// written afterwards by assigning to the fields of a record read back
    /// from the database, and `instance` on the same terms: it starts `None`
    /// and is set by whoever creates the row for an allocated instance.
    ///
    /// # Errors
    ///
    /// Returns an error if `config` fails to be `validate`-ed.
    pub fn new(
        node_id: u32,
        key: String,
        kind: ExternalServiceKind,
        status: ExternalServiceStatus,
        draft: Option<String>,
    ) -> Result<Self> {
        let draft = draft.map(TryInto::try_into).transpose()?;
        Ok(Self {
            node_id,
            key,
            kind,
            status,
            draft,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: Vec::new(),
            instance: None,
            applied_config_digest: None,
            applied_listen_port: None,
        })
    }
}

impl FromKeyValue for ExternalService {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            key.len() >= 4,
            "invalid ExternalService key length: {}",
            key.len()
        );
        let value: Value = super::deserialize(value)?;

        let (node_id, key) = key.split_at(size_of::<u32>());
        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(node_id);
        let node_id = u32::from_be_bytes(buf);
        let key = std::str::from_utf8(key)?.to_string();

        Ok(Self {
            node_id,
            key,
            kind: value.kind,
            status: value.status,
            draft: value.draft,
            installed_version: value.installed_version,
            installed_commit: value.installed_commit,
            lifecycle: Lifecycle::from_stored_index(value.lifecycle),
            bound_addrs: value.bound_addrs,
            instance: value.instance,
            applied_config_digest: value.applied_config_digest,
            applied_listen_port: value.applied_listen_port,
        })
    }
}

impl UniqueKey for ExternalService {
    type AsBytes<'a> = Vec<u8>;

    fn unique_key(&self) -> Vec<u8> {
        let mut buf = self.node_id.to_be_bytes().to_vec();
        buf.extend(self.key.as_bytes());
        buf
    }
}

impl ValueTrait for ExternalService {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        let value = Value {
            kind: self.kind,
            status: self.status,
            draft: self.draft.clone(),
            installed_version: self.installed_version.clone(),
            installed_commit: self.installed_commit.clone(),
            lifecycle: self.lifecycle.to_stored_index(),
            bound_addrs: self.bound_addrs.clone(),
            instance: self.instance,
            applied_config_digest: self.applied_config_digest.clone(),
            applied_listen_port: self.applied_listen_port,
        };
        super::serialize(&value).expect("serializable")
    }
}

/// The persisted form of an [`ExternalService`].
///
/// `lifecycle` is the [`Lifecycle`] variant index rather than the enum itself:
/// a derived enum field fails the whole row when it meets a variant index this
/// build does not know, whereas a `u8` reads back and resolves to
/// [`Lifecycle::Unknown`]. The bytes are the same either way.
///
/// A new field is appended, never inserted.
#[derive(Serialize, Deserialize)]
struct Value {
    kind: ExternalServiceKind,
    status: ExternalServiceStatus,
    draft: Option<ExternalServiceConfig>,
    installed_version: Option<String>,
    installed_commit: Option<String>,
    lifecycle: u8,
    bound_addrs: Vec<(String, String)>,
    instance: Option<u32>,
    applied_config_digest: Option<String>,
    applied_listen_port: Option<u16>,
}

/// Functions for the external services table.
impl<'d> Table<'d, ExternalService> {
    /// Opens the `external services` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::EXTERNAL_SERVICES).map(Table::new)
    }

    /// Returns the underlying map, so a test can write bytes this crate would
    /// never produce — a record from a build that knows more lifecycle values
    /// than this one.
    #[cfg(test)]
    pub(crate) fn raw(&self) -> &Map<'_> {
        &self.map
    }

    /// Returns an external service with the given `node_id` and `id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the external service does not exist or the database operation fails.
    pub fn get(&self, node_id: u32, id: &str) -> Result<Option<ExternalService>> {
        let mut key = node_id.to_be_bytes().to_vec();
        key.extend(id.as_bytes());
        let Some(value) = self.map.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(ExternalService::from_key_value(&key, value.as_ref())?))
    }

    /// Deletes the external service with given `node_id` and `id`.
    ///
    /// # Errors
    ///
    /// Returns `None` if the table does not exist.
    pub fn delete(&self, node_id: u32, id: &str) -> Result<()> {
        let mut key = node_id.to_be_bytes().to_vec();
        key.extend(id.as_bytes());
        self.map.delete(&key)
    }

    /// Updates the `ExternalService` in the database.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`](crate::EntryError) inside the error, and
    /// changes nothing, checked in this order: `NotFound` if `old` is not
    /// stored; `Changed` if the stored service is not `old`; `Taken` if the key
    /// of `new` is not that of `old` and a service has it. Returns an error if
    /// the database operation fails.
    pub fn update(&self, old: &ExternalService, new: &ExternalService) -> Result<()> {
        let (ok, ov) = (old.unique_key(), old.value());
        let (nk, nv) = (new.unique_key(), new.value());
        self.replace_row((&ok, &ov), (&nk, &nv))
    }
}

#[cfg(test)]
mod test {
    #[test]
    fn rejects_short_keys() {
        use crate::types::FromKeyValue;
        for len in [0, 3] {
            let error = super::ExternalService::from_key_value(&vec![0; len], &[]).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("ExternalService key length: {len}"))
            );
        }
    }

    use std::sync::Arc;

    use super::*;
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::{Iterable, Store};

    const VALID_TOML: &str = r#"test = "true""#;

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    fn create_external_service(
        node_id: u32,
        key: &str,
        kind: ExternalServiceKind,
        draft: Option<&str>,
    ) -> ExternalService {
        ExternalService::new(
            node_id,
            key.to_string(),
            kind,
            ExternalServiceStatus::Enabled,
            draft.map(ToString::to_string),
        )
        .unwrap()
    }

    #[test]
    fn external_service_kind_package_id() {
        assert_eq!(ExternalServiceKind::DataStore.package_id(), Some("giganto"));
        assert_eq!(ExternalServiceKind::TiContainer.package_id(), None);
        assert_eq!(ExternalServiceKind::Siro.package_id(), Some("siro"));
        assert_eq!(ExternalServiceKind::Flared.package_id(), Some("flared"));
        assert_eq!(ExternalServiceKind::Arc.package_id(), Some("arc"));

        // A variant added later must fail this match too, so the assertions
        // above cannot fall behind the enum once its arm is written.
        match ExternalServiceKind::DataStore {
            ExternalServiceKind::DataStore
            | ExternalServiceKind::TiContainer
            | ExternalServiceKind::Siro
            | ExternalServiceKind::Flared
            | ExternalServiceKind::Arc => {}
        }
    }

    /// The discriminants and spellings are a contract with every caller that
    /// stores or parses a kind, so each one is pinned, the existing ones
    /// included.
    #[test]
    fn external_service_kind_discriminants_and_spellings() {
        use num_traits::{FromPrimitive, ToPrimitive};

        let expected = [
            (ExternalServiceKind::DataStore, 1_u32, "data_store"),
            (ExternalServiceKind::TiContainer, 2, "ti_container"),
            (ExternalServiceKind::Siro, 3, "siro"),
            (ExternalServiceKind::Flared, 4, "flared"),
            (ExternalServiceKind::Arc, 5, "arc"),
        ];
        for (kind, number, spelling) in expected {
            assert_eq!(kind as u32, number);
            assert_eq!(kind.to_u32(), Some(number));
            assert_eq!(ExternalServiceKind::from_u32(number), Some(kind));
            assert_eq!(spelling.parse::<ExternalServiceKind>().unwrap(), kind);
        }
        assert_eq!(ExternalServiceKind::from_u32(0), None);
        assert_eq!(ExternalServiceKind::from_u32(6), None);
        assert!("siro_flared".parse::<ExternalServiceKind>().is_err());
    }

    /// Serde stores variant indices, not the explicit discriminants. Pin
    /// both the kind encoding and a whole row for every existing kind.
    #[test]
    fn external_service_kind_stored_encoding() {
        for (kind, index) in [
            (ExternalServiceKind::DataStore, 0_u8),
            (ExternalServiceKind::TiContainer, 1),
            (ExternalServiceKind::Siro, 2),
            (ExternalServiceKind::Flared, 3),
            (ExternalServiceKind::Arc, 4),
        ] {
            assert_eq!(super::super::serialize(&kind).unwrap(), [index]);
            let decoded: ExternalServiceKind = super::super::deserialize(&[index]).unwrap();
            assert_eq!(decoded, kind);

            let service = create_external_service(1, "service", kind, None);
            let expected = [index, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(service.value(), expected);
            assert_eq!(
                ExternalService::from_key_value(&service.unique_key(), &expected).unwrap(),
                service
            );
        }
    }

    #[test]
    fn new_kinds_insert_and_read_back() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        for (key, kind) in [
            ("001.siro", ExternalServiceKind::Siro),
            ("001.flared", ExternalServiceKind::Flared),
            ("001.arc", ExternalServiceKind::Arc),
        ] {
            let mut external_service = create_external_service(1, key, kind, Some(VALID_TOML));
            external_service.applied_config_digest = Some("sha256:0123abcd".to_string());
            external_service.applied_listen_port = Some(9002);
            table.insert(&external_service).unwrap();
            let stored = table.get(1, key).unwrap().unwrap();
            assert_eq!(stored, external_service);
            assert_eq!(stored.kind, kind);
            table.delete(1, key).unwrap();
            assert!(table.get(1, key).unwrap().is_none());
        }
    }

    #[test]
    fn new_external_service_has_no_applied_config() {
        let external_service =
            create_external_service(1, "001.siro", ExternalServiceKind::Siro, Some(VALID_TOML));
        assert_eq!(external_service.applied_config_digest, None);
        assert_eq!(external_service.applied_listen_port, None);
    }

    /// The applied config is stored verbatim, `None` and the port bounds
    /// included, and nothing about it is derived from or checked against
    /// `draft`.
    #[test]
    fn applied_config_round_trips() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let mut previous: Option<ExternalService> = None;
        for (digest, port) in [
            (Some("sha256:0123abcd"), Some(u16::MAX)),
            (Some(""), Some(0)),
            (Some("not a digest"), Some(1)),
            (None, Some(8443)),
            (Some("sha256:ffff"), None),
            (None, None),
        ] {
            let mut external_service = create_external_service(
                1,
                "001.flared",
                ExternalServiceKind::Flared,
                Some(VALID_TOML),
            );
            external_service.applied_config_digest = digest.map(str::to_string);
            external_service.applied_listen_port = port;

            let restored = ExternalService::from_key_value(
                &external_service.unique_key(),
                &external_service.value(),
            )
            .unwrap();
            assert_eq!(restored, external_service);

            match &previous {
                None => table.insert(&external_service).unwrap(),
                Some(previous) => table.update(previous, &external_service).unwrap(),
            }
            let stored = table.get(1, "001.flared").unwrap().unwrap();
            assert_eq!(stored, external_service);
            assert_eq!(stored.applied_config_digest.as_deref(), digest);
            assert_eq!(stored.applied_listen_port, port);
            previous = Some(stored);
        }
    }

    /// The host reporting no digest over one it reported before clears it.
    #[test]
    fn none_over_a_stored_applied_config_digest_reads_back_none() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let mut applied =
            create_external_service(1, "001.siro", ExternalServiceKind::Siro, Some(VALID_TOML));
        applied.applied_config_digest = Some("sha256:0123abcd".to_string());
        applied.applied_listen_port = Some(9000);
        table.insert(&applied).unwrap();

        let mut held = table.get(1, "001.siro").unwrap().unwrap();
        held.applied_config_digest = None;
        table.update(&applied, &held).unwrap();
        let stored = table.get(1, "001.siro").unwrap().unwrap();
        assert_eq!(stored.applied_config_digest, None);
        assert_eq!(stored.applied_listen_port, Some(9000));
    }

    /// A draft edit carries the applied config the host reported forward
    /// untouched.
    #[test]
    fn a_draft_edit_leaves_the_applied_config() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let mut external_service =
            create_external_service(1, "001.siro", ExternalServiceKind::Siro, Some(VALID_TOML));
        external_service.applied_config_digest = Some("sha256:0123abcd".to_string());
        external_service.applied_listen_port = Some(u16::MAX);
        table.insert(&external_service).unwrap();

        let stored = table.get(1, "001.siro").unwrap().unwrap();
        let mut edited = stored.clone();
        edited.draft = Some(r#"edited = "true""#.to_string().try_into().unwrap());
        table.update(&stored, &edited).unwrap();

        let stored = table.get(1, "001.siro").unwrap().unwrap();
        assert_eq!(stored.draft, edited.draft);
        assert_eq!(
            stored.applied_config_digest.as_deref(),
            Some("sha256:0123abcd")
        );
        assert_eq!(stored.applied_listen_port, Some(u16::MAX));
    }

    #[test]
    fn external_service_creation() {
        let external_service = create_external_service(
            1,
            "test_key",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        assert_eq!(external_service.node_id, 1);
        assert_eq!(external_service.key, "test_key");
        assert_eq!(external_service.kind, ExternalServiceKind::DataStore);
        assert_eq!(
            external_service.draft.as_ref().unwrap().as_ref(),
            VALID_TOML
        );

        let invalid = "invalid";
        assert!(
            ExternalService::new(
                1,
                "test_key".to_string(),
                ExternalServiceKind::DataStore,
                ExternalServiceStatus::Enabled,
                Some(invalid.to_string()),
            )
            .is_err()
        );
    }

    #[test]
    fn config_try_from() {
        let config = ExternalServiceConfig::try_from(VALID_TOML.to_string()).unwrap();
        assert_eq!(config.as_ref(), VALID_TOML);
    }

    #[test]
    fn serialization() {
        let external_service = create_external_service(
            1,
            "test_key",
            ExternalServiceKind::TiContainer,
            Some(VALID_TOML),
        );
        let serialized = external_service.value();
        let deserialized =
            ExternalService::from_key_value(&external_service.unique_key(), &serialized).unwrap();
        assert_eq!(external_service, deserialized);
    }

    #[test]
    fn operations() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let external_service =
            create_external_service(1, "test_key", ExternalServiceKind::DataStore, None);

        // Insert and retrieve external service
        assert!(table.insert(&external_service).is_ok());
        let retrieved_external_service = table.get(1, "test_key").unwrap().unwrap();
        assert_eq!(external_service, retrieved_external_service);

        let new_toml = r#"another_test = "abc""#;
        // Update external service
        let updated_external_service = create_external_service(
            1,
            "test_key",
            ExternalServiceKind::TiContainer,
            Some(new_toml),
        );
        table
            .update(&external_service, &updated_external_service)
            .unwrap();
        let retrieved_updated_external_service = table.get(1, "test_key").unwrap().unwrap();
        assert_eq!(updated_external_service, retrieved_updated_external_service);

        // Delete external service
        table.delete(1, "test_key").unwrap();
        let result = table.get(1, "test_key").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn new_external_service_has_no_install_state() {
        let external_service = create_external_service(
            1,
            "test_key",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        assert_eq!(external_service.installed_version, None);
        assert_eq!(external_service.installed_commit, None);
        assert_eq!(external_service.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(external_service.bound_addrs, Vec::<(String, String)>::new());
    }

    /// This column family holds records and nothing else, so the generic
    /// `Iterable` API stays available for it: both of its scans cover a key
    /// range the caller does not choose, and here every key in that range is a
    /// record.
    #[test]
    fn generic_iteration_yields_every_stored_external_service() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let first = create_external_service(1, "001.store", ExternalServiceKind::DataStore, None);
        let second =
            create_external_service(1, "002.store", ExternalServiceKind::TiContainer, None);
        table.insert(&first).unwrap();
        table.insert(&second).unwrap();

        let in_key_order = vec![first, second];
        assert_eq!(
            table
                .iter(rocksdb::Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            in_key_order
        );
        assert_eq!(
            table
                .prefix_iter(rocksdb::Direction::Forward, None, b"")
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            in_key_order
        );
    }

    #[test]
    fn new_external_service_records_no_instance_number() {
        let external_service = create_external_service(
            1,
            "001.giganto",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        assert_eq!(external_service.instance, None);
    }

    /// The instance a row is survives a round trip, `None` included, and a
    /// number is stored as itself rather than being read back out of `key`.
    #[test]
    fn instance_number_round_trips() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let mut external_service = create_external_service(
            1,
            "002.giganto",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        external_service.instance = Some(2);
        table.insert(&external_service).unwrap();
        let stored = table.get(1, "002.giganto").unwrap().unwrap();
        assert_eq!(stored, external_service);
        assert_eq!(stored.instance, Some(2));

        // A draft edit carries the recorded number forward untouched.
        let mut edited = stored.clone();
        edited.draft = Some(r#"edited = "true""#.to_string().try_into().unwrap());
        table.update(&stored, &edited).unwrap();
        assert_eq!(
            table.get(1, "002.giganto").unwrap().unwrap().instance,
            Some(2)
        );

        let core =
            create_external_service(1, "core", ExternalServiceKind::DataStore, Some(VALID_TOML));
        table.insert(&core).unwrap();
        assert_eq!(table.get(1, "core").unwrap().unwrap().instance, None);
        assert_ne!(core.value(), external_service.value());

        for instance in [Some(1), Some(999), Some(u32::MAX), None] {
            let mut external_service = core.clone();
            external_service.instance = instance;
            let restored = ExternalService::from_key_value(
                &external_service.unique_key(),
                &external_service.value(),
            )
            .unwrap();
            assert_eq!(restored.instance, instance);
        }
    }

    #[test]
    fn install_state_round_trips() {
        let empty = create_external_service(
            1,
            "test_key",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        let restored =
            ExternalService::from_key_value(&empty.unique_key(), &empty.value()).unwrap();
        assert_eq!(empty, restored);

        let mut populated = empty;
        populated.installed_version = Some("1.2.3".to_string());
        populated.installed_commit = Some("0123456789abcdef".to_string());
        populated.lifecycle = Lifecycle::Running;
        populated.bound_addrs = vec![
            ("ingest_srv_addr".to_string(), "10.0.0.1:38370".to_string()),
            ("publish_srv_addr".to_string(), "10.0.0.1:38371".to_string()),
            ("graphql_srv_addr".to_string(), "[::1]:8442".to_string()),
        ];
        let restored =
            ExternalService::from_key_value(&populated.unique_key(), &populated.value()).unwrap();
        assert_eq!(populated, restored);
        // The reported order is preserved.
        assert_eq!(restored.bound_addrs, populated.bound_addrs);
    }

    #[test]
    fn every_lifecycle_round_trips_on_a_record() {
        let external_service =
            create_external_service(1, "test_key", ExternalServiceKind::DataStore, None);
        for lifecycle in [
            Lifecycle::NotInstalled,
            Lifecycle::Installing,
            Lifecycle::Running,
            Lifecycle::Stopped,
            Lifecycle::Failed,
            Lifecycle::Removing,
            Lifecycle::Unknown,
        ] {
            let mut external_service = external_service.clone();
            external_service.lifecycle = lifecycle;
            let restored = ExternalService::from_key_value(
                &external_service.unique_key(),
                &external_service.value(),
            )
            .unwrap();
            assert_eq!(restored.lifecycle, lifecycle);
        }
    }

    /// `status` and `lifecycle` are orthogonal: a config reload may have failed
    /// on a service that is up.
    #[test]
    fn status_and_lifecycle_are_independent() {
        let mut external_service =
            create_external_service(1, "test_key", ExternalServiceKind::DataStore, None);
        external_service.status = ExternalServiceStatus::ReloadFailed;
        external_service.lifecycle = Lifecycle::Running;
        let restored = ExternalService::from_key_value(
            &external_service.unique_key(),
            &external_service.value(),
        )
        .unwrap();
        assert_eq!(restored.status, ExternalServiceStatus::ReloadFailed);
        assert_eq!(restored.lifecycle, Lifecycle::Running);
    }

    /// A row carrying a lifecycle number this build does not know stays
    /// readable: it reads back as `Unknown`, with every other field intact.
    ///
    /// This is what fails if the persisted field is ever changed back to the
    /// `Lifecycle` type — the row would then error with `invalid value: integer
    /// 9, expected variant index 0 <= i < 7`.
    #[test]
    fn forged_lifecycle_number_still_deserializes() {
        let forged = Value {
            kind: ExternalServiceKind::TiContainer,
            status: ExternalServiceStatus::ReloadFailed,
            draft: Some(VALID_TOML.to_string().try_into().unwrap()),
            installed_version: Some("1.2.3".to_string()),
            installed_commit: Some("cafebabe".to_string()),
            lifecycle: 9,
            bound_addrs: vec![("addr".to_string(), "127.0.0.1:1111".to_string())],
            instance: Some(2),
            applied_config_digest: Some("sha256:abc".to_string()),
            applied_listen_port: Some(8443),
        };
        let serialized = super::super::serialize(&forged).unwrap();

        let mut key = 1_u32.to_be_bytes().to_vec();
        key.extend(b"test_key");
        let external_service = ExternalService::from_key_value(&key, &serialized).unwrap();

        assert_eq!(external_service.lifecycle, Lifecycle::Unknown);
        assert_ne!(external_service.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(external_service.kind, ExternalServiceKind::TiContainer);
        assert_eq!(external_service.status, ExternalServiceStatus::ReloadFailed);
        assert_eq!(
            external_service.draft.as_ref().unwrap().as_ref(),
            VALID_TOML
        );
        assert_eq!(external_service.installed_version.as_deref(), Some("1.2.3"));
        assert_eq!(
            external_service.installed_commit.as_deref(),
            Some("cafebabe")
        );
        assert_eq!(
            external_service.bound_addrs,
            vec![("addr".to_string(), "127.0.0.1:1111".to_string())]
        );
        assert_eq!(external_service.instance, Some(2));
        assert_eq!(
            external_service.applied_config_digest.as_deref(),
            Some("sha256:abc")
        );
        assert_eq!(external_service.applied_listen_port, Some(8443));
    }

    /// Storing the variant index in a `u8` is a representation choice, not a
    /// format change: the bytes are what a derived enum field would write.
    #[test]
    fn raw_index_is_byte_identical_to_a_derived_enum_field() {
        #[derive(Serialize)]
        struct ValueWithEnum {
            kind: ExternalServiceKind,
            status: ExternalServiceStatus,
            draft: Option<ExternalServiceConfig>,
            installed_version: Option<String>,
            installed_commit: Option<String>,
            lifecycle: Lifecycle,
            bound_addrs: Vec<(String, String)>,
            instance: Option<u32>,
            applied_config_digest: Option<String>,
            applied_listen_port: Option<u16>,
        }

        for lifecycle in [
            Lifecycle::NotInstalled,
            Lifecycle::Installing,
            Lifecycle::Running,
            Lifecycle::Stopped,
            Lifecycle::Failed,
            Lifecycle::Removing,
            Lifecycle::Unknown,
        ] {
            let raw = Value {
                kind: ExternalServiceKind::DataStore,
                status: ExternalServiceStatus::Enabled,
                draft: Some(VALID_TOML.to_string().try_into().unwrap()),
                installed_version: Some("1.2.3".to_string()),
                installed_commit: None,
                lifecycle: lifecycle.to_stored_index(),
                bound_addrs: vec![("addr".to_string(), "127.0.0.1:1111".to_string())],
                instance: Some(3),
                applied_config_digest: None,
                applied_listen_port: Some(1),
            };
            let with_enum = ValueWithEnum {
                kind: raw.kind,
                status: raw.status,
                draft: raw.draft.clone(),
                installed_version: raw.installed_version.clone(),
                installed_commit: raw.installed_commit.clone(),
                lifecycle,
                bound_addrs: raw.bound_addrs.clone(),
                instance: raw.instance,
                applied_config_digest: raw.applied_config_digest.clone(),
                applied_listen_port: raw.applied_listen_port,
            };
            assert_eq!(
                super::super::serialize(&raw).unwrap(),
                super::super::serialize(&with_enum).unwrap()
            );
        }
    }

    #[test]
    fn table_operations_preserve_install_state() {
        let (_permit, store) = setup_store();
        let table = store.external_service_map();

        let mut external_service = create_external_service(
            1,
            "001.giganto",
            ExternalServiceKind::DataStore,
            Some(VALID_TOML),
        );
        external_service.installed_version = Some("1.2.3".to_string());
        external_service.installed_commit = Some("deadbeef".to_string());
        external_service.lifecycle = Lifecycle::Installing;
        external_service.bound_addrs =
            vec![("ingest_srv_addr".to_string(), "10.0.0.1:38370".to_string())];
        table.insert(&external_service).unwrap();
        assert_eq!(
            table.get(1, "001.giganto").unwrap().unwrap(),
            external_service
        );

        // Update only `lifecycle`.
        let mut running = external_service.clone();
        running.lifecycle = Lifecycle::Running;
        table.update(&external_service, &running).unwrap();
        let stored = table.get(1, "001.giganto").unwrap().unwrap();
        assert_eq!(stored, running);
        assert_eq!(stored.lifecycle, Lifecycle::Running);
        assert_eq!(stored.installed_commit.as_deref(), Some("deadbeef"));

        // Update only `installed_commit`.
        let mut rebuilt = running.clone();
        rebuilt.installed_commit = Some("feedface".to_string());
        table.update(&running, &rebuilt).unwrap();
        let stored = table.get(1, "001.giganto").unwrap().unwrap();
        assert_eq!(stored, rebuilt);
        assert_eq!(stored.installed_commit.as_deref(), Some("feedface"));
        assert_eq!(stored.lifecycle, Lifecycle::Running);
        assert_eq!(
            stored.bound_addrs,
            vec![("ingest_srv_addr".to_string(), "10.0.0.1:38370".to_string())]
        );

        table.delete(1, "001.giganto").unwrap();
        assert!(table.get(1, "001.giganto").unwrap().is_none());
    }
}

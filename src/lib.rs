pub mod backup;
mod batch_info;
mod category;
mod classification;
mod classifier_fs;
mod cluster;
mod clustering_model_type;
mod collections;
mod column_statistics;
mod config_revision;
mod dai;
mod detection_model;
mod endpoint_pack;
mod engine_instance;
pub mod event;
mod geo;
mod indicator_list;
mod migration;
mod model;
mod model_guard;
mod model_lifecycle;
mod rule_outlines;
mod scenario_status;
mod scores;
mod senta_endpoint;
mod signature;
mod tables;
mod tags;
#[cfg(test)]
mod test;
mod time_series_type;
pub mod timestamp;
mod top_n;
mod training;
mod training_definition_check;
pub mod types;
mod util;

use std::path::{Path, PathBuf};
use std::{
    io,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, anyhow};
pub use review_protocol::types::{
    ConnField, CounterpartScope, EndpointRole, GroupByUnit, Measure, RawEventKind,
    TimeSeriesTypeRef,
};
pub use rocksdb::backup::BackupEngineInfo;
pub use tags::TagSet;
use tags::WorkflowTagId;
use thiserror::Error;

pub use self::batch_info::BatchInfo;
pub use self::category::Category;
pub use self::classification::{
    ClassificationOsFamily, ClassificationOsName, ClassificationPack, ClassificationPackError,
    ClassificationPackNotes, ClassificationPackOrigin, ClassificationPackPreview,
    ClassificationPackRecord, ClassificationPackState, ClassificationProduct, ClassificationTables,
    DaiClassificationSummary, DaiConfidence, DaiConflictCandidate, DaiDeviceClassification,
    DaiDeviceRole, DaiDeviceType, DaiInferenceEvidence, DaiInferenceOrigin, DaiInferredField,
    DaiInferredRole, DaiInferredSummary, DaiInferredValue, DaiInputKind, DaiOperatorClassification,
    DaiOsFamily, NewClassificationPack, PackChanges, PackDhcpRule, PackEolRow, PackHostOsRule,
    PackHostVendorRule, PackManifest, PackMdnsRule, PackNormalizeKind, PackNormalizeRow,
    PackOuiRule, PackPatternRule, PackProductRow, PackProtocol, PackResult, PackRoleRule,
    PackRuleChanges, PackService, PackSource, PackSourceChange, PackSourceFile, PackSshRule,
    PackSynRule, PackUaField, PackUaMapRule, PackVersion, PackVersionError,
};
pub use self::cluster::*;
pub use self::clustering_model_type::{
    ClusteringApproach, ClusteringModelType, ClusteringModelTypeRef, DefinitionValue,
    DefinitionValueRange, DefinitionValueType, FixedValue, SourceColumn, TypeOperatorValue,
    clustering_model_type, clustering_model_types,
};
pub use self::collections::{EntryError, Indexable};
pub(crate) use self::collections::{IndexedMap, IndexedMapUpdate, Map};
pub use self::column_statistics::*;
pub use self::config_revision::{RecompletedDocument, RecompletionError};
pub use self::detection_model::{
    CellError, CellErrorKind, CellKind, CellSpec, CompletionMode, DetectionFamily,
    DetectionModelProperties, DetectionModelsSectionError, DetectorError, OperatorValueKind,
    OperatorValueSpec, OperatorValueType, PrimarySubjectKind, RoleSource, complete_engine_document,
    properties,
};
pub use self::endpoint_pack::{
    EndpointPackError, EndpointPackMarker, EndpointPackMetadata, EndpointPackSource,
};
pub use self::event::{
    ArrivalKey, ArrivalKeyLengthError, ArrivalPage, DetectionEventStamp, EventDb,
    MAX_RAW_EVENT_KEYS, PutOutcome, RawEventKey, StoredDetectionEvent,
};
pub use self::indicator_list::{
    IndicatorList, IndicatorListEditor, IndicatorListError, IndicatorListFields,
    IndicatorListState, IndicatorListVersion, IndicatorOrigin, IndicatorParseResult,
    IndicatorVersionState, NewIndicatorList, NewIndicatorListVersion, SignatureSourceListChange,
};
pub use self::migration::{migrate_data_dir, write_version_markers};
pub use self::model::{
    ClusterColumnValue, ClusterSample, ClusterValue, DetectionModelState, Digest, Model,
    SampleCluster, SampleColumn, SampleColumnKind, TrainingRead, TrainingReadDay,
};
pub use self::model_guard::{Referrer, RemovalRefused, SourceReference};
pub use self::model_lifecycle::RemovedUnsupervisedRecords;
pub use self::scenario_status::EngineScenarioStatus;
pub use self::scores::Scores;
pub use self::senta_endpoint::EndpointDetectionEventError;
pub use self::signature::{
    DroppedEndpointRule, EndpointRule, EndpointTargetResult, EndpointView, EndpointViewSource,
    NewSignatureVersion, SignatureConversionAttempt, SignatureError, SignatureOrderKey,
    SignatureOrigin, SignatureReconversion, SignatureReconversionOutcome,
    SignatureReconversionSuccess, SignatureRuleOverride, SignatureSnapshotRejection,
    SignatureSnapshotValidator, SignatureSourceState, SignatureStatus, SignatureTruncationDaily,
    SignatureVersion, SignatureVersionState,
};
use self::tables::StateDb;
pub use self::tables::confirmation_release::{ConfirmationSourcesRemoved, UnansweredSensors};
pub use self::tables::sensor_confirmation::{
    InvalidSensorMoveTime, MarkedSensor, SensorAnswer, SensorConfirmation,
};
pub use self::tables::{
    AddressAllocationError, Agent, AgentConfig, AgentKind, AgentStatus, Alert, AlertCause,
    AlertChange, AlertChannelLoss, AlertCloseReason, AlertClosing, AlertCondition, AlertError,
    AlertEvent, AlertEventKind, AlertFilter, AlertKind, AlertLevel, AlertPause, AlertPauseError,
    AlertPauseState, AlertPauseTable, AlertPort, AlertPosition, AlertScope, AlertSensor,
    AlertSensorPort, AlertSetting, AlertSettingChanged, AlertSettingRevision, AlertTable,
    AlertThreshold, AlertThresholdError, AlertThresholdSet, AlertThresholdTable, AlertThresholds,
    AlertValue, AlertWorst, AttrCmpKind, BackupConfig, BackupConfigUpdate, BackupFailureCause,
    BackupLargeData, BackupLargeDataAge, BackupObservation, BackupRun, BackupRunNumber,
    BackupSetup, BackupsOfKind, BuildSelector, Channel, ChannelError, ChannelFields, ChannelHour,
    ChannelMember, ChannelSegment, ChannelTable, ClockCause, Cluster, ClusterTimeSeries,
    ColumnStats, ColumnTimeSeries, CompletedBackup, ComponentStopCause, ConfigRevisionRecord,
    CoreComponent, CsvColumnExtra as CsvColumnExtraConfig, CustomerDataDeletionJob,
    CustomerDataDeletionService, CustomerDataDeletionServiceResult, CustomerDataDeletionStatus,
    CustomerDeletionFinished, CustomerDeletionInProgress, CustomerReferences, CustomerSensor,
    CustomerSensorPart, CustomerSensorPeriods, DAI_ACCOUNT_CHANGE_MAX_ROWS,
    DAI_ACCOUNT_HISTORY_MAX_ROWS, DAI_ACCOUNT_LOGON_DAYS, DAI_ACCOUNT_LOGON_MAX_ROWS,
    DAI_ACCOUNT_SEARCH_MIN_CHARS, DAI_ACCOUNTS_BY_ID_MAX_IDS, DAI_APPLY_DEFAULT_MAX_COUNT,
    DAI_CHANGE_FEED_MAX_EXAMINED, DAI_CHANGE_FEED_MAX_LIMIT, DAI_CONTEXT_EDIT_MAX_DEVICES,
    DAI_COVERAGE_MAX_SUBNETS, DAI_CUT_SLOTS_MAX_ENTRIES, DAI_DEVICE_MAX_TAGS,
    DAI_DEVICE_SILENT_MAX_HOURS, DAI_DEVICE_SILENT_MIN_HOURS, DAI_DEVICES_BY_ID_MAX_IDS,
    DAI_ENDPOINT_MISSING_MAX_DAYS, DAI_ENDPOINT_MISSING_MIN_DAYS, DAI_EXPLANATION_EVIDENCE_ROWS,
    DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DAI_HOST_READ_MAX_LIMIT, DAI_IMPORT_MAX_ROWS,
    DAI_IPV6_NETWORKS_MAX, DAI_LOGON_SESSION_MAX_ROWS, DAI_MERGE_DEFAULT_MAX_COUNT,
    DAI_NAMES_BY_ID_MAX_IDS, DAI_NETWORK_SITES_MAX_ROWS, DAI_OWNER_MAX_CHARS,
    DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS, DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS,
    DAI_PROCESS_MAX_ENDPOINTS, DAI_RESOLVE_MAX_ITEMS, DAI_SEARCH_MAX_ACCOUNTS,
    DAI_SEARCH_MAX_MATCHES, DAI_SELF_REPORT_MAX_DEVICES, DAI_SERVER_RANGES_MAX,
    DAI_STATE_CHANGE_MAX_DEVICES, DAI_TAG_MAX_CHARS, DAI_UNKNOWN_SITE_MAX_NETWORKS,
    DaiAccountBinding, DaiAccountChange, DaiAccountChangeKey, DaiAccountChangeKind,
    DaiAccountChangeOrigin, DaiAccountDetail, DaiAccountDeviceSession, DaiAccountError,
    DaiAccountEvidenceSource, DaiAccountFilter, DaiAccountGroup, DaiAccountKind,
    DaiAccountKindSource, DaiAccountListRow, DaiAccountMatch, DaiAccountMatchKey,
    DaiAccountPrivilege, DaiAccountsByIdError, DaiActiveAnswer, DaiActiveQueryEnabledSite,
    DaiActiveQueryError, DaiActiveQueryKind, DaiActiveQueryKindCounts, DaiActiveQueryMdns,
    DaiActiveQueryNbns, DaiActiveQueryResult, DaiActiveQueryRound, DaiActiveQuerySettings,
    DaiActiveQuerySite, DaiActiveQuerySiteState, DaiActiveQuerySsdp, DaiActiveQueryStatus,
    DaiActiveQueryValue, DaiActivity, DaiActivityChange, DaiAliasReason, DaiAuditPolicyState,
    DaiBatchError, DaiBindingSpan, DaiBulkContextEdit, DaiCatchupGap, DaiCertainty, DaiChangeKind,
    DaiChangeOp, DaiChangeReason, DaiChangeSource, DaiCheckError, DaiCheckEvaluation,
    DaiCheckMatch, DaiCheckMatchKey, DaiCheckReason, DaiCheckSettings, DaiCheckStatus, DaiChecks,
    DaiCollectionStatus, DaiComparedValue, DaiConfigError, DaiConflict, DaiConflictKey,
    DaiConflictState, DaiCoverage, DaiCoverageCounts, DaiCoverageDay,
    DaiCriticalWithoutOwnerSettings, DaiCriticality, DaiCurrentIp, DaiCursorLag, DaiCustomerChecks,
    DaiCutSlots, DaiDailyCount, DaiDecidingBinding, DaiDeviceAlias, DaiDeviceBinding,
    DaiDeviceChange, DaiDeviceChangeKey, DaiDeviceCheck, DaiDeviceContextEdit, DaiDeviceDetail,
    DaiDeviceEndpoint, DaiDeviceError, DaiDeviceFilter, DaiDeviceHost, DaiDeviceIdentifier,
    DaiDeviceListRow, DaiDeviceLogon, DaiDeviceLogonKey, DaiDeviceName, DaiDeviceOccupancyError,
    DaiDeviceSilentSettings, DaiDeviceTag, DaiDevicesByIdError, DaiDhcpFingerprint,
    DaiDomainController, DaiDuplicateCandidate, DaiDuplicateCandidateError,
    DaiDuplicateCandidatePageKey, DaiDuplicateCandidateState, DaiDuplicateDevice,
    DaiDuplicateEvidence, DaiEarlierIdentifier, DaiEarlierOwner, DaiEndpointAddress,
    DaiEndpointDailyCount, DaiEndpointHardware, DaiEndpointMissingSettings, DaiEndpointReport,
    DaiEndpointReportTimes, DaiEndpointResolveAnswer, DaiEndpointResolveItem, DaiEolOsSettings,
    DaiEvidenceRef, DaiEvidenceSource, DaiExplanation, DaiFeedAccount, DaiFeedChange,
    DaiFeedChangeKind, DaiFeedDevice, DaiFeedEntry, DaiFeedError, DaiFeedOrder, DaiFeedPage,
    DaiFeedRequest, DaiFieldChange, DaiFingerprintExport, DaiFingerprintExportRow,
    DaiFingerprintKind, DaiFingerprintLabel, DaiFingerprintLabelError, DaiFingerprintLabelFields,
    DaiFingerprintPageKey, DaiFollowedSite, DaiFollowingPolicy, DaiGapCause, DaiGradeFloor,
    DaiHostAdministrator, DaiHostAdministrators, DaiHostBacklog, DaiHostCollectionStatus,
    DaiHostEndpointCount, DaiHostExtractor, DaiHostGap, DaiHostGapCause, DaiHostPage, DaiHostPort,
    DaiHostReadError, DaiHostSnapshotOutcome, DaiHostSoftware, DaiHostState, DaiHostTableRows,
    DaiHostTableSource, DaiIdentifier, DaiIdentifierKind, DaiIgnoredRange, DaiImportOutcome,
    DaiImportRow, DaiImportRowError, DaiIpActiveKind, DaiIpActiveQuery, DaiIpDeviceFilter,
    DaiIpDeviceRow, DaiIpFamily, DaiIpOnlyNetwork, DaiIpv6Network, DaiIpv6Visibility,
    DaiKindReceipt, DaiLocalAccount, DaiLogon, DaiLogonEndReason, DaiLogonKey, DaiLogonSession,
    DaiLogonSessionKey, DaiMacEndpoint, DaiMergeRun, DaiMergeValue, DaiMobileInServerRangeSettings,
    DaiNameById, DaiNameSource, DaiNames, DaiNamesByIdError, DaiNetbiosLearned, DaiNetbiosRealm,
    DaiNetbiosRealms, DaiNetworkSite, DaiNetworkSites, DaiNetworks, DaiNotJudgedReason,
    DaiObservationKindSetting, DaiObservedAttribute, DaiOperatorPrivilege, DaiOrigin, DaiPage,
    DaiPageDirection, DaiPageRequest, DaiPastIp, DaiPendingHead, DaiPrivilegedDomain,
    DaiPrivilegedGroup, DaiPrivilegedGroupAddedSettings, DaiRangeCandidate,
    DaiRangeCandidateEvidence, DaiRangeError, DaiRecomputeState, DaiRelaySite, DaiRelaySites,
    DaiReportedEndpoint, DaiResolveAnswer, DaiResolveError, DaiResolveItem, DaiResolveItemError,
    DaiResolveOptions, DaiResolveWhen, DaiResolvedAccount, DaiResolvedEndpoint, DaiRetentionRun,
    DaiSearchMatch, DaiSearchMatchKind, DaiSearchResult, DaiSearchTarget, DaiSensorCollection,
    DaiSensorKindReceipt, DaiServerDailyCount, DaiServerRange, DaiService, DaiSettings,
    DaiSettingsUpdate, DaiSharedFingerprint, DaiSharedIp, DaiSharedIpCandidate,
    DaiSharedIpCandidateError, DaiSharedIpCandidateState, DaiSharedIpEntry, DaiSharedIps,
    DaiSharedMac, DaiSharedName, DaiSite, DaiSiteActiveQuery, DaiSiteCollection, DaiSiteCoverage,
    DaiSiteUpdate, DaiSiteWriteCheck, DaiSitesInUse, DaiSoftware, DaiSoftwareProduct,
    DaiSoftwareProductVersion, DaiStatedDomain, DaiStoreOutcome, DaiSubjectKind, DaiSubnetCoverage,
    DaiTimeRange, DaiUnknownFingerprint, DaiUnknownSiteNetwork, DaiValueChange, DaiVdiState,
    DaiVerdict, DataStoreHour, DataStoreMinute, DetectionScenarioList,
    DetectionScenarioReplaceOutcome, DetectionScenarioTable, DetectorSourceStatus, DetectorState,
    DetectorStatus, EngineDetectorRef, EngineDocumentError, EngineDocumentRefs,
    EngineDocumentWrite, EngineExclusionTotal, EngineInstanceState, ExcludedPeriod,
    ExcludedPeriodTable, ExclusionCause, ExternalService, ExternalServiceConfig,
    ExternalServiceKind, ExternalServiceStatus, FailedBackup, FilesystemHour, HostAddressConflict,
    HostAlertThresholds, HostComponent, HostHour, HostMinute, HostStopCause, HostnameInUse,
    HourPercent, IndexedTable, InstallIntent, InstallationBackupError, InstallationBackupState,
    InstallationBackups, InstanceAllocation, InstanceAllocationError, InvalidAlertSettingRevision,
    InvertedAlertThreshold, Iterable, LabelDb, LabelDbKind, LabelDbRule, LabelDbRuleKind,
    Lifecycle, ListenerBinding, ListenerTransport, MAX_ALERT_CHANNELS, MAX_ALERT_PAUSE,
    ManagedSecretRecord, MarkedMetricHour, MergedAlertThresholds, MetricCustomerDeletionRun,
    MetricHour, MetricHourReading, MetricHourValues, MetricMinute, MetricMinuteValues,
    MetricRetentionRun, MetricSettleOutcome, MetricSource, MetricSourceKind, MetricStoreOutcome,
    MetricsMissingTarget, MetricsTable, Model as ModelDigest, ModelIndicator, ModelInstance,
    ModelMethod, ModelOwner, ModelRun, ModelUse, MonitoredHostTable, Network, NetworkListEntry,
    NetworkListReplaceOutcome, NetworkListSet, NetworkListTable, NetworkUpdate, NewAlert,
    NewCompletedBackup, NewTimeSeriesGenerationPolicy, NewTrainingDefinition, NoTrafficTarget,
    Node, NodeProfile, NodeTable, NodeUpdate, OperationAction, OperationAttempt,
    OperationCleanupState, OperationFailureKind, OperationOnFailure, OperationOutcome,
    OperationPhase, OperationRetentionBound, OperationRetryPolicy, OutlierInfo, OutlierInfoKey,
    OutlierInfoValue, OwnedNetwork, OwnedNetworkSet, OwnedNetworkTable, PacketAttr, PacketHold,
    PacketHoldError, PacketHoldTable, PacketRetentionCause, PausePeriodRefused, PolicySite,
    PolicyState, PolicyUse, PolledMinute, PortAllocation, PortAllocationError, PortHour, PortOwner,
    PreviousTraining, PreviousTrainingResults, ProtocolPorts, RecordHour, ReplaceOutcome,
    ReplacedModel, ReportedRunState, RequestKeyError, Response, ResponseKind, RestoreRecord,
    RetentionConfig, RetentionConfigUpdate, RoundOutcome, RunId, RunKind, RunState, ScoreCondition,
    SensorCustomerParts, SensorCustomerTable, SensorHour, SensorMinute, SensorOwnerPart,
    SensorRole, SentaEndpoint, SentaEndpointActiveList, SentaEndpointActiveListEntry,
    SentaEndpointActiveListTable, SentaEndpointAddressRoot, SentaEndpointCommand,
    SentaEndpointCommandState, SentaEndpointCurrentDocument, SentaEndpointCustomer,
    SentaEndpointDeletionState, SentaEndpointDocumentResult, SentaEndpointDocumentResultKey,
    SentaEndpointDocumentResultTable, SentaEndpointEnrollmentAttempt,
    SentaEndpointEnrollmentResult, SentaEndpointError, SentaEndpointEvent, SentaEndpointEventKey,
    SentaEndpointEventSource, SentaEndpointEventTable, SentaEndpointGigantoEntry,
    SentaEndpointGigantoEntryTable, SentaEndpointGigantoLastReceived,
    SentaEndpointGigantoLastReceivedKey, SentaEndpointGigantoLastReceivedTable,
    SentaEndpointGigantoLoss, SentaEndpointGigantoLossKey, SentaEndpointGigantoLossTable,
    SentaEndpointGigantoNode, SentaEndpointInstall, SentaEndpointIpHistory,
    SentaEndpointIpHistoryTable, SentaEndpointKeysetDocument, SentaEndpointKeysetVersion,
    SentaEndpointRecoveryKeyDocument, SentaEndpointShellCloseStatement,
    SentaEndpointShellCloseStatementOutcome, SentaEndpointStatusReport,
    SentaEndpointStatusReportTable, SentaEndpointUnenrollRequest,
    SentaEndpointUnenrollRequestTable, SlotSize, SourceState, StoppedTarget, StorageHour,
    Structured, StructuredClusteringAlgorithm, SystemInstallRecord, SystemLogCollector,
    SystemLogCollectorRefusal, SystemLogCollectorTable, Table, Template, TimeSeries,
    TimeSeriesGenerationPolicy, TimeSeriesGenerationPolicyError, TimeSeriesGenerationPolicyUpdate,
    TimeSeriesRange, TopColumnsOfCluster, TopMultimaps, TorExitNode, TrafficFilter, TrainedWith,
    TrainingDefinition, TrainingDefinitionUpdate, TriagePolicyInput, TrustedDomain,
    TrustedUserAgent, UniqueKey, UnregisteredHost, Unstructured, UnstructuredClusteringAlgorithm,
    ValueKind, WindowSize, dai_network_digest, metric_hour_end, sensor_name, sensor_role,
};
pub use self::time_series_type::{TimeSeriesType, time_series_type, time_series_types};
pub use self::top_n::*;
#[allow(deprecated)]
pub use self::top_n::{
    ClusterTrend, ElementCount, LineSegment, Regression, StructuredColumnType, TopTrendsByColumn,
};
pub use self::training::{
    CompletedRun, FixedField, RunReconciliation, StartedTrainingRun, TrainingDefinitionState,
    TrainingError,
};
pub use self::training_definition_check::{
    DefinitionKey, DefinitionKeyStatus, TrainingDefinitionRefusal, TrainingDefinitionRefusalCode,
    check_training_definition, custom_csv_default, custom_defaults, definition_keys,
};
pub use self::types::{EventCategory, HostNetworkGroup, Qualifier, Role, Status};
pub use self::util::{COUNTRY_CODE_UNKNOWN, COUNTRY_CODE_UNRESOLVED, find_ip_country};

const DEFAULT_STATES: &str = "states.db";
const EXCLUSIVE: bool = true;

/// A key-value store.
pub struct Store {
    states: StateDb,
    pretrained: PathBuf,
    classifier_fm: classifier_fs::ClassifierFileManager,
    country_lookup: Option<geo::SharedCountryLookup>,
    signature_snapshot_validator: Option<Box<SignatureSnapshotValidator>>,
    classification: classification::Classification,
    /// The model-files lock. Every operation that reads a model record and
    /// then writes or removes its classifier files, or reads a classifier
    /// file for a record, holds it throughout; see `model_lifecycle`.
    model_files: Mutex<()>,
    #[cfg(test)]
    model_files_hook: Mutex<Option<model_lifecycle::ModelFilesHook>>,
    #[cfg(test)]
    training_hook: Mutex<Option<training::TrainingHook>>,
    #[cfg(test)]
    recompletion_hook: Mutex<Option<config_revision::RecompletionHook>>,
    #[cfg(test)]
    senta_endpoint_hook: Mutex<Option<senta_endpoint::SentaEndpointHook>>,
}

impl Store {
    const DEFAULT_PRETRAINED: &'static str = "pretrained";
    /// Opens a new key-value store and its backup.
    ///
    /// Event ingestion stores [`COUNTRY_CODE_UNRESOLVED`] for endpoint country
    /// codes when `ip2location` is `None`. With a locator, failed or invalid
    /// lookups store [`COUNTRY_CODE_UNKNOWN`].
    ///
    /// The in-memory tables of the applied classification pack are compiled
    /// here; see [`classification_tables`](Self::classification_tables).
    ///
    /// # Errors
    ///
    /// Returns an error if the key-value store or its backup cannot be opened,
    /// or if the applied classification pack cannot be read or compiled.
    pub fn new(
        path: &Path,
        backup: &Path,
        ip2location: Option<Arc<ip2location::DB>>,
    ) -> Result<Self, anyhow::Error> {
        let country_lookup = ip2location
            .map(|db| Arc::new(geo::Ip2LocationResolver::new(db)) as geo::SharedCountryLookup);
        Self::new_with_country_lookup(path, backup, country_lookup)
    }

    /// Opens a key-value store with a country lookup for ingestion-time
    /// endpoint country-code resolution.
    ///
    /// Used by tests to inject deterministic lookup behavior.
    fn new_with_country_lookup(
        path: &Path,
        backup: &Path,
        country_lookup: Option<geo::SharedCountryLookup>,
    ) -> Result<Self, anyhow::Error> {
        let db_path = path.join(DEFAULT_STATES);
        let backup_path = backup.join(DEFAULT_STATES);
        let states = StateDb::open(&db_path, backup_path)?;
        tables::confirmation_release::cleanup_receipts(states.db())?;
        let pretrained = path.join(Self::DEFAULT_PRETRAINED);
        if let Err(e) = std::fs::create_dir_all(&pretrained)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(anyhow::anyhow!("{e}"));
        }
        let classifier_fm = classifier_fs::ClassifierFileManager::new(path)?;
        let classification = classification::Classification::load(states.db())?;
        let store = Self {
            states,
            pretrained,
            classifier_fm,
            country_lookup,
            signature_snapshot_validator: None,
            classification,
            model_files: Mutex::new(()),
            #[cfg(test)]
            model_files_hook: Mutex::new(None),
            #[cfg(test)]
            training_hook: Mutex::new(None),
            #[cfg(test)]
            recompletion_hook: Mutex::new(None),
            #[cfg(test)]
            senta_endpoint_hook: Mutex::new(None),
        };
        Ok(store)
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn events(&self) -> EventDb<'_> {
        self.states.events(self.country_lookup.clone())
    }

    /// Returns the table of agent rows.
    ///
    /// Its writers are row-level: an Unsupervised Engine agent's `config` and
    /// `draft` are written only through
    /// [`NodeTable::update_with_engine_documents`], which writes the
    /// references of those documents with them, and deleting an agent's row
    /// here leaves its engine records, which only the [`NodeTable`] writers
    /// that remove an agent remove.
    ///
    /// Every writer stores an engine instance's new or changed `config`
    /// completed by [`complete_engine_document`] and records its
    /// configuration revision in the same transaction, as the table's
    /// documentation describes; see [`Store::config_revision`].
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn agents_map(&self) -> Table<'_, Agent> {
        self.states.agents()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn batch_info_map(&self) -> Table<'_, batch_info::BatchInfo> {
        self.states.batch_info()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn category_map(&self) -> IndexedTable<'_, category::Category> {
        self.states.categories()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn cluster_map(&self) -> Table<'_, Cluster> {
        self.states.clusters()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn column_stats_map(&self) -> Table<'_, ColumnStats> {
        self.states.column_stats()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn config_map(&self) -> Table<'_, String> {
        self.states.configs()
    }

    /// Returns the registry of the platform's own host-fixed infrastructure.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn core_component_map(&self) -> Table<'_, CoreComponent> {
        self.states.core_components()
    }

    /// Returns the ledger of package operations executed on hosts.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn operation_attempt_map(&self) -> Table<'_, OperationAttempt> {
        self.states.operation_attempts()
    }

    /// Returns the read-only view of the per-host listening-address
    /// allocations.
    ///
    /// The view reads the row holding an address with `get`, the rows one
    /// attempt took with `allocated_by`, and the rows one instance holds with
    /// `allocated_for`:
    ///
    /// ```
    /// use review_database::{ListenerTransport, Store};
    ///
    /// fn read(store: &Store, idempotency_key: &str) -> anyhow::Result<()> {
    ///     let ports = store.port_allocation_map();
    ///     let _holder = ports.get("host-a.example", ListenerTransport::Tcp, 38_370)?;
    ///     let _taken = ports.allocated_by(idempotency_key)?;
    ///     let _held = ports.allocated_for("host-a.example", "giganto", 1)?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// It writes nothing. An address is taken only by
    /// `allocate_instance_and_addrs` on the table
    /// [`Store::operation_attempt_map`] returns, and given back only by the
    /// write of the attempt that owns it, so neither the allocator nor the
    /// release is reachable through here:
    ///
    /// ```compile_fail,E0624
    /// fn allocate(store: &review_database::Store) {
    ///     let _ = store.port_allocation_map().allocate_with_transaction(
    ///         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
    ///     );
    /// }
    /// ```
    ///
    /// ```compile_fail,E0624
    /// fn release(store: &review_database::Store) {
    ///     let _ = store.port_allocation_map().release_for_attempt(todo!(), todo!());
    /// }
    /// ```
    ///
    /// Nor is the generic write API on [`Table`], which a `PortAllocation` does
    /// not qualify for:
    ///
    /// ```compile_fail,E0599
    /// fn delete(store: &review_database::Store) {
    ///     let _ = store
    ///         .port_allocation_map()
    ///         .delete_with_transaction(todo!(), todo!());
    /// }
    /// ```
    ///
    /// Reading goes no further than those three: the generic [`Iterable`]
    /// scans are not implemented for a `PortAllocation`, so neither `iter` nor
    /// `prefix_iter` is reachable:
    ///
    /// ```compile_fail,E0599
    /// use review_database::Iterable;
    ///
    /// fn scan(store: &review_database::Store) {
    ///     let _ = store.port_allocation_map().iter(todo!(), None);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0599
    /// use review_database::Iterable;
    ///
    /// fn prefix_scan(store: &review_database::Store) {
    ///     let _ = store.port_allocation_map().prefix_iter(todo!(), None, b"");
    /// }
    /// ```
    #[must_use]
    // `StateDb::open` creates every column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn port_allocation_map(&self) -> Table<'_, PortAllocation> {
        self.states.port_allocations()
    }

    /// Returns the read-only view of the allocated module instance numbers and
    /// the attempts that allocated them.
    ///
    /// The view reads the row holding a number with `get`, every number held
    /// for a `(host, component)` pair with `allocated`, and the number one
    /// attempt took for the pair with `allocated_by`:
    ///
    /// ```
    /// use review_database::Store;
    ///
    /// fn read(store: &Store, idempotency_key: &str) -> anyhow::Result<()> {
    ///     let instances = store.instance_allocation_map();
    ///     let _holder = instances.get("host-a.example", "giganto", 1)?;
    ///     let _held = instances.allocated("host-a.example", "giganto")?;
    ///     let _taken = instances.allocated_by("host-a.example", "giganto", idempotency_key)?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// The generic [`Iterable`] scans, `iter` and `prefix_iter`, are available
    /// too, read-only, over the same rows:
    ///
    /// ```
    /// use review_database::Iterable;
    ///
    /// fn prefix_scan(store: &review_database::Store) {
    ///     let _ = store.instance_allocation_map().prefix_iter(todo!(), None, b"");
    /// }
    /// ```
    ///
    /// It writes nothing. A number is taken only by `allocate_instance` or
    /// `allocate_instance_and_addrs` on the table
    /// [`Store::operation_attempt_map`] returns, and given back only by the
    /// write of the attempt that owns it, so neither the allocator nor either
    /// release is reachable through here:
    ///
    /// ```compile_fail,E0624
    /// fn allocate(store: &review_database::Store) {
    ///     let _ = store
    ///         .instance_allocation_map()
    ///         .allocate_with_transaction(todo!(), todo!(), todo!(), todo!());
    /// }
    /// ```
    ///
    /// ```compile_fail,E0624
    /// fn release(store: &review_database::Store) {
    ///     let _ = store
    ///         .instance_allocation_map()
    ///         .release_for_attempt(todo!(), todo!());
    /// }
    /// ```
    ///
    /// ```compile_fail,E0624
    /// fn release(store: &review_database::Store) {
    ///     let _ = store
    ///         .instance_allocation_map()
    ///         .release_with_transaction(todo!(), todo!(), todo!(), todo!());
    /// }
    /// ```
    ///
    /// Nor is the generic write API on [`Table`], which an `InstanceAllocation`
    /// does not qualify for:
    ///
    /// ```compile_fail,E0599
    /// fn delete(store: &review_database::Store) {
    ///     let _ = store
    ///         .instance_allocation_map()
    ///         .delete_with_transaction(todo!(), todo!());
    /// }
    /// ```
    #[must_use]
    // `StateDb::open` creates every column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn instance_allocation_map(&self) -> Table<'_, InstanceAllocation> {
        self.states.instance_allocations()
    }

    /// Initializes backup configuration in the config table.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error, and changes nothing, if
    /// any of the config values have already been initialized. Returns an
    /// error if config is invalid or if database operation fails.
    pub fn init_backup_config(&self, config: &BackupConfig) -> Result<()> {
        config.validate()?;

        let config_map = self.config_map();
        let duration = config.backup_duration.to_string();
        let time = config.backup_time.clone();
        let num = config.num_of_backups_to_keep.to_string();

        let updates = vec![
            (tables::KEY_BACKUP_DURATION, duration.as_str()),
            (tables::KEY_BACKUP_TIME, time.as_str()),
            (tables::KEY_NUM_OF_BACKUPS_TO_KEEP, num.as_str()),
        ];
        config_map.init_multi(&updates)?;
        Ok(())
    }

    /// Updates backup configuration in the config table.
    ///
    /// This function updates backup config fields using compare-and-swap
    /// semantics. Both old config (for verification) and new config update must
    /// be provided to ensure no concurrent modifications have occurred.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing, for the
    /// first value that is refused: `NotFound` if the key does not exist;
    /// `Changed` if the old value does not match the current value in the
    /// database (indicating concurrent modification). Returns an error if the
    /// new config is invalid or if the database operation fails.
    pub fn update_backup_config(
        &self,
        old_config: &BackupConfig,
        update: &BackupConfigUpdate,
    ) -> Result<()> {
        let config_map = self.config_map();
        let mut updates = Vec::new();

        let old_duration_str = old_config.backup_duration.to_string();
        let new_duration_str;
        if let Some(new_val) = update.backup_duration {
            new_duration_str = new_val.to_string();
            updates.push((
                tables::KEY_BACKUP_DURATION,
                old_duration_str.as_str(),
                new_duration_str.as_str(),
            ));
        }

        let old_time_str = old_config.backup_time.clone();
        let new_time_str;
        if let Some(ref new_val) = update.backup_time {
            new_time_str = new_val.clone();
            updates.push((
                tables::KEY_BACKUP_TIME,
                old_time_str.as_str(),
                new_time_str.as_str(),
            ));
        }

        let old_num_str = old_config.num_of_backups_to_keep.to_string();
        let new_num_str;
        if let Some(new_val) = update.num_of_backups_to_keep {
            new_num_str = new_val.to_string();
            updates.push((
                tables::KEY_NUM_OF_BACKUPS_TO_KEEP,
                old_num_str.as_str(),
                new_num_str.as_str(),
            ));
        }

        // Validate the NEW resulting config
        let resulting_config = BackupConfig {
            backup_duration: update.backup_duration.unwrap_or(old_config.backup_duration),
            backup_time: update
                .backup_time
                .clone()
                .unwrap_or_else(|| old_config.backup_time.clone()),
            num_of_backups_to_keep: update
                .num_of_backups_to_keep
                .unwrap_or(old_config.num_of_backups_to_keep),
        };
        resulting_config.validate()?;

        if !updates.is_empty() {
            config_map.update_compare_multi(&updates)?;
        }

        Ok(())
    }

    /// Returns the current backup configuration from the config table.
    ///
    /// Returns `Ok(None)` if the backup configuration has not been initialized.
    ///
    /// # Errors
    ///
    /// Returns an error if numeric fields cannot be parsed, if the
    /// configuration is only partially initialized, or if the database
    /// operation fails.
    pub fn backup_config(&self) -> Result<Option<BackupConfig>> {
        let config = self.config_map();

        let duration = config.current(tables::KEY_BACKUP_DURATION)?;
        let time = config.current(tables::KEY_BACKUP_TIME)?;
        let num = config.current(tables::KEY_NUM_OF_BACKUPS_TO_KEEP)?;

        match (duration, time, num) {
            (Some(d), Some(t), Some(n)) => {
                let backup_duration = d.parse()?;
                let backup_time = t;
                let num_of_backups_to_keep = n.parse()?;
                Ok(Some(BackupConfig {
                    backup_duration,
                    backup_time,
                    num_of_backups_to_keep,
                }))
            }
            (None, None, None) => Ok(None),
            (duration, time, num) => Err(anyhow!(
                "incomplete backup configuration: missing keys: {}",
                [
                    duration.is_none().then_some(tables::KEY_BACKUP_DURATION),
                    time.is_none().then_some(tables::KEY_BACKUP_TIME),
                    num.is_none().then_some(tables::KEY_NUM_OF_BACKUPS_TO_KEEP),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ")
            )),
        }
    }

    /// Returns the current event retention period in days, or `None` if
    /// retention is unlimited (key absent).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value cannot be parsed or if the
    /// database operation fails.
    pub fn event_retention_period(&self) -> Result<Option<u32>> {
        let config = self.config_map();
        match config.current(tables::KEY_EVENT_RETENTION_PERIOD_DAYS)? {
            Some(v) => {
                let days: u32 = v.parse()?;
                Ok(Some(days))
            }
            None => Ok(None),
        }
    }

    /// Sets the event retention period in days.
    ///
    /// Pass `Some(days)` to set a retention period (must be >= 1), or
    /// `None` to remove the key and indicate unlimited retention.
    ///
    /// # Errors
    ///
    /// Returns an error if `days` is `Some(0)` or if the database
    /// operation fails.
    pub fn set_event_retention_period(&self, days: Option<u32>) -> Result<()> {
        match days {
            Some(0) => Err(anyhow!("event retention period must be >= 1 day")),
            Some(d) => self
                .config_map()
                .update(tables::KEY_EVENT_RETENTION_PERIOD_DAYS, &d.to_string()),
            None => {
                let config = self.config_map();
                // Only delete if the key exists; absence already means unlimited.
                if config
                    .current(tables::KEY_EVENT_RETENTION_PERIOD_DAYS)?
                    .is_some()
                {
                    config.delete(tables::KEY_EVENT_RETENTION_PERIOD_DAYS)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Initializes retention configuration in the config table.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error if the config value has
    /// already been initialized. Returns an error if config is invalid or if
    /// the database operation fails.
    pub fn init_retention_config(&self, config: &RetentionConfig) -> Result<()> {
        config.validate()?;

        let config_map = self.config_map();
        let period = config.period_in_days.to_string();

        config_map.init(tables::KEY_RETENTION_PERIOD, period.as_str())?;
        Ok(())
    }

    /// Updates retention configuration in the config table.
    ///
    /// This function updates the retention config using compare-and-swap
    /// semantics. Both old config (for verification) and new config update
    /// must be provided to ensure no concurrent modifications have occurred.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if the key does not
    /// exist, and [`EntryError::Changed`] if the old value does not match the
    /// current value in the database (indicating concurrent modification).
    /// Returns an error if the new config is invalid or if the database
    /// operation fails.
    pub fn update_retention_config(
        &self,
        old_config: &RetentionConfig,
        update: &RetentionConfigUpdate,
    ) -> Result<()> {
        let resulting_config = RetentionConfig {
            period_in_days: update.period_in_days.unwrap_or(old_config.period_in_days),
        };
        resulting_config.validate()?;

        if let Some(new_val) = update.period_in_days {
            let config_map = self.config_map();
            let old_str = old_config.period_in_days.to_string();
            let new_str = new_val.to_string();
            config_map.update_compare(tables::KEY_RETENTION_PERIOD, &old_str, &new_str)?;
        }

        Ok(())
    }

    /// Clears the retention configuration, returning it to the disabled
    /// (unset) state.
    ///
    /// After calling this, [`Store::purge_old_column_stats`] will return
    /// `Ok(None)` until a new configuration is initialized.
    ///
    /// This is a no-op when no retention configuration is currently set.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn clear_retention_config(&self) -> Result<()> {
        let config_map = self.config_map();
        if config_map.current(tables::KEY_RETENTION_PERIOD)?.is_some() {
            config_map.delete(tables::KEY_RETENTION_PERIOD)?;
        }
        Ok(())
    }

    /// Returns the current retention configuration from the config table.
    ///
    /// Returns `Ok(None)` if the retention configuration has not been
    /// initialized.
    ///
    /// # Errors
    ///
    /// Returns an error if the numeric field cannot be parsed or if the
    /// database operation fails.
    pub fn retention_config(&self) -> Result<Option<RetentionConfig>> {
        let config = self.config_map();
        let period = config.current(tables::KEY_RETENTION_PERIOD)?;

        match period {
            Some(p) => {
                let period_in_days = p.parse()?;
                Ok(Some(RetentionConfig { period_in_days }))
            }
            None => Ok(None),
        }
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn csv_column_extra_map(&self) -> IndexedTable<'_, CsvColumnExtraConfig> {
        self.states.csv_column_extras()
    }

    /// Returns the table of the networks each customer owns.
    ///
    /// It also tells when the addresses of a network last changed. See
    /// [`OwnedNetworkTable`] for what counts as a change, how long the times are
    /// kept, and the two calls that delete a customer's data.
    #[must_use]
    pub fn customer_networks_map(&self) -> OwnedNetworkTable<'_> {
        self.states.customer_networks()
    }

    /// Returns the table of each customer's exclusion list and watchlist.
    #[must_use]
    pub fn network_lists_map(&self) -> NetworkListTable<'_> {
        self.states.network_lists()
    }

    /// Returns the table of each customer's detection scenarios.
    #[must_use]
    pub fn detection_scenarios_map(&self) -> DetectionScenarioTable<'_> {
        self.states.detection_scenarios()
    }

    /// Returns the table of each customer's channels, which name combinations of
    /// a sensor, an input port and a channel VLAN tag.
    ///
    /// The table does not check that the sensors of a channel belong to its
    /// customer; a caller that needs this must check it. See [`ChannelTable`]
    /// for the rules for members and for the channels that are watched for alerts.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn channels_map(&self) -> ChannelTable<'_> {
        self.states.channels()
    }

    /// Returns the table of each customer's packet holds: the time ranges whose
    /// packets its sensors must not delete.
    ///
    /// The table does not check the sensors of a hold, nor whether its end has
    /// passed; a caller that needs this must check it. See [`PacketHoldTable`],
    /// also for what restoring a backup does to the holds.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn packet_holds_map(&self) -> PacketHoldTable<'_> {
        self.states.packet_holds()
    }

    /// Returns the one-minute and one-hour values of the sensors, hosts and Data
    /// Stores, and the hours whose values are to be computed.
    ///
    /// The table does not check who may see a row, and leaves the computing of
    /// the hours and the times of the deletions to the caller. See
    /// [`MetricsTable`] for what the caller has to do.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn metrics_map(&self) -> MetricsTable<'_> {
        self.states.metrics()
    }

    /// Returns the alerts of the sensors, hosts, Data Stores and watched channels,
    /// with their events.
    ///
    /// The table does not judge values and does not check who may see an alert. See
    /// [`AlertTable`] for the numbers, the events and what the caller has to do.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn alerts_map(&self) -> AlertTable<'_> {
        self.states.alerts()
    }

    /// Returns the alert thresholds of the installation and of each host.
    ///
    /// See [`AlertThresholdTable`] for the defaults and the allowed values.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn alert_thresholds_map(&self) -> AlertThresholdTable<'_> {
        self.states.alert_thresholds()
    }

    /// Returns the state of the backups of the whole installation.
    ///
    /// These are not the backups that this crate makes of the store. See
    /// [`InstallationBackups`] for what the caller has to do.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn installation_backups(&self) -> InstallationBackups<'_> {
        self.states.installation_backups()
    }

    /// Returns the pauses of the alerts of each host.
    ///
    /// The table also records when a pause was in effect, for
    /// [`Store::excluded_periods_map`].
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn alert_pauses_map(&self) -> AlertPauseTable<'_> {
        self.states.alert_pauses()
    }

    /// Returns the periods of each host that later calculations leave out, because its
    /// alerts were paused or a larger cause was present.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn excluded_periods_map(&self) -> ExcludedPeriodTable<'_> {
        self.states.excluded_periods()
    }

    /// Returns the hosts that were seen but are not registered as a node, and the
    /// components that have run on each host.
    ///
    /// [`MonitoredHostTable::remove_host`] removes a host from these and from the
    /// settings of the alerts.
    #[must_use]
    // `StateDb::open` creates the column families the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn monitored_hosts_map(&self) -> MonitoredHostTable<'_> {
        self.states.monitored_hosts()
    }

    /// Returns the history of the customer of each sensor name, which tells to
    /// which customer a sensor belonged at the time of a packet it stored or of a
    /// record of its traffic.
    ///
    /// The table does not check whether a sensor belongs to the customer now; a
    /// caller that shows packets must check it. See [`SensorCustomerTable`] for
    /// the rules and the limits.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn sensor_customers_map(&self) -> SensorCustomerTable<'_> {
        self.states.sensor_customers()
    }

    /// Returns every sensor the customer `customer_id` has or had, sorted by
    /// name, with the times it had it. A customer without one, now or earlier,
    /// and an unknown customer have none.
    ///
    /// A sensor can move to another customer, and its traffic records stay in
    /// the Data Store. **Whoever shows records of a sensor to a customer has to
    /// stay inside the [`parts`](CustomerSensor::parts) of the sensor**, also if
    /// the customer has the sensor now: all other time was closed, that of
    /// another customer, or before the sensor was registered.
    /// [`registered`](CustomerSensor::registered) tells the last kind from the
    /// others, and opens no time. Packets stay closed to a customer that no
    /// longer has the sensor, whatever the parts are.
    ///
    /// The answer follows the history that [`SensorCustomerTable`] describes:
    ///
    /// * A name is listed if an entry of the history names the customer, or if a
    ///   node of the customer gives it. So after a change of the hostname, the
    ///   old and the new name are listed, each with the parts its own history
    ///   gives it.
    /// * The last part goes on as long as the latest entry of the name is the
    ///   customer's, also if no node gives the name any more. It ends when
    ///   another customer gets the name, or when one write gives the node
    ///   another hostname and another customer, which closes the old name.
    /// * A marked name is not current. Its earlier customer's parts end at
    ///   the mark's boundary, even while that customer's node gives the name.
    /// * A name without an entry, as one stored before the history existed, has
    ///   one part without start and end if only nodes of the customer give it.
    ///   If nodes of two customers give it, it belongs to nobody and is listed
    ///   for neither.
    /// * A customer whose data was deleted with
    ///   [`SensorCustomerTable::forget_customer`] is no longer in the history.
    ///   Only names that a node of it still gives are listed, without the time
    ///   that was forgotten.
    ///
    /// The parts of a name are those that [`SensorCustomerTable::parts`] returns
    /// for all time. The answer never tells who else had a sensor, and nothing
    /// checks who asks.
    ///
    /// Everything is read as of one moment, and nothing is written. The call
    /// reads the whole history and all nodes.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored record cannot
    /// be decoded.
    pub fn sensors_of_customer(&self, customer_id: u32) -> Result<Vec<CustomerSensor>> {
        self.states
            .sensor_customers()
            .sensors_of_customer(customer_id)
    }

    /// Returns the table of the operational-log collector `REview` owns on each
    /// host.
    #[must_use]
    pub fn system_log_collector_map(&self) -> SystemLogCollectorTable<'_> {
        self.states.system_log_collectors()
    }

    #[must_use]
    pub fn customer_data_deletion_map(&self) -> Table<'_, CustomerDataDeletionJob> {
        self.states.customer_data_deletion_jobs()
    }

    /// Returns the table of the active list `REview` applied to its `senta`
    /// endpoints.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_active_list_map(&self) -> SentaEndpointActiveListTable<'_> {
        self.states.senta_endpoint_active_list()
    }

    /// Returns the table of the endpoint entry state of each Giganto node.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_giganto_entry_map(&self) -> SentaEndpointGigantoEntryTable<'_> {
        self.states.senta_endpoint_giganto_entries()
    }

    /// Returns the table of the unenroll requests of `senta` endpoints.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_unenroll_request_map(&self) -> SentaEndpointUnenrollRequestTable<'_> {
        self.states.senta_endpoint_unenroll_requests()
    }

    /// Returns the table of the last document result of each `senta`
    /// endpoint and document.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_document_result_map(&self) -> SentaEndpointDocumentResultTable<'_> {
        self.states.senta_endpoint_document_results()
    }

    /// Returns the table of the last status report of each `senta` endpoint.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_status_report_map(&self) -> SentaEndpointStatusReportTable<'_> {
        self.states.senta_endpoint_status_reports()
    }

    /// Returns the IP address history of `senta` endpoints.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_ip_history_map(&self) -> SentaEndpointIpHistoryTable<'_> {
        self.states.senta_endpoint_ip_history()
    }

    /// Returns the table of the `DuplicateKey` events of `senta` endpoints.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_event_map(&self) -> SentaEndpointEventTable<'_> {
        self.states.senta_endpoint_events()
    }

    /// Returns the table of the loss records fetched from Giganto nodes.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_giganto_loss_map(&self) -> SentaEndpointGigantoLossTable<'_> {
        self.states.senta_endpoint_giganto_losses()
    }

    /// Returns the table of when each Giganto node last received data from
    /// each `senta` endpoint.
    #[must_use]
    // `StateDb::open` creates the column family the table opens, so the
    // getter's `expect` cannot fire on an opened store.
    #[allow(clippy::missing_panics_doc)]
    pub fn senta_endpoint_giganto_last_received_map(
        &self,
    ) -> SentaEndpointGigantoLastReceivedTable<'_> {
        self.states.senta_endpoint_giganto_last_received()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn model_map(&self) -> IndexedTable<'_, tables::Model> {
        self.states.models()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn model_indicator_map(&self) -> Table<'_, ModelIndicator> {
        self.states.model_indicators()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn network_map(&self) -> IndexedTable<'_, Network> {
        self.states.networks()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn node_map(&self) -> NodeTable<'_> {
        self.states.nodes()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn outlier_map(&self) -> Table<'_, OutlierInfo> {
        self.states.outlier_infos()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn external_service_map(&self) -> Table<'_, ExternalService> {
        self.states.external_service()
    }

    /// Returns the table of time series generation policies.
    ///
    /// Every policy has a site of its customer, whose records alone it is meant
    /// to count, and a history of it. A save takes the site it is given, if each
    /// sensor of the policy is in it or has a listed channel in it, or else the
    /// only site the sensors and their listed channels are in. A write of the
    /// customer's sites moves a policy to the site its records move to, or is
    /// refused; see [`DaiSiteWriteCheck`].
    ///
    /// A policy is inserted only as a draft with no assignee, with its spec
    /// checked, through the table's `insert`; the generic `put` writers,
    /// which store a record as the caller built it, are not available for
    /// this table:
    ///
    /// ```compile_fail,E0277
    /// fn insert(
    ///     store: &review_database::Store,
    ///     policy: review_database::TimeSeriesGenerationPolicy,
    /// ) {
    ///     let _ = store.time_series_generation_policy_map().put(policy);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// fn insert(
    ///     store: &review_database::Store,
    ///     policy: review_database::TimeSeriesGenerationPolicy,
    /// ) {
    ///     let _ = store
    ///         .time_series_generation_policy_map()
    ///         .put_with_transaction(policy, todo!());
    /// }
    /// ```
    ///
    /// A policy is changed only through the table's `update`, which checks a
    /// draft's spec as `insert` does and refuses a change of a fixed policy's
    /// spec or site;
    /// the generic `update_with_transaction`, which writes the new value
    /// without either, is not available for this table:
    ///
    /// ```compile_fail,E0277
    /// fn update(
    ///     store: &review_database::Store,
    ///     id: u32,
    ///     old: &review_database::TimeSeriesGenerationPolicyUpdate,
    ///     new: &review_database::TimeSeriesGenerationPolicyUpdate,
    /// ) {
    ///     let _ = store
    ///         .time_series_generation_policy_map()
    ///         .update_with_transaction(id, old, new, todo!());
    /// }
    /// ```
    ///
    /// A time series generation policy ID is never reused. The Data Store
    /// keys a policy's time series by its ID, and the Time Series Generator
    /// its checkpoint, and neither deletes them when the policy is deleted; a
    /// new policy given a freed ID would show the old policy's series, and a
    /// generator still holding the old policy would keep producing it under
    /// the new name. A policy is therefore deleted with `remove_unused`, which
    /// refuses while the policy is in use and retires its ID:
    ///
    /// ```
    /// fn delete(store: &review_database::Store, id: u32) -> anyhow::Result<()> {
    ///     store.time_series_generation_policy_map().remove_unused(id)?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// The `remove` writers, which put the ID on the free list for the next
    /// insert, and `deactivate`, which asks nothing about the policy's uses,
    /// are not available for this table:
    ///
    /// ```compile_fail,E0277
    /// fn delete(store: &review_database::Store, id: u32) {
    ///     let _ = store.time_series_generation_policy_map().remove(id);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// fn delete(store: &review_database::Store, id: u32) {
    ///     let _ = store
    ///         .time_series_generation_policy_map()
    ///         .remove_with_transaction(id, todo!());
    /// }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// fn delete(store: &review_database::Store, id: u32) {
    ///     let _ = store.time_series_generation_policy_map().deactivate(id);
    /// }
    /// ```
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn time_series_generation_policy_map(
        &self,
    ) -> IndexedTable<'_, TimeSeriesGenerationPolicy> {
        self.states.time_series_generation_policies()
    }

    /// Returns the time series generation policies assigned to the Time
    /// Series Generator agent `instance`, in name order.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn time_series_generation_policies_assigned_to(
        &self,
        instance: &ModelInstance,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>> {
        self.states
            .time_series_generation_policies()
            .assigned_to(instance)
    }

    /// Returns what uses the time series generation policy `id`: what names
    /// its decimal ID as a source.
    ///
    /// The uses are, in this order: each training definition with the
    /// timeseries method, in name order; each detector of an applied or
    /// pending engine document whose model is a timeseries model, in node
    /// id, agent key, then detector id order, once per detector; each
    /// Semi-supervised Engine agent whose `config` or `draft` selects the
    /// policy, in node id, then agent key order, once per agent, as a
    /// [`PolicyUse::HogInstance`]; and each timeseries model whose
    /// `trained_sources` names it, in name order. A detector's model is a
    /// timeseries model if the stored model of its name has the timeseries
    /// kind. A Semi-supervised Engine document selects the policy if it is
    /// valid TOML whose root `time_series_sources` array has an entry that
    /// is a string parsing as the ID. The policy is in use while the list is
    /// not empty; whether a policy has the ID is not checked.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn time_series_generation_policy_uses(&self, id: u32) -> Result<Vec<PolicyUse>> {
        self.states.time_series_generation_policies().uses(id)
    }

    /// Returns the lookup an [`EventFilter`](crate::event::EventFilter)'s
    /// `sensors` condition selects header-less time-series events with: all
    /// sensors of each time series generation policy, as the policies are now.
    ///
    /// A policy's sensors include one that has moved to another customer or
    /// whose node was removed. The lookup says nothing about whose an event
    /// is; the filter's `customers` condition selects by that. The policies
    /// are read from one snapshot, and the lookup does not follow later
    /// changes: a policy deleted or changed after it is built is reflected
    /// only by a lookup built again.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn time_series_policy_sensors(&self) -> Result<crate::event::TimeSeriesPolicySensors> {
        let sensors = self
            .states
            .time_series_generation_policies()
            .policy_sensors()?;
        Ok(crate::event::TimeSeriesPolicySensors::new(sensors))
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn qualifier_map(&self) -> IndexedTable<'_, types::Qualifier> {
        self.states.qualifiers()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn scores_map(&self) -> Table<'_, scores::Scores> {
        self.states.scores()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn status_map(&self) -> IndexedTable<'_, types::Status> {
        self.states.statuses()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn template_map(&self) -> Table<'_, Template> {
        self.states.templates()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn label_db_map(&self) -> Table<'_, LabelDb> {
        self.states.label_dbs()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn time_series_map(&self) -> Table<'_, TimeSeries> {
        self.states.time_series()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn tor_exit_node_map(&self) -> Table<'_, TorExitNode> {
        self.states.tor_exit_nodes()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn trusted_domain_map(&self) -> Table<'_, TrustedDomain> {
        self.states.trusted_domains()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn trusted_user_agent_map(&self) -> Table<'_, TrustedUserAgent> {
        self.states.trusted_user_agents()
    }

    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn traffic_filter_map(&self) -> Table<'_, TrafficFilter> {
        self.states.traffic_filters()
    }

    /// Returns the tag set for workflow.
    ///
    /// # Errors
    ///
    /// Returns an error if database operation fails or the data is invalid.
    #[allow(clippy::missing_panics_doc)]
    pub fn workflow_tag_set(&self) -> Result<TagSet<'_, WorkflowTagId>> {
        let set = self
            .states
            .indexed_set(tables::WORKFLOW_TAGS)
            .expect("always available");
        TagSet::new(set)
    }

    /// Fetch the most recent pretrained model with `name`
    ///
    /// # Errors
    ///
    /// Returns an error when model cannot be located.
    pub fn pretrained_model(&self, name: &str) -> Result<types::PretrainedModel> {
        use std::io::Read;

        let (_ts, most_recent) = get_most_recent(name, &self.pretrained)?;
        let mut file = std::fs::File::open(most_recent)?;
        let mut buf = vec![];
        file.read_to_end(&mut buf)?;

        Ok(types::PretrainedModel(buf))
    }

    /// Removes column statistics entries older than the configured
    /// retention period.
    ///
    /// Returns the number of entries removed, or `Ok(None)` if no
    /// retention configuration has been set.
    ///
    /// # Errors
    ///
    /// Returns an error if the retention configuration cannot be read or
    /// if the database operation fails.
    pub fn purge_old_column_stats(&self) -> Result<Option<usize>> {
        let Some(config) = self.retention_config()? else {
            return Ok(None);
        };

        let period = jiff::SignedDuration::from_hours(i64::from(config.period_in_days) * 24);
        let cutoff = jiff::Timestamp::now()
            .checked_sub(period)
            .context("the column statistics retention cutoff is out of range")?;

        let table = self.column_stats_map();
        let count = table.remove_older_than(cutoff)?;
        Ok(Some(count))
    }

    /// Creates a backup under the caller's exclusive store access, waiting for
    /// active backup handles first. Kept only for tests.
    ///
    /// # Errors
    ///
    /// Returns an error when backup engine fails.
    #[cfg(test)]
    pub(crate) fn backup(&mut self, flush: bool, num_of_backups_to_keep: u32) -> Result<()> {
        self.states
            .create_new_backup_flush(flush, num_of_backups_to_keep)
    }

    /// Lists finished backups, excluding purge while opening and reading the engine.
    /// Does not wait for a running backup copy. When called under a store
    /// guard, keeps that guard while waiting for purge. [`backup::list`] releases
    /// its store guard before waiting.
    ///
    /// # Errors
    ///
    /// Returns an error when backup engine fails.
    pub fn get_backup_info(&self) -> Result<Vec<BackupEngineInfo>> {
        self.states.get_backup_info()
    }

    /// Restores from the backup with `backup_id` on file.
    ///
    /// After the restored database is reopened, device identification (DAI)
    /// gets a new random restore generation, so an agent holding the old one
    /// is answered with a resync, and every DAI cursor moves back by its
    /// lookback window: the longer of 24 hours and the longest arrival delay
    /// its row recorded in the last 30 days, rounded down to a slot
    /// boundary. A cursor never moves before the start of the slot holding
    /// its read floor, nor of the slot holding the last-enabled time of the
    /// sensor's customer, nor later than it was restored. Its confirmed
    /// slots are cleared; its read floor and re-extract marks stay. As the read
    /// floor is never before the border of the last move of the sensor to another
    /// customer that the backup holds, the cursor is not either.
    ///
    /// In the same step, every DAI range day gets a new random lease token
    /// whose lease ends at once, so no token issued before the restore is
    /// accepted and the next begin is granted. For each sensor with cursor
    /// rows, every range day with a stored version dated on or after the
    /// date of R − L, and after that of the sensor's last move to another
    /// customer, gets a new recollect mark from the sensor's mark
    /// counter, replacing any earlier mark: R is the latest of the sensor's
    /// cursors as restored, and L the longest of 24 hours, the longest
    /// arrival delay any of its cursor rows recorded in the last 30 days and
    /// the longest late delay reported for its range days of the same evidence
    /// dated in the last 30 days.
    ///
    /// The same happens through [`backup::restore`], and, at the next open
    /// of the store, after [`backup::restore_states_offline`] or after a
    /// restore whose process stopped before this step was written.
    ///
    /// The in-memory classification tables are then replaced with those of
    /// the classification pack applied in the restored database, or with
    /// empty ones if none is; see
    /// [`classification_tables`](Self::classification_tables).
    ///
    /// The packet holds are those of the backup again, so holds added since
    /// are lost; see [`PacketHoldTable`] for what that means for the sensors.
    ///
    /// Waits for active backup handles while the caller holds exclusive access
    /// to the store, then keeps that access throughout the operation. Prefer
    /// [`backup::restore`] for restoration: it waits before taking the store lock.
    ///
    /// # Errors
    ///
    /// Returns a [`backup::RestoreRefusal`] inside the error, before closing
    /// anything, if the backups cannot be opened, if no backup has id
    /// `backup_id`, or if the backup's database format cannot be determined
    /// or is not the current one. A refused call leaves `states.db`, the
    /// backups and the `VERSION` markers unchanged, and the database stays
    /// open. A backup taken at another format is restored offline with
    /// [`backup::restore_states_offline`] followed by
    /// [`write_version_markers`].
    ///
    /// Returns an error when backup engine fails or restoration fails after
    /// the check has passed, in which case the database is left closed. If
    /// only the change of the DAI state failed, the restored database is open
    /// and the in-memory classification tables are those of its applied pack,
    /// or empty if that pack cannot be read or compiled.
    ///
    /// Returns an error if the restored database's applied classification
    /// pack cannot be read or compiled, in which case the restored database
    /// is open and the in-memory classification tables are empty.
    pub fn restore_from_backup(&mut self, backup_id: u32) -> Result<()> {
        self.restore_states(|states| states.restore_from_backup(backup_id))
    }

    /// Restores from the latest backup on file.
    ///
    /// The DAI restore generation and cursors, and the in-memory
    /// classification tables, change as after
    /// [`restore_from_backup`](Self::restore_from_backup).
    ///
    /// Waits for active backup handles while the caller holds exclusive access
    /// to the store, then keeps that access throughout the operation. Prefer
    /// [`backup::restore`] for restoration: it waits before taking the store lock.
    ///
    /// # Errors
    ///
    /// Returns a [`backup::RestoreRefusal`] inside the error, before closing
    /// anything, if the backups cannot be opened, if there is none, or if the
    /// latest backup's database format cannot be determined or is not the
    /// current one. Only the latest backup is checked; an older one is
    /// never restored in its place. A refused call leaves `states.db`, the
    /// backups and the `VERSION` markers unchanged, and the database stays
    /// open. A backup taken at another format is restored offline with
    /// [`backup::restore_states_offline`] followed by
    /// [`write_version_markers`].
    ///
    /// Returns an error when backup engine fails or restoration fails after
    /// the check has passed, in which case the database is left closed. If
    /// only the change of the DAI state failed, the restored database is open
    /// and the in-memory classification tables are those of its applied pack,
    /// or empty if that pack cannot be read or compiled.
    ///
    /// Returns an error if the restored database's applied classification
    /// pack cannot be read or compiled, in which case the restored database
    /// is open and the in-memory classification tables are empty.
    pub fn restore_from_latest_backup(&mut self) -> Result<()> {
        self.restore_states(StateDb::restore_from_latest_backup)
    }

    /// Records that the store was restored from a backup, and turns
    /// confirmation mode on, clearing earlier sensor answers while preserving marks.
    ///
    /// `restored_at` is when the store was restored and `backup_taken_at` when
    /// the restored data was taken. Both are stored as given, in whichever
    /// order they are, as the clocks of two servers may differ. Any earlier
    /// record is replaced, whether its mode was released or not.
    ///
    /// The record and the latest event arrival boundary are stored together, so
    /// clock differences do not classify backup events as new arrivals. They are
    /// on disk when this returns, and survive a power failure.
    ///
    /// This is the only function that turns the mode on. The restore functions
    /// do not call it: they bring back the record the backup holds, if any, so
    /// a caller records a restore after it. This crate only keeps the record;
    /// holding back work while the mode is on is up to the application.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_restore(
        &self,
        restored_at: jiff::Timestamp,
        backup_taken_at: jiff::Timestamp,
    ) -> Result<()> {
        let events = self.events();
        let _arrival = events.lock_arrival();
        tables::restore_record::write(
            self.states.db(),
            restored_at,
            backup_taken_at,
            events.restore_arrival_boundary()?,
        )
    }

    /// Returns the record of the restore of this store, or `None` if it was
    /// never restored, which means that it is not in confirmation mode.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be read or decoded. The store may
    /// then be in confirmation mode, so an error must not be taken for the
    /// mode being off.
    pub fn restore_record(&self) -> Result<Option<RestoreRecord>> {
        tables::restore_record::read(self.states.db())
    }

    /// Applies restored sensor answers and then turns confirmation mode off.
    ///
    /// Marks moved sensors, removes their engine, policy and training sources, and
    /// deletes their earlier customer's detections and pending observations
    /// received since the restore that reach the move time. Finished training
    /// records are preserved. Invalid TOML text is kept, with references cleaned.
    /// Sensorless time series detections use the policies' sensors frozen
    /// at release planning, their current sensors, and sensors removed since restore.
    /// Every sensor named by the event or its detail counts, even when other
    /// sensors contributed too; representative times do not change its reach.
    /// `ScenarioMatch` names no additional sensors. Engine-capped lists (including
    /// servers, capped at 64) cannot identify sensors omitted by the producer.
    /// Receipts left after the mode turns off are removed in batches of at most
    /// 500, resumed at startup even if a new restore has turned the mode on.
    /// A failure before final cleanup commits keeps the mode on; a failure during
    /// receipt cleanup leaves it off. Either can be repeated after reopening.
    /// Changes to existing answers, node changes affecting moved sensors, and
    /// writes supplying moved sources to policies or training definitions are
    /// refused once a release has begun. A new unanswered sensor can receive its
    /// first answer; a moved answer is added to the durable release plan.
    /// Retained moved answers for sensors given again are included on retry.
    /// If such a sensor appears during final cleanup, release returns an error
    /// with the mode still on; repeat release to apply its answer and cleanup.
    /// Concurrent engine additions and document edits are rescanned before the
    /// mode turns off.
    /// If the mode is off or there is no restore record, only stale receipt
    /// cleanup runs.
    ///
    /// # Errors
    ///
    /// Returns [`UnansweredSensors`] if any current sensor has no answer, including
    /// sensors added after release began. An initial refusal changes nothing;
    /// a later refusal retains the plan and may follow detection deletion.
    /// Returns an error if the restore record's event arrival boundary is missing or
    /// damaged, stored data cannot be decoded, or a database operation fails.
    /// A missing boundary is rejected before any stored data is changed.
    pub fn release_confirmation_mode(&self) -> Result<()> {
        tables::confirmation_release::release(self)
    }

    /// Writes or replaces an answer about a restored sensor.
    ///
    /// # Errors
    /// Returns an error outside confirmation mode, for an unknown sensor, for
    /// an invalid move time (downcastable to `InvalidSensorMoveTime`), or on
    /// database or decoding failure. Changes to existing answers are refused
    /// while a begun release is unfinished, including after reopening following
    /// a failure. A newly added sensor may still receive its first answer.
    pub fn answer_sensor(&self, sensor: &str, answer: SensorAnswer) -> Result<()> {
        tables::sensor_confirmation::answer(self.states.db(), sensor, answer)
    }

    /// Lists every sensor given by a node, including marked and unanswered ones.
    ///
    /// # Errors
    /// Returns an error on database or decoding failure.
    pub fn sensor_confirmations(&self) -> Result<Vec<SensorConfirmation>> {
        tables::sensor_confirmation::list(self.states.db())
    }

    /// Lists marked sensors, in either confirmation mode.
    ///
    /// A node without an applied hostname retains its mark but has no sensor
    /// name to list until an applied hostname is supplied again.
    ///
    /// # Errors
    /// Returns an error on database or decoding failure.
    pub fn marked_sensors(&self) -> Result<Vec<MarkedSensor>> {
        tables::sensor_confirmation::marked(self.states.db())
    }

    /// Returns sensor names currently given by a customer's nodes, excluding marks.
    ///
    /// # Errors
    /// Returns an error on database or decoding failure.
    pub fn current_sensors_of_customer(&self, customer_id: u32) -> Result<Vec<String>> {
        let db = self.states.db();
        Ok(tables::NodeTable::open(db)
            .context("the node tables must exist")?
            .sensor_names_in_snapshot(&db.snapshot())?
            .into_iter()
            .filter_map(|(customer, name)| (customer == customer_id).then_some(name))
            .collect())
    }

    /// Purges old backups and keeps `num_backups_to_keep` backups on file.
    ///
    /// Waits for active backup handles while the caller holds exclusive access
    /// to the store, then keeps that access throughout the operation. Direct
    /// calls block the store until both the running backup and purge finish.
    ///
    /// # Errors
    ///
    /// Returns an error when backup engine fails.
    pub fn purge_old_backups(&mut self, num_backups_to_keep: u32) -> Result<()> {
        self.states.purge_old_backups(num_backups_to_keep)?;
        Ok(())
    }
}

fn parse_pretrained_file_name(name: &str) -> Result<(&str, crate::types::Timestamp)> {
    use crate::types::Timestamp;

    let (name, ts) = name
        .rsplit_once('-')
        .ok_or(anyhow!("Malformated file name"))?;
    let ts = ts.parse::<Timestamp>()?;

    Ok((name, ts))
}

const DEFAULT_PRETRAINED_EXTENSION: &str = "tmm";

fn get_most_recent<P: AsRef<Path>>(name: &str, dir: P) -> Result<(i64, PathBuf)> {
    use std::fs::read_dir;

    let mut most_recent = None;
    for entry in read_dir(&dir)? {
        let entry = entry?.path();
        if entry.is_dir() {
            continue;
        }
        match entry.extension().and_then(std::ffi::OsStr::to_str) {
            Some(ext) => {
                if ext != DEFAULT_PRETRAINED_EXTENSION {
                    continue;
                }
            }
            None => continue,
        }

        if let Some(file) = entry.file_stem().and_then(std::ffi::OsStr::to_str) {
            let (file, ts) = parse_pretrained_file_name(file)?;
            if file != name {
                continue;
            }

            if let Some((cur_ts, _)) = &most_recent {
                if ts > *cur_ts {
                    most_recent = Some((ts, entry));
                }
            } else {
                most_recent = Some((ts, entry));
            }
        }
    }
    most_recent.ok_or(anyhow!(
        "Fail to locate {name:?} under {}",
        dir.as_ref().display()
    ))
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("migration error: {0}")]
    Migration(Box<dyn std::error::Error + Send + Sync>),
    #[error("JSON deserialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),
    #[error("Certificate error: {0}")]
    Tls(String),
    #[error("ClassifierFileManager error: {0}")]
    Classifier(#[from] classifier_fs::ClassifierFsError),
    #[error("Integer conversion error: {0}")]
    IntConversion(#[from] std::num::TryFromIntError),
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    fn pseudo_pretrained() -> (TempDir, Vec<(&'static str, bool)>, Vec<i64>) {
        let dir = tempfile::tempdir().unwrap();
        let names = vec![("test-model", true), ("test_model01", false)];
        let timestamps = vec![1, 2, 34567, 34568];

        for (name, with_ext) in &names {
            for ts in &timestamps {
                let file_name = if *with_ext {
                    format!("{name}-{ts}.{}", super::DEFAULT_PRETRAINED_EXTENSION)
                } else {
                    format!("{name}-{ts}")
                };
                let file_path = dir.path().join(&file_name);
                std::fs::File::create(file_path).unwrap();
            }
        }
        (dir, names, timestamps)
    }

    #[test]
    fn get_most_recent() {
        let (dir, names, timestamps) = pseudo_pretrained();
        let most_recent = timestamps.iter().fold(0, |t, cur| std::cmp::max(t, *cur));
        for (name, with_ext) in names {
            if with_ext {
                let (ts, p) = super::get_most_recent(name, dir.path()).unwrap();
                assert_eq!(ts, most_recent);
                let cur = p.file_name().and_then(std::ffi::OsStr::to_str).unwrap();
                assert_eq!(
                    cur,
                    format!("{name}-{ts}.{}", super::DEFAULT_PRETRAINED_EXTENSION)
                );
            } else {
                assert!(super::get_most_recent(name, dir.path()).is_err());
            }
        }
    }
}

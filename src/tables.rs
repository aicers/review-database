mod agent;
mod alert;
mod alert_pause;
mod alert_setting;
#[cfg(test)]
mod alert_test_store;
mod alert_threshold;
#[cfg(test)]
mod allocation_test;
mod backup_config;
mod batch_info;
mod category;
mod channel;
mod cluster;
mod column_stats;
mod config;
mod config_revision;
pub(crate) mod confirmation_release;
mod core_component;
mod csv_column_extra;
mod customer_data_deletion_job;
mod customer_references;
mod dai;
mod detached;
mod detection_scenario;
mod engine_instance;
mod excluded_period;
mod external_service;
mod installation_backup;
mod instance_allocation;
#[cfg(test)]
mod journal_tests;
mod key_segment;
mod label_db;
mod lifecycle;
mod metrics;
mod model;
mod model_indicator;
mod model_run;
mod monitored_host;
mod network;
mod network_list;
mod node;
mod operation_attempt;
mod outlier_info;
mod owned_network;
mod packet_hold;
mod port_allocation;
mod previous_training;
mod qualifier;
pub(crate) mod restore_record;
mod retention_config;
mod scores;
pub(crate) mod sensor_confirmation;
mod sensor_customer;
mod senta_endpoint;
mod status;
mod system_log_collector;
mod template;
mod time_series;
mod time_series_generation_policy;
mod tor_exit_node;
mod traffic_filter;
mod training_definition;
mod triage_policy;
mod trusted_domain;
mod trusted_user_agent;
mod txn;

use std::{
    collections::BTreeSet,
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use anyhow::{Context, Result, anyhow};
use rocksdb::Direction;
use serde::{Deserialize, Serialize};

#[cfg(test)]
pub(crate) use self::agent::with_newer_lifecycle;
pub use self::agent::{Agent, AgentKind, SensorRole, sensor_role};
pub use self::alert::{
    Alert, AlertCause, AlertChange, AlertChannelLoss, AlertCloseReason, AlertClosing,
    AlertCondition, AlertError, AlertEvent, AlertEventKind, AlertFilter, AlertKind, AlertLevel,
    AlertPort, AlertPosition, AlertScope, AlertSensor, AlertTable, AlertThreshold, AlertThresholds,
    AlertValue, AlertWorst, ClockCause, ComponentStopCause, HostStopCause, MAX_ALERT_CHANNELS,
    MetricsMissingTarget, NewAlert, NoTrafficTarget, PacketRetentionCause, StoppedTarget,
};
pub use self::alert_pause::{
    AlertPause, AlertPauseError, AlertPauseState, AlertPauseTable, MAX_ALERT_PAUSE,
};
pub use self::alert_setting::{
    AlertSetting, AlertSettingChanged, AlertSettingRevision, InvalidAlertSettingRevision,
};
pub use self::alert_threshold::{
    AlertSensorPort, AlertThresholdError, AlertThresholdSet, AlertThresholdTable,
    HostAlertThresholds, InvertedAlertThreshold, MergedAlertThresholds,
};
pub use self::backup_config::{BackupConfig, BackupConfigUpdate};
pub use self::channel::{
    Channel, ChannelError, ChannelFields, ChannelMember, ChannelSegment, ChannelTable,
};
pub use self::cluster::Cluster;
pub use self::column_stats::{ColumnStats, TopColumnsOfCluster, TopMultimaps};
pub use self::config::{
    KEY_BACKUP_DURATION, KEY_BACKUP_TIME, KEY_EVENT_RETENTION_PERIOD_DAYS,
    KEY_NUM_OF_BACKUPS_TO_KEEP, KEY_RETENTION_PERIOD,
};
pub use self::config_revision::ConfigRevisionRecord;
pub(crate) use self::config_revision::{
    ConfigRevisions, CustomerOf, Written as WrittenAgent, is_engine,
};
#[cfg(test)]
pub(crate) use self::config_revision::{HookPoint, fail_model_reads, run_hook, set_hook};
pub use self::core_component::CoreComponent;
pub use self::csv_column_extra::CsvColumnExtra;
pub use self::customer_data_deletion_job::{
    CustomerDataDeletionJob, CustomerDataDeletionService, CustomerDataDeletionServiceResult,
    CustomerDataDeletionStatus, CustomerDeletionFinished,
};
pub use self::customer_references::CustomerReferences;
#[cfg(test)]
pub(crate) use self::dai::Clock;
pub use self::dai::{
    DAI_ACCOUNT_CHANGE_MAX_ROWS, DAI_ACCOUNT_HISTORY_MAX_ROWS, DAI_ACCOUNT_LOGON_DAYS,
    DAI_ACCOUNT_LOGON_MAX_ROWS, DAI_ACCOUNT_SEARCH_MIN_CHARS, DAI_ACCOUNTS_BY_ID_MAX_IDS,
    DAI_APPLY_DEFAULT_MAX_COUNT, DAI_CHANGE_FEED_MAX_EXAMINED, DAI_CHANGE_FEED_MAX_LIMIT,
    DAI_CONTEXT_EDIT_MAX_DEVICES, DAI_COVERAGE_MAX_SUBNETS, DAI_CUT_SLOTS_MAX_ENTRIES,
    DAI_DEVICE_MAX_TAGS, DAI_DEVICE_SILENT_MAX_HOURS, DAI_DEVICE_SILENT_MIN_HOURS,
    DAI_DEVICES_BY_ID_MAX_IDS, DAI_ENDPOINT_MISSING_MAX_DAYS, DAI_ENDPOINT_MISSING_MIN_DAYS,
    DAI_EXPLANATION_EVIDENCE_ROWS, DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DAI_HOST_READ_MAX_LIMIT,
    DAI_IMPORT_MAX_ROWS, DAI_IPV6_NETWORKS_MAX, DAI_LOGON_SESSION_MAX_ROWS,
    DAI_MERGE_DEFAULT_MAX_COUNT, DAI_NAMES_BY_ID_MAX_IDS, DAI_NETWORK_SITES_MAX_ROWS,
    DAI_OWNER_MAX_CHARS, DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS, DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS,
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
    DaiVerdict, dai_network_digest,
};
pub(crate) use self::dai::{
    Dai, DaiRead, PortAlert, RECOMPUTE_KEY, RecomputeRow, mark_restored, now_nanos,
};
pub(crate) use self::detached::DetachedDb;
use self::detached::DetachedReads;
pub(crate) use self::detection_scenario::decode as decode_detection_scenarios;
pub use self::detection_scenario::{
    DetectionScenarioList, DetectionScenarioReplaceOutcome, DetectionScenarioTable,
};
pub(crate) use self::engine_instance::{
    DetectorIdMarks, EngineExclusionReports, EngineInstances, Row as EngineInstanceRow,
    instance_of as engine_instance_of, key as engine_instance_key,
};
pub use self::engine_instance::{
    DetectorSourceStatus, DetectorState, DetectorStatus, EngineDetectorRef, EngineDocumentError,
    EngineDocumentRefs, EngineDocumentWrite, EngineExclusionTotal, EngineInstanceState, ModelUse,
    RoundOutcome, SourceState,
};
pub use self::excluded_period::{
    ExcludedPeriod, ExcludedPeriodTable, ExclusionCause, PausePeriodRefused,
};
pub use self::external_service::{ExternalService, ExternalServiceKind};
pub use self::installation_backup::{
    BackupFailureCause, BackupLargeData, BackupLargeDataAge, BackupObservation, BackupRun,
    BackupRunNumber, BackupSetup, BackupsOfKind, CompletedBackup, FailedBackup,
    InstallationBackupError, InstallationBackupState, InstallationBackups, NewCompletedBackup,
};
pub use self::instance_allocation::{InstanceAllocation, InstanceAllocationError};
pub use self::label_db::{
    Kind as LabelDbKind, LabelDb, Rule as LabelDbRule, RuleKind as LabelDbRuleKind,
};
pub use self::lifecycle::Lifecycle;
pub use self::metrics::{
    ChannelHour, DataStoreHour, DataStoreMinute, FilesystemHour, HostHour, HostMinute, HourPercent,
    MarkedMetricHour, MetricCustomerDeletionRun, MetricHour, MetricHourReading, MetricHourValues,
    MetricMinute, MetricMinuteValues, MetricRetentionRun, MetricSettleOutcome, MetricSource,
    MetricSourceKind, MetricStoreOutcome, MetricsTable, PolledMinute, PortHour, RecordHour,
    SensorHour, SensorMinute, StorageHour, metric_hour_end,
};
pub use self::model::{
    Model, ModelInstance, ModelOwner, PreviousTraining, ReplacedModel, TrainedWith,
};
pub use self::model_indicator::ModelIndicator;
pub(crate) use self::model_run::ModelRuns;
pub use self::model_run::{ModelRun, ReportedRunState, RunId, RunKind, RunState};
pub use self::monitored_host::{HostComponent, MonitoredHostTable, UnregisteredHost};
pub use self::network::{Network, Update as NetworkUpdate};
pub use self::network_list::{
    NetworkListEntry, NetworkListReplaceOutcome, NetworkListSet, NetworkListTable,
};
pub(crate) use self::node::Inner as InnerNode;
pub use self::node::{
    Config as AgentConfig, Config as ExternalServiceConfig, HostAddressConflict, HostnameInUse,
    Node, Profile as NodeProfile, Status as AgentStatus, Status as ExternalServiceStatus,
    Table as NodeTable, Update as NodeUpdate, sensor_name,
};
pub use self::operation_attempt::{
    Action as OperationAction, AddressAllocationError, BuildSelector,
    CleanupState as OperationCleanupState, FailureKind as OperationFailureKind, InstallIntent,
    ManagedSecretRecord, OnFailure as OperationOnFailure, OperationAttempt,
    Outcome as OperationOutcome, Phase as OperationPhase, RequestKeyError,
    RetentionBound as OperationRetentionBound, RetryPolicy as OperationRetryPolicy,
};
pub use self::outlier_info::{Key as OutlierInfoKey, OutlierInfo, Value as OutlierInfoValue};
pub use self::owned_network::{OwnedNetwork, OwnedNetworkSet, OwnedNetworkTable, ReplaceOutcome};
pub use self::packet_hold::{PacketHold, PacketHoldError, PacketHoldTable};
pub use self::port_allocation::{
    ListenerBinding, PortAllocation, PortAllocationError, PortOwner, Transport as ListenerTransport,
};
pub use self::previous_training::PreviousTrainingResults;
pub use self::restore_record::RestoreRecord;
pub use self::retention_config::{RetentionConfig, RetentionConfigUpdate};
pub use self::sensor_customer::{
    CustomerDeletionInProgress, CustomerSensor, CustomerSensorPart, CustomerSensorPeriods,
    SensorCustomerParts, SensorCustomerTable, SensorOwnerPart,
};
pub(crate) use self::senta_endpoint::shell_close_statement::key as shell_close_statement_key;
pub use self::senta_endpoint::trust::{
    SentaEndpoint, SentaEndpointAddressRoot, SentaEndpointCommand, SentaEndpointCommandState,
    SentaEndpointCurrentDocument, SentaEndpointCustomer, SentaEndpointDeletionState,
    SentaEndpointEnrollmentAttempt, SentaEndpointEnrollmentResult, SentaEndpointError,
    SentaEndpointInstall, SentaEndpointKeysetDocument, SentaEndpointKeysetVersion,
    SentaEndpointRecoveryKeyDocument,
};
pub(crate) use self::senta_endpoint::trust::{
    Txn as SentaEndpointTxn, keys as senta_endpoint_keys,
};
pub use self::senta_endpoint::{
    SentaEndpointActiveList, SentaEndpointActiveListEntry, SentaEndpointActiveListTable,
    SentaEndpointDocumentResult, SentaEndpointDocumentResultKey, SentaEndpointDocumentResultTable,
    SentaEndpointEvent, SentaEndpointEventKey, SentaEndpointEventSource, SentaEndpointEventTable,
    SentaEndpointGigantoEntry, SentaEndpointGigantoEntryTable, SentaEndpointGigantoLastReceived,
    SentaEndpointGigantoLastReceivedKey, SentaEndpointGigantoLastReceivedTable,
    SentaEndpointGigantoLoss, SentaEndpointGigantoLossKey, SentaEndpointGigantoLossTable,
    SentaEndpointGigantoNode, SentaEndpointIpHistory, SentaEndpointIpHistoryTable,
    SentaEndpointShellCloseStatement, SentaEndpointShellCloseStatementOutcome,
    SentaEndpointStatusReport, SentaEndpointStatusReportTable, SentaEndpointUnenrollRequest,
    SentaEndpointUnenrollRequestTable,
};
pub use self::system_log_collector::{
    SystemInstallRecord, SystemLogCollector, SystemLogCollectorRefusal, SystemLogCollectorTable,
};
pub use self::template::{
    Structured, StructuredClusteringAlgorithm, Template, Unstructured,
    UnstructuredClusteringAlgorithm,
};
pub use self::time_series::{
    Cluster as ClusterTimeSeries, Column as ColumnTimeSeries, TimeSeries, TimeSeriesRange,
};
pub(crate) use self::time_series_generation_policy::NETWORK_RAW_EVENT_KINDS;
pub use self::time_series_generation_policy::{
    NewTimeSeriesGenerationPolicy, PolicySite, PolicyState, PolicyUse, SlotSize,
    TimeSeriesGenerationPolicy, TimeSeriesGenerationPolicyError,
    Update as TimeSeriesGenerationPolicyUpdate, WindowSize,
};
pub use self::tor_exit_node::TorExitNode;
pub use self::traffic_filter::{ProtocolPorts, TrafficFilter};
pub(crate) use self::training_definition::TrainingDefinitions;
pub use self::training_definition::{
    ModelMethod, NewTrainingDefinition, TrainingDefinition, TrainingDefinitionUpdate,
};
pub use self::triage_policy::{
    AttrCmpKind, PacketAttr, Response, ResponseKind, ScoreCondition, TriagePolicyInput, ValueKind,
};
pub use self::trusted_domain::TrustedDomain;
pub use self::trusted_user_agent::TrustedUserAgent;
use super::{IndexedMap, Map, event};
use crate::{
    Indexable, IndexedMapUpdate,
    backup::RestoreRefusal,
    batch_info::BatchInfo,
    category::Category,
    collections::{EntryError, Indexed, IndexedSet},
    scores::Scores,
    types::{FromKeyValue, Qualifier, Status},
};

// Key-value map names in `Database`.
pub(super) const AGENTS: &str = "agents";
// The alerts, one table in three column families; see `alert`.
/// The alerts, open and closed.
pub(super) const ALERTS: &str = "alerts";
/// The events of all alerts.
pub(super) const ALERT_EVENTS: &str = "alert events";
/// The open alert of each target, and the alerts by time and by customer.
pub(super) const ALERT_INDEXES: &str = "alert indexes";
/// The pause of the alerts of each host.
pub(super) const ALERT_PAUSES: &str = "alert pauses";
/// The revision of each unit of alert settings; see `alert_setting`.
pub(super) const ALERT_SETTING_REVISIONS: &str = "alert setting revisions";
/// The alert thresholds of the installation, and the own ones of each host.
pub(super) const ALERT_THRESHOLDS: &str = "alert thresholds";
pub(super) const BATCH_INFO: &str = "batch_info";
pub(super) const CATEGORY: &str = "category";
/// The channels of each customer: its names for capture points.
pub(super) const CHANNELS: &str = "channels";
pub(super) const CLUSTER: &str = "cluster";
pub(super) const COLUMN_STATS: &str = "column stats";
pub(super) const CONFIGS: &str = "configs";
/// The revision state of each engine instance: the highest configuration
/// revision number ever issued for it and its current revision.
pub(super) const CONFIG_REVISIONS: &str = "config revisions";
/// The completed document of every configuration revision of every engine
/// instance.
pub(super) const CONFIG_REVISION_HISTORY: &str = "config revision history";
pub(super) const CORE_COMPONENTS: &str = "core components";
pub(super) const CSV_COLUMN_EXTRAS: &str = "csv column extras";
/// The data deletion job of each customer. Until the sensor periods were added,
/// it was called `customer deletion jobs`.
pub(super) const CUSTOMER_DELETION_JOBS: &str = "customer data deletion jobs";
pub(super) const CUSTOMER_NETWORKS: &str = "customer networks";
/// The times at which the counted addresses of each network of a customer
/// changed, by customer ID and network name.
pub(super) const CUSTOMER_NETWORK_CHANGES: &str = "customer network changes";
// The configuration tables of device identification (DAI), one column family
// each; see `dai`.
/// The DAI settings of each customer.
pub(super) const DAI_CUSTOMER_SETTINGS: &str = "dai customer settings";
/// The OS families observed per address and UTC day.
pub(super) const DAI_IP_OS_FAMILIES: &str = "dai ip os families";
/// The operator-reviewed shared-address candidates.
pub(super) const DAI_SHARED_IP_CANDIDATES: &str = "dai shared ip candidates";
/// The pairs of devices that may be the same one.
pub(super) const DAI_DUPLICATE_CANDIDATES: &str = "dai duplicate candidates";
/// The operator-declared shared addresses of each customer.
pub(super) const DAI_SHARED_IPS: &str = "dai shared ips";
/// The shared declaration intervals retained for binding replay.
pub(super) const DAI_SHARED_IP_HISTORY: &str = "dai shared ip history";
/// The site of each DHCP relay of each customer.
pub(super) const DAI_RELAY_SITES: &str = "dai relay sites";
/// The history of the site of each sensor and of its listed channels.
pub(super) const DAI_SENSOR_SITE_HISTORY: &str = "dai sensor site history";
/// The configuration epoch, configuration hash and observation state of each
/// sensor.
pub(super) const DAI_SENSOR_STATE: &str = "dai sensor state";
/// The revision every write of a customer's DAI configuration, and every
/// time series generation policy save, reads for update and increments.
pub(super) const DAI_SITE_POLICY_GUARD: &str = "dai site policy guard";
/// The sites of each customer, with the sensors and channels each lists.
pub(super) const DAI_CUSTOMER_SITES: &str = "dai customer sites";
// The observation, cursor and restore tables of device identification (DAI),
// one column family each; see `dai`.
/// The restore generation.
pub(super) const DAI_META: &str = "dai meta";
/// The read cursor of each sensor and observation kind.
pub(super) const DAI_CURSORS: &str = "dai cursors";
/// The sends of each slot of each sensor and observation kind.
pub(super) const DAI_SLOT_SENDS: &str = "dai slot sends";
/// The staged parts of each send.
pub(super) const DAI_SEND_PARTS: &str = "dai send parts";
/// The ranges of each customer that a sensor skipped by the catch-up limit, or
/// had not delivered when the customer lost it.
pub(super) const DAI_SENSOR_GAPS: &str = "dai sensor gaps";
/// The times in which each customer had a sensor it lost, with the last record
/// time of the sensor then.
pub(super) const DAI_SENSOR_DEPARTURES: &str = "dai sensor departures";
/// The slots of each customer of which an agent left observations out, with how
/// many.
pub(super) const DAI_CUT_SLOTS: &str = "dai cut slots";
/// When the change feed of each customer last got a change about the cut slots of a
/// sensor and observation kind.
pub(super) const DAI_CUT_SLOT_NOTICES: &str = "dai cut slot notices";
/// When each sensor and observation kind last stored an observation, and for
/// which customer.
pub(super) const DAI_SENSOR_KIND_RECEIPTS: &str = "dai sensor kind receipts";
/// The DAI counters of each customer, per counter kind and date.
pub(super) const DAI_COUNTERS: &str = "dai counters";
/// The earliest slot start of the pending observations of each sensor and
/// observation kind.
pub(super) const DAI_EARLIEST_PENDING: &str = "dai earliest pending";
/// The record of each classification pack version, by pack version; see
/// `crate::classification`.
pub(crate) const DAI_CLASSIFICATION_PACKS: &str = "dai classification packs";
/// The original archive and the parsed pack of each classification pack
/// version that is not discarded, by pack version.
pub(crate) const DAI_CLASSIFICATION_PACK_ARCHIVES: &str = "dai classification pack archives";
/// The observations of each slot.
pub(super) const DAI_OBSERVATIONS: &str = "dai observations";
/// The observations folded out of their slots.
pub(super) const DAI_OBSERVATION_SUMMARIES: &str = "dai observation summaries";
/// The observations not yet applied.
pub(super) const DAI_PENDING: &str = "dai pending";
/// When each address of each site of each customer was active.
pub(super) const DAI_IP_ACTIVITY: &str = "dai ip activity";
/// When each sensor last recorded something that an address of a site of a customer
/// sent itself.
pub(super) const DAI_IP_SENT: &str = "dai ip sent";
/// The times in which each sensor recorded nothing, or in which nobody read what it
/// recorded.
pub(super) const DAI_RECORD_GAPS: &str = "dai record gaps";
// The unregistered range tables of device identification (DAI), one column
// family each; see `dai`.
/// The counts of the address blocks or advertised prefixes of each range day of
/// each customer's sensors.
pub(super) const DAI_RANGE_BLOCKS: &str = "dai range blocks";
/// The DHCP subnets each customer's sensors saw on each date.
pub(super) const DAI_RANGE_SUBNETS: &str = "dai range subnets";
/// The lease, version, recollect mark and late subnets, by customer, of each
/// range day.
pub(super) const DAI_RANGE_DAYS: &str = "dai range days";
/// The candidate ranges each customer ignores.
pub(super) const DAI_RANGE_IGNORES: &str = "dai range ignores";
// The device tables of device identification (DAI), one column family each;
// see `dai`.
/// The resolver point of each sensor.
pub(super) const DAI_RESOLVER_POINTS: &str = "dai resolver points";
/// The devices of each customer.
pub(super) const DAI_DEVICES: &str = "dai devices";
/// The device holding each strong identifier of each customer.
pub(super) const DAI_DEVICE_IDENTIFIERS: &str = "dai device identifiers";
/// The current device of each device id merged away.
pub(super) const DAI_DEVICE_ALIASES: &str = "dai device aliases";
/// The bindings of each site and IP address of each customer.
pub(super) const DAI_BINDINGS: &str = "dai bindings";
/// The bindings of each device: the reverse index of `dai bindings`.
pub(super) const DAI_DEVICE_BINDINGS: &str = "dai device bindings";
/// The observations applied at each site and IP address of each customer.
pub(super) const DAI_EVIDENCE: &str = "dai evidence";
/// The order key of the latest binding evidence applied at each site and IP
/// address of each customer.
pub(super) const DAI_IP_STATE: &str = "dai ip state";
/// The device fixed at each site and IP address of each customer.
pub(super) const DAI_FIXED_IPS: &str = "dai fixed ips";
/// Until when a site and IP address of each customer was fixed for each device it is
/// no longer fixed for.
pub(super) const DAI_FIXED_IP_ENDS: &str = "dai fixed ip ends";
/// The devices that claimed each strong identifier held by another one.
pub(super) const DAI_CONFLICTS: &str = "dai conflicts";
/// The services of each device.
pub(super) const DAI_SERVICES: &str = "dai services";
/// DHCP fingerprint bodies keyed by customer and MAC.
pub(super) const DAI_DHCP_FINGERPRINTS: &str = "dai dhcp fingerprints";
/// Observed attribute bodies attached to each device.
pub(super) const DAI_DEVICE_ATTRIBUTES: &str = "dai device attributes";
/// The type, OS and vendor of each device, set by an operator, reported by an
/// endpoint or inferred with a classification pack.
pub(super) const DAI_DEVICE_CLASSIFICATION: &str = "dai device classification";
/// How far bringing the devices to the applied classification pack has come:
/// a single row.
pub(crate) const DAI_CLASSIFICATION_RECOMPUTE: &str = "dai classification recompute";
/// The IP addresses each (customer, site, MAC, VLAN) was last seen with in
/// O20 (ARP), for its exclusion.
pub(super) const DAI_ARP_MACS: &str = "dai arp macs";
/// The O20 (ARP) and O37 (neighbor discovery) switch candidate of each (customer, site, IP).
pub(super) const DAI_ARP_IPS: &str = "dai arp ips";
/// The number of devices O20 (ARP) and O37 (neighbor discovery) created per
/// (customer, site, UTC hour).
pub(super) const DAI_ARP_CREATIONS: &str = "dai arp creations";
/// The `IPv6` addresses each (customer, site, MAC, VLAN) was last seen with in
/// O37 (neighbor discovery), for its exclusion.
pub(super) const DAI_NDP_MACS: &str = "dai ndp macs";
/// When O37 (neighbor discovery) excluded a MAC, by (customer, site, MAC, slot
/// start).
pub(super) const DAI_NDP_EXCLUSIONS: &str = "dai ndp exclusions";
/// The derived canonical products of each device.
pub(super) const DAI_UNKNOWN_FINGERPRINTS: &str = "dai unknown fingerprints";
pub(super) const DAI_UNKNOWN_FINGERPRINT_DEVICES: &str = "dai unknown fingerprint devices";
pub(super) const DAI_FINGERPRINT_LABELS: &str = "dai fingerprint labels";
pub(super) const DAI_SOFTWARE_PRODUCTS: &str = "dai software products";
/// The software strings of each device.
pub(super) const DAI_SOFTWARE_STRINGS: &str = "dai software strings";
/// The change history of each device.
pub(super) const DAI_DEVICE_CHANGES: &str = "dai device changes";
/// The changes across each customer; see `dai::change_feed`.
pub(super) const DAI_CHANGE_FEED: &str = "dai change feed";
/// The last sequence number of each customer's change feed.
pub(super) const DAI_CHANGE_FEED_HEADS: &str = "dai change feed heads";
/// The coverage counts of each site per UTC date; see `dai::coverage`.
pub(super) const DAI_COVERAGE_DAILY: &str = "dai coverage daily";
/// The coverage alert of each site; see `dai::coverage`.
pub(super) const DAI_COVERAGE_STATE: &str = "dai coverage state";
/// The check settings of each customer, keyed by customer.
pub(super) const DAI_CHECK_SETTINGS: &str = "dai check settings";
/// The devices that match a check, keyed by (customer, check, device).
pub(super) const DAI_CHECK_MATCHES: &str = "dai check matches";
/// What the last evaluation of a check found and its unfinished baselines,
/// keyed by (customer, check).
pub(super) const DAI_CHECK_STATE: &str = "dai check state";
/// The members of privileged groups that match a check, keyed by (customer, check,
/// domain SID, group SID, member SID); see `dai::check::account_match`.
pub(super) const DAI_CHECK_ACCOUNT_MATCHES: &str = "dai check account matches";
/// The detections of newly opened ports, keyed by (customer, endpoint, IP protocol
/// number, port, time); see `dai::port_alert`.
pub(super) const DAI_HOST_PORT_ALERTS: &str = "dai host port alerts";
/// The accounts of each customer; see `dai::account`.
pub(super) const DAI_ACCOUNTS: &str = "dai accounts";
/// The account of each canonical account name, and of each endpoint and name for
/// a local account.
pub(super) const DAI_ACCOUNT_NAMES: &str = "dai account names";
/// The non-machine domain accounts of each account name part.
pub(super) const DAI_ACCOUNT_BARE_NAMES: &str = "dai account bare names";
/// The authenticated logons of non-machine accounts at each address.
pub(super) const DAI_ACCOUNT_EVIDENCE: &str = "dai account evidence";
/// The first and last time each account used each device.
pub(super) const DAI_ACCOUNT_DEVICES: &str = "dai account devices";
/// The account of each SID; see `dai::account_sid`.
pub(super) const DAI_ACCOUNT_SIDS: &str = "dai account sids";
/// The change history of each account; see `dai::account_change`.
pub(super) const DAI_ACCOUNT_CHANGES: &str = "dai account changes";
/// The members of the privileged groups of each directory domain, keyed by customer,
/// domain SID, group SID and member SID; see `dai::privileged_member`.
pub(super) const DAI_PRIVILEGED_MEMBERS: &str = "dai privileged members";
/// The time of the first recent group table of each directory domain, keyed by
/// customer and domain SID.
pub(super) const DAI_PRIVILEGED_BASELINES: &str = "dai privileged baselines";
/// The logon counts of each account.
pub(super) const DAI_LOGONS: &str = "dai logons";
/// The logon sessions of each endpoint; see `dai::logon_session`.
pub(super) const DAI_LOGON_SESSIONS: &str = "dai logon sessions";
/// The logon sessions of each account.
pub(super) const DAI_ACCOUNT_SESSIONS: &str = "dai account sessions";
/// The authenticated NTLM and Kerberos logons of each address awaiting a
/// partner, for learning which `NetBIOS` domain names which realm.
pub(super) const DAI_NETBIOS_PENDING: &str = "dai netbios pending";
/// The operator's realm and the learned realms of each `NetBIOS` domain.
pub(super) const DAI_NETBIOS_REALMS: &str = "dai netbios realms";
/// The current account of each account id merged away.
pub(super) const DAI_ACCOUNT_ALIASES: &str = "dai account aliases";
/// Active query enablement and excluded ranges, keyed by customer.
pub(super) const DAI_ACTIVE_QUERY_SETTINGS: &str = "dai active query settings";
/// Active query ranges, DNS servers and rates, keyed by customer and site.
pub(super) const DAI_ACTIVE_QUERY_SITES: &str = "dai active query sites";
/// The global revision serializing active query range writes.
pub(super) const DAI_ACTIVE_QUERY_RANGE_GUARD: &str = "dai active query range guard";
/// The latest active query round of each customer, site and IP.
pub(super) const DAI_ACTIVE_QUERY_IPS: &str = "dai active query ips";
/// Active answer intervals, keyed by customer, site, IP, kind and first seen.
pub(super) const DAI_ACTIVE_ANSWERS: &str = "dai active answers";
/// Active query counts, keyed by customer, site, UTC date and kind.
pub(super) const DAI_ACTIVE_QUERY_DAILY: &str = "dai active query daily";
/// The observations of the records endpoints produce, keyed by customer, state
/// and, in the order the state is read in, kind, slot start, endpoint, body
/// hash and send id.
pub(super) const DAI_HOST_OBSERVATIONS: &str = "dai host observations";
/// The extractor of host evidence and its last status, keyed by customer.
pub(super) const DAI_HOST_STATUS: &str = "dai host status";
/// The time ranges whose host records may be missing, keyed by customer and
/// start.
pub(super) const DAI_HOST_GAPS: &str = "dai host gaps";
/// The latest state of each table the endpoints report of themselves, keyed by
/// customer, section (all but the rows, or the rows), endpoint and table.
pub(super) const DAI_HOST_STATE: &str = "dai host state";
/// The snapshots of host state tables of which parts are missing, keyed by
/// customer, endpoint, table and the time the snapshot was taken.
pub(super) const DAI_HOST_SNAPSHOTS: &str = "dai host snapshots";
/// The held parts of those snapshots, keyed as they are and by part number.
pub(super) const DAI_HOST_SNAPSHOT_PARTS: &str = "dai host snapshot parts";
/// The network-to-site table with its revision, keyed by customer.
pub(super) const DAI_NETWORK_SITES: &str = "dai network sites";
/// When the site of an address an endpoint reported was last unknown, keyed by
/// customer, source and address.
pub(super) const DAI_UNKNOWN_SITE_ADDRESSES: &str = "dai unknown site addresses";
/// The latest status report of each endpoint, keyed by customer and endpoint;
/// see `dai::endpoint`.
pub(super) const DAI_ENDPOINT_REPORTS: &str = "dai endpoint reports";
/// The last time of each period in which an endpoint reported an IP address,
/// keyed by customer, endpoint, IP and first seen.
pub(super) const DAI_ENDPOINT_ADDRESSES: &str = "dai endpoint addresses";
/// What device identification knows of each endpoint, keyed by customer and
/// endpoint.
pub(super) const DAI_ENDPOINTS: &str = "dai endpoints";
/// The endpoints that have each hardware identifier now, keyed by customer,
/// identifier and endpoint.
pub(super) const DAI_ENDPOINT_HARDWARE: &str = "dai endpoint hardware";
/// The first and last time an endpoint reported a MAC address, keyed by
/// customer, MAC and endpoint; see `dai::host_mac`.
pub(super) const DAI_HOST_MACS: &str = "dai host macs";
/// The binding evidence that does not come from sensors, keyed by customer,
/// site, IP, first time, kind and identifier hash; see `dai::host_evidence`.
pub(super) const DAI_HOST_EVIDENCE: &str = "dai host evidence";
/// The DNS name of each directory domain, keyed by customer and domain SID; see
/// `dai::domain_controller`.
pub(super) const DAI_DOMAINS: &str = "dai domains";
/// The unregistered addresses endpoints report, keyed by customer, UTC date,
/// evidence and range; see `dai::host_range`.
pub(super) const DAI_HOST_RANGES: &str = "dai host ranges";
/// The endpoint each `DHCPv6` client id (DUID) was linked to, keyed by customer
/// and DUID; see `dai::duid_link`.
pub(super) const DAI_DUID_DEVICES: &str = "dai duid devices";
/// The devices the leases of each `DHCPv6` client id (DUID) were given to or used by,
/// keyed by customer, DUID, device, reason, MAC and lease; see `dai::duid_sighting`.
pub(super) const DAI_DUID_SIGHTINGS: &str = "dai duid sightings";
/// A sign that a `DHCPv6` Reply without a device arrived late, keyed by customer
/// and address; see `dai::duid_link`.
pub(super) const DAI_LATE_DHCPV6_REPLIES: &str = "dai late dhcpv6 replies";
/// The pairs of devices to be merged without an operator, keyed by customer
/// and the two device ids, the smaller first; see `dai::auto_merge`.
pub(super) const DAI_MERGE_QUEUE: &str = "dai merge queue";
/// The pairs of devices never to be merged without an operator, keyed like the
/// queue.
pub(super) const DAI_MERGE_BLOCKS: &str = "dai merge blocks";

/// The arrival-order index of the detection events: one empty row per
/// stored record, keyed by its arrival time and its key; see
/// `event::arrival`.
pub(crate) const DETECTION_EVENT_ARRIVAL: &str = "detection event arrival";
/// The detection scenario list of each customer.
pub(crate) const DETECTION_SCENARIOS: &str = "detection scenarios";
pub(super) const DETECTOR_ID_MARKS: &str = "detector id marks";
/// The last exclusion report of each Semi-supervised Engine instance, with
/// the customer its counts were made for.
pub(super) const ENGINE_EXCLUSION_REPORTS: &str = "engine exclusion reports";
pub(super) const ENGINE_INSTANCES: &str = "engine instances";
/// An empty column family that exists only so that `check_backup_format` can
/// tell a 0.63 backup from an older one.
///
/// The 0.63 format is deployed by a fresh install only, and an online restore
/// recognizes a backup's format by its column families alone. Without this
/// family the current set would equal that of format 0.60, so every backup
/// taken before 0.63 lacks it and is refused. Nothing reads or writes rows in
/// it.
pub(super) const FORMAT_0_63: &str = "format 0.63";
/// The periods of each host that later calculations leave out.
pub(super) const EXCLUDED_PERIODS: &str = "excluded periods";
/// The components that have run on each host.
pub(super) const HOST_COMPONENTS: &str = "host components";
/// The hosts that were seen but are not registered as a node.
pub(super) const UNREGISTERED_HOSTS: &str = "unregistered hosts";
/// The watched channels of each customer.
pub(super) const WATCHED_CHANNELS: &str = "watched channels";
pub(super) const INSTANCE_ALLOCATIONS: &str = "instance allocations";
pub(super) const MODELS: &str = "models";
pub(super) const MODEL_INDICATORS: &str = "model indicators";
pub(crate) const META: &str = "meta";
// The metrics of sensors, hosts and Data Stores, one table in five column
// families; see `metrics`.
/// The one-hour rows of each source.
pub(super) const METRIC_HOURS: &str = "metric hours";
/// Which one-minute row of each source was stored last.
pub(super) const METRIC_LAST_STORED: &str = "metric last stored";
/// The hours whose one-hour row is to be computed.
pub(super) const METRIC_MARKED_HOURS: &str = "metric marked hours";
/// The messages of the sensors that have a one-minute row, which tell repeats.
pub(super) const METRIC_MESSAGES: &str = "metric messages";
/// The one-minute rows of each source.
pub(super) const METRIC_MINUTES: &str = "metric minutes";
pub(super) const TRAINING_FILTER_REPORTS: &str = "training filter reports";
pub(super) const MODEL_RUNS: &str = "model runs";
pub(super) const NETWORK_LISTS: &str = "network lists";
pub(super) const SYSTEM_LOG_COLLECTORS: &str = "system log collectors";
pub(super) const NETWORKS: &str = "networks";
pub(super) const NODES: &str = "nodes";
pub(super) const OPERATION_ATTEMPTS: &str = "operation attempts";
/// The column family holding the `operation_attempt` latest pointer.
pub(super) const OPERATION_ATTEMPT_LATEST: &str = "operation attempt latest";
pub(super) const OUTLIERS: &str = "outliers";
/// The packets each customer's sensors must not delete: one row per hold.
pub(super) const PACKET_HOLDS: &str = "packet_holds";
// The three column families of the port allocation table. They are one table
// and are registered together — a primary without an index would let a row be
// written that neither of its readers can find.
pub(super) const PORT_ALLOCATIONS: &str = "port allocations";
pub(super) const PORT_ALLOCATIONS_BY_ATTEMPT: &str = "port allocations by attempt";
pub(super) const PORT_ALLOCATIONS_BY_INSTANCE: &str = "port allocations by instance";
// The previous training result of each model: one mirror of each per-model
// column family a replace moves rows out of, with the same row layout.
pub(super) const PREVIOUS_BATCH_INFO: &str = "previous batch_info";
pub(super) const PREVIOUS_CLUSTER: &str = "previous cluster";
pub(super) const PREVIOUS_COLUMN_STATS: &str = "previous column stats";
pub(super) const PREVIOUS_CSV_COLUMN_EXTRAS: &str = "previous csv column extras";
pub(super) const PREVIOUS_OUTLIERS: &str = "previous outliers";
pub(super) const PREVIOUS_SCORES: &str = "previous scores";
pub(super) const PREVIOUS_TIME_SERIES: &str = "previous time series";
pub(super) const QUALIFIERS: &str = "qualifiers";
pub(super) const EXTERNAL_SERVICES: &str = "external services";
pub(super) const SCORES: &str = "scores";
/// The history of the customer of each sensor name.
pub(super) const SENSOR_CUSTOMERS: &str = "sensor_customers";
// The observation tables of Clumit Endpoint (`senta`) agents, one column
// family each; see `senta_endpoint`.
/// The active list `REview` applied: a single row.
pub(super) const SENTA_ACTIVE_LIST: &str = "senta active list";
/// The last document result of each endpoint and document.
pub(super) const SENTA_DOCUMENT_RESULTS: &str = "senta document results";
/// The `DuplicateKey` events of each endpoint.
pub(super) const SENTA_ENDPOINT_EVENTS: &str = "senta endpoint events";
/// The IP address periods observed for each customer and endpoint.
pub(super) const SENTA_ENDPOINT_IP_HISTORY: &str = "senta endpoint ip history";
/// The state of the endpoint entry of each Giganto node.
pub(super) const SENTA_GIGANTO_ENTRIES: &str = "senta giganto entries";
/// When each Giganto node last received data from each endpoint.
pub(super) const SENTA_GIGANTO_LAST_RECEIVED: &str = "senta giganto last received";
/// The loss records fetched from Giganto nodes.
pub(super) const SENTA_GIGANTO_LOSSES: &str = "senta giganto losses";
/// The last status report of each endpoint.
pub(super) const SENTA_STATUS_REPORTS: &str = "senta status reports";
/// The unenroll request of each endpoint.
pub(super) const SENTA_UNENROLL_REQUESTS: &str = "senta unenroll requests";
// The trust-state, document, enrollment and command tables of Clumit
// Endpoint (`senta`) agents, one column family each; see
// `senta_endpoint::trust`.
pub(super) const SENTA_ENDPOINT_ADDRESS_ROOTS: &str = "senta endpoint address roots";
pub(super) const SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS: &str =
    "senta endpoint shell close statements";
pub(super) const SENTA_ENDPOINT_COMMANDS: &str = "senta endpoint commands";
pub(super) const SENTA_ENDPOINT_CURRENT_DOCUMENTS: &str = "senta endpoint current documents";
pub(super) const SENTA_ENDPOINT_CUSTOMERS: &str = "senta endpoint customers";
pub(super) const SENTA_ENDPOINT_ENROLLMENT_ATTEMPTS: &str = "senta endpoint enrollment attempts";
pub(super) const SENTA_ENDPOINT_INSTALLS: &str = "senta endpoint installs";
pub(super) const SENTA_ENDPOINT_KEYSET_DOCUMENTS: &str = "senta endpoint keyset documents";
pub(super) const SENTA_ENDPOINT_RECOVERY_KEY_DOCUMENTS: &str =
    "senta endpoint recovery key documents";
pub(super) const SENTA_ENDPOINTS: &str = "senta endpoints";
/// The state of each signature rule source: its enabled flag, applied,
/// kept and staged versions and last reconversion; see `crate::signature`.
pub(crate) const SIGNATURE_SOURCES: &str = "signature sources";
/// The optional endpoint conversion result of each Sigma source version.
pub(crate) const SIGNATURE_ENDPOINT_RESULTS: &str = "signature endpoint results";
/// The installation-wide revision of the endpoint view.
pub(crate) const ENDPOINT_TARGET_REVISION: &str = "endpoint target revision";
/// Customer endpoint pack metadata, keyed by customer and SHA-256.
pub(crate) const ENDPOINT_PACKS: &str = "endpoint packs";
/// Opaque endpoint pack bytes, keyed by customer and SHA-256.
pub(crate) const ENDPOINT_PACK_BYTES: &str = "endpoint pack bytes";
/// Latest signed-pack markers, keyed by customer and target text.
pub(crate) const ENDPOINT_PACK_MARKERS: &str = "endpoint pack markers";
/// The common scan guard for endpoint pack and marker transactions.
pub(crate) const ENDPOINT_PACK_GUARD: &str = "endpoint pack guard";
/// The record of each signature source version, by version id.
pub(crate) const SIGNATURE_SOURCE_VERSIONS: &str = "signature source versions";
/// The original archive of each signature source version, by version id.
pub(crate) const SIGNATURE_SOURCE_ARCHIVES: &str = "signature source archives";
/// The serialized rule set of each signature source version, by version id.
pub(crate) const SIGNATURE_RULE_SETS: &str = "signature rule sets";
/// The conversion attempts begun for each signature source version and whether
/// it was given up, by version id; no row means neither.
pub(crate) const SIGNATURE_CONVERSION_ATTEMPTS: &str = "signature conversion attempts";
/// The signature rules an operator turned off, by source and rule id.
pub(crate) const SIGNATURE_RULE_OVERRIDES: &str = "signature rule overrides";
/// The revision of the signature rule sets pushed to engines.
pub(crate) const SIGNATURE_PUSH_REVISION: &str = "signature push revision";
/// The digest of the rule outlines now in use.
pub(crate) const RULE_OUTLINES_DIGEST: &str = "rule outlines digest";
/// The last scenario status report of each Semi-supervised Engine instance,
/// with the customer it belongs to, keyed as the instance's agent row.
pub(crate) const SCENARIO_STATUS: &str = "scenario status";
/// The last signature status report of each Semi-supervised Engine
/// instance, keyed as the instance's agent row.
pub(crate) const SIGNATURE_STATUS: &str = "signature status";
/// The daily sums of the truncated signature detection counts of each
/// customer.
pub(crate) const SIGNATURE_TRUNCATION_SUMS: &str = "signature truncation sums";
/// The record of each indicator list, by list id; see
/// `crate::indicator_list`.
pub(crate) const INDICATOR_LISTS: &str = "indicator lists";
/// The highest recorded manual revision of each indicator list, by list id.
pub(crate) const INDICATOR_LIST_MANUAL_REVISIONS: &str = "indicator list manual revisions";
/// The parsing definitions of each indicator list, by list id and
/// definition revision.
pub(crate) const INDICATOR_LIST_DEFINITIONS: &str = "indicator list definitions";
/// The record of each indicator list version, by version id.
pub(crate) const INDICATOR_LIST_VERSIONS: &str = "indicator list versions";
/// The original bytes of each indicator list version, by version id.
pub(crate) const INDICATOR_LIST_ARCHIVES: &str = "indicator list archives";
/// The serialized indicator bundle of each indicator list version, by
/// version id.
pub(crate) const INDICATOR_LIST_SETS: &str = "indicator list sets";
/// The revision of the indicator lists pushed to engines.
pub(crate) const INDICATOR_PUSH_REVISION: &str = "indicator push revision";
pub(super) const STATUSES: &str = "statuses";
pub(super) const TEMPLATES: &str = "templates";
pub(super) const LABEL_DB: &str = "label database";
pub(super) const TIME_SERIES: &str = "time series";
pub(super) const TIME_SERIES_GENERATION_POLICY: &str = "time series generation policy";
pub(super) const TOR_EXIT_NODES: &str = "Tor exit nodes";
pub(super) const TRAFFIC_FILTER_RULES: &str = "traffic filter rules";
pub(super) const TRAINING_DEFINITIONS: &str = "training definitions";
pub(super) const TRUSTED_DNS_SERVERS: &str = "trusted DNS servers";
pub(super) const TRUSTED_USER_AGENTS: &str = "trusted user agents";

pub(crate) const DAI_RADIUS_SESSIONS: &str = "dai radius sessions";
pub(crate) const DAI_ACCOUNT_BINDINGS: &str = "dai account bindings";
pub(crate) const DAI_DEVICE_ACCOUNTS: &str = "dai device accounts";

pub(crate) const MODEL_SAMPLES: &str = "model samples";

pub(crate) const MAP_NAMES: [&str; 232] = [
    MODEL_SAMPLES,
    DAI_RADIUS_SESSIONS,
    DAI_ACCOUNT_BINDINGS,
    DAI_DEVICE_ACCOUNTS,
    AGENTS,
    BATCH_INFO,
    CATEGORY,
    CHANNELS,
    CLUSTER,
    COLUMN_STATS,
    CONFIGS,
    CONFIG_REVISIONS,
    CONFIG_REVISION_HISTORY,
    CORE_COMPONENTS,
    CSV_COLUMN_EXTRAS,
    CUSTOMER_DELETION_JOBS,
    CUSTOMER_NETWORKS,
    CUSTOMER_NETWORK_CHANGES,
    DETECTOR_ID_MARKS,
    ENGINE_INSTANCES,
    INSTANCE_ALLOCATIONS,
    MODELS,
    MODEL_INDICATORS,
    META,
    MODEL_RUNS,
    TRAINING_FILTER_REPORTS,
    NETWORK_LISTS,
    NETWORKS,
    NODES,
    OPERATION_ATTEMPTS,
    OPERATION_ATTEMPT_LATEST,
    OUTLIERS,
    PACKET_HOLDS,
    PORT_ALLOCATIONS,
    PORT_ALLOCATIONS_BY_ATTEMPT,
    PORT_ALLOCATIONS_BY_INSTANCE,
    PREVIOUS_BATCH_INFO,
    PREVIOUS_CLUSTER,
    PREVIOUS_COLUMN_STATS,
    PREVIOUS_CSV_COLUMN_EXTRAS,
    PREVIOUS_OUTLIERS,
    PREVIOUS_SCORES,
    PREVIOUS_TIME_SERIES,
    QUALIFIERS,
    EXTERNAL_SERVICES,
    FORMAT_0_63,
    SCORES,
    SENSOR_CUSTOMERS,
    SENTA_ACTIVE_LIST,
    SENTA_DOCUMENT_RESULTS,
    SENTA_ENDPOINT_EVENTS,
    SENTA_ENDPOINT_IP_HISTORY,
    SENTA_GIGANTO_ENTRIES,
    SENTA_GIGANTO_LAST_RECEIVED,
    SENTA_GIGANTO_LOSSES,
    SENTA_STATUS_REPORTS,
    SENTA_UNENROLL_REQUESTS,
    STATUSES,
    SYSTEM_LOG_COLLECTORS,
    TEMPLATES,
    LABEL_DB,
    TIME_SERIES,
    TIME_SERIES_GENERATION_POLICY,
    TOR_EXIT_NODES,
    TRAFFIC_FILTER_RULES,
    TRAINING_DEFINITIONS,
    TRUSTED_DNS_SERVERS,
    SENTA_ENDPOINT_ADDRESS_ROOTS,
    SENTA_ENDPOINT_COMMANDS,
    SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
    SENTA_ENDPOINT_CURRENT_DOCUMENTS,
    SENTA_ENDPOINT_CUSTOMERS,
    SENTA_ENDPOINT_ENROLLMENT_ATTEMPTS,
    SENTA_ENDPOINT_INSTALLS,
    SENTA_ENDPOINT_KEYSET_DOCUMENTS,
    SENTA_ENDPOINT_RECOVERY_KEY_DOCUMENTS,
    SENTA_ENDPOINTS,
    DAI_CUSTOMER_SETTINGS,
    DAI_RELAY_SITES,
    DAI_SHARED_IPS,
    DAI_IP_OS_FAMILIES,
    DAI_SHARED_IP_CANDIDATES,
    DAI_DUPLICATE_CANDIDATES,
    DAI_SHARED_IP_HISTORY,
    DAI_SENSOR_SITE_HISTORY,
    DAI_SENSOR_STATE,
    DAI_SITE_POLICY_GUARD,
    DAI_CUSTOMER_SITES,
    DAI_META,
    DAI_CURSORS,
    DAI_SLOT_SENDS,
    DAI_SEND_PARTS,
    DAI_SENSOR_GAPS,
    DAI_SENSOR_DEPARTURES,
    DAI_CUT_SLOTS,
    DAI_CUT_SLOT_NOTICES,
    DAI_SENSOR_KIND_RECEIPTS,
    DAI_COUNTERS,
    DAI_EARLIEST_PENDING,
    DAI_OBSERVATIONS,
    DAI_OBSERVATION_SUMMARIES,
    DAI_PENDING,
    DAI_IP_ACTIVITY,
    DAI_IP_SENT,
    DAI_RECORD_GAPS,
    DAI_RANGE_BLOCKS,
    DAI_RANGE_SUBNETS,
    DAI_RANGE_DAYS,
    DAI_RANGE_IGNORES,
    DAI_RESOLVER_POINTS,
    DAI_DEVICES,
    DAI_DEVICE_IDENTIFIERS,
    DAI_DEVICE_ALIASES,
    DAI_BINDINGS,
    DAI_DEVICE_BINDINGS,
    DAI_EVIDENCE,
    DAI_IP_STATE,
    DAI_FIXED_IPS,
    DAI_FIXED_IP_ENDS,
    DAI_CONFLICTS,
    DAI_SERVICES,
    DAI_SOFTWARE_STRINGS,
    DAI_SOFTWARE_PRODUCTS,
    DAI_UNKNOWN_FINGERPRINTS,
    DAI_UNKNOWN_FINGERPRINT_DEVICES,
    DAI_FINGERPRINT_LABELS,
    DAI_DHCP_FINGERPRINTS,
    DAI_DEVICE_ATTRIBUTES,
    DAI_DEVICE_CLASSIFICATION,
    DAI_DEVICE_CHANGES,
    DAI_CHANGE_FEED,
    DAI_CHANGE_FEED_HEADS,
    DAI_COVERAGE_DAILY,
    DAI_COVERAGE_STATE,
    DAI_CHECK_SETTINGS,
    DAI_CHECK_MATCHES,
    DAI_CHECK_STATE,
    DAI_CHECK_ACCOUNT_MATCHES,
    DAI_HOST_PORT_ALERTS,
    DAI_ACCOUNTS,
    DAI_ACCOUNT_NAMES,
    DAI_ACCOUNT_BARE_NAMES,
    DAI_ACCOUNT_EVIDENCE,
    DAI_ACCOUNT_DEVICES,
    DAI_LOGONS,
    DAI_LOGON_SESSIONS,
    DAI_ACCOUNT_SESSIONS,
    DAI_NETBIOS_PENDING,
    DAI_NETBIOS_REALMS,
    DAI_ACCOUNT_ALIASES,
    DAI_ARP_MACS,
    DAI_ARP_IPS,
    DAI_ARP_CREATIONS,
    DAI_NDP_MACS,
    DAI_NDP_EXCLUSIONS,
    ENGINE_EXCLUSION_REPORTS,
    DETECTION_EVENT_ARRIVAL,
    TRUSTED_USER_AGENTS,
    SIGNATURE_SOURCES,
    SIGNATURE_SOURCE_VERSIONS,
    SIGNATURE_SOURCE_ARCHIVES,
    SIGNATURE_RULE_SETS,
    SIGNATURE_ENDPOINT_RESULTS,
    ENDPOINT_TARGET_REVISION,
    ENDPOINT_PACKS,
    ENDPOINT_PACK_BYTES,
    ENDPOINT_PACK_MARKERS,
    ENDPOINT_PACK_GUARD,
    SIGNATURE_RULE_OVERRIDES,
    SIGNATURE_PUSH_REVISION,
    RULE_OUTLINES_DIGEST,
    SIGNATURE_STATUS,
    SIGNATURE_TRUNCATION_SUMS,
    DAI_ACTIVE_QUERY_SETTINGS,
    DAI_ACTIVE_QUERY_SITES,
    DAI_ACTIVE_QUERY_RANGE_GUARD,
    DAI_ACTIVE_QUERY_IPS,
    DAI_ACTIVE_ANSWERS,
    DAI_ACTIVE_QUERY_DAILY,
    INDICATOR_LISTS,
    INDICATOR_LIST_MANUAL_REVISIONS,
    INDICATOR_LIST_DEFINITIONS,
    INDICATOR_LIST_VERSIONS,
    INDICATOR_LIST_ARCHIVES,
    INDICATOR_LIST_SETS,
    INDICATOR_PUSH_REVISION,
    DAI_CLASSIFICATION_PACKS,
    DAI_CLASSIFICATION_PACK_ARCHIVES,
    DAI_CLASSIFICATION_RECOMPUTE,
    DAI_HOST_OBSERVATIONS,
    DAI_HOST_STATUS,
    DAI_HOST_GAPS,
    DAI_HOST_STATE,
    DAI_HOST_SNAPSHOTS,
    DAI_HOST_SNAPSHOT_PARTS,
    DAI_NETWORK_SITES,
    DAI_UNKNOWN_SITE_ADDRESSES,
    DAI_ENDPOINT_REPORTS,
    DAI_ENDPOINT_ADDRESSES,
    DAI_ENDPOINTS,
    DAI_ENDPOINT_HARDWARE,
    DAI_HOST_MACS,
    DAI_MERGE_QUEUE,
    DAI_MERGE_BLOCKS,
    DAI_HOST_EVIDENCE,
    DAI_ACCOUNT_SIDS,
    DAI_DOMAINS,
    DAI_HOST_RANGES,
    DAI_ACCOUNT_CHANGES,
    DAI_PRIVILEGED_MEMBERS,
    DAI_PRIVILEGED_BASELINES,
    DAI_DUID_DEVICES,
    DAI_DUID_SIGHTINGS,
    DAI_LATE_DHCPV6_REPLIES,
    DETECTION_SCENARIOS,
    SCENARIO_STATUS,
    METRIC_HOURS,
    METRIC_LAST_STORED,
    METRIC_MARKED_HOURS,
    METRIC_MESSAGES,
    METRIC_MINUTES,
    SIGNATURE_CONVERSION_ATTEMPTS,
    ALERTS,
    ALERT_EVENTS,
    ALERT_INDEXES,
    ALERT_PAUSES,
    ALERT_SETTING_REVISIONS,
    ALERT_THRESHOLDS,
    EXCLUDED_PERIODS,
    HOST_COMPONENTS,
    UNREGISTERED_HOSTS,
    WATCHED_CHANNELS,
];

/// Whether [`crate::backup::export_endpoint_tables`] exports a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndpointTableExport {
    Exported,
    /// Not exported, for this reason.
    Omitted(&'static str),
}

/// The declaration of every table about endpoints: each column family of
/// [`MAP_NAMES`] whose name contains `senta` or `endpoint`.
///
/// A backup made every few minutes takes the exported tables only, and those
/// not exported are as old as the last copy of the whole store when it is
/// restored. A table belongs in the export if `REview` admits endpoints by it
/// or chooses with it the documents it sends them. A test fails for a table
/// that is not declared here.
pub(crate) const ENDPOINT_TABLES: [(&str, EndpointTableExport); 29] = {
    use EndpointTableExport::{Exported, Omitted};

    const COMMANDS: &str = "a restored old command could run again";
    const OBSERVED: &str = "it holds observations, by which no endpoint is admitted";
    const DAI: &str = "device identification derives it from what endpoints report";
    const PACKS: &str =
        "it belongs to the endpoint packs, which are built from the signature sources";
    const SIGNATURES: &str = "it follows from the signature sources, which are not exported";
    [
        (SENTA_ENDPOINT_INSTALLS, Exported),
        (SENTA_ENDPOINT_CUSTOMERS, Exported),
        (SENTA_ENDPOINT_KEYSET_DOCUMENTS, Exported),
        (SENTA_ENDPOINT_RECOVERY_KEY_DOCUMENTS, Exported),
        (SENTA_ENDPOINT_ADDRESS_ROOTS, Exported),
        (SENTA_ENDPOINT_ENROLLMENT_ATTEMPTS, Exported),
        (SENTA_ENDPOINTS, Exported),
        (SENTA_ENDPOINT_CURRENT_DOCUMENTS, Exported),
        (SENTA_ACTIVE_LIST, Exported),
        (SENTA_ENDPOINT_COMMANDS, Omitted(COMMANDS)),
        (
            SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
            Omitted("it holds the ends of remote shells, whose commands are not exported"),
        ),
        (
            SENTA_UNENROLL_REQUESTS,
            Omitted("a restored old request could unenroll an endpoint again"),
        ),
        (SENTA_DOCUMENT_RESULTS, Omitted(OBSERVED)),
        (SENTA_ENDPOINT_EVENTS, Omitted(OBSERVED)),
        (SENTA_ENDPOINT_IP_HISTORY, Omitted(OBSERVED)),
        (SENTA_STATUS_REPORTS, Omitted(OBSERVED)),
        (SENTA_GIGANTO_ENTRIES, Omitted(OBSERVED)),
        (SENTA_GIGANTO_LAST_RECEIVED, Omitted(OBSERVED)),
        (SENTA_GIGANTO_LOSSES, Omitted(OBSERVED)),
        (DAI_ENDPOINT_REPORTS, Omitted(DAI)),
        (DAI_ENDPOINT_ADDRESSES, Omitted(DAI)),
        (DAI_ENDPOINTS, Omitted(DAI)),
        (DAI_ENDPOINT_HARDWARE, Omitted(DAI)),
        (ENDPOINT_PACKS, Omitted(PACKS)),
        (ENDPOINT_PACK_BYTES, Omitted(PACKS)),
        (ENDPOINT_PACK_MARKERS, Omitted(PACKS)),
        (ENDPOINT_PACK_GUARD, Omitted(PACKS)),
        (SIGNATURE_ENDPOINT_RESULTS, Omitted(SIGNATURES)),
        (ENDPOINT_TARGET_REVISION, Omitted(SIGNATURES)),
    ]
};

// Keys for the meta map.
pub(super) const WORKFLOW_TAGS: &[u8] = b"workflow tags";
/// The last allocated model run id, as a big-endian `u32`; absent before the
/// first run.
pub(super) const MODEL_RUN_ID_COUNTER: &[u8] = b"model run id counter";
/// The last assigned channel ID, as a big-endian `u32`; absent before the first
/// channel. IDs are never reused, so the counter is kept apart from the channels
/// it numbers.
pub(super) const CHANNEL_ID_COUNTER: &[u8] = b"channel id counter";
/// The last assigned number of an alert, as a big-endian `u64`; absent before the
/// first alert. Numbers are never assigned again, so the counter is kept apart from
/// the alerts, as is that of the events.
pub(super) const ALERT_NUMBER_COUNTER: &[u8] = b"alert number counter";
/// The last assigned number of an alert event, as a big-endian `u64`; absent before
/// the first event.
pub(super) const ALERT_EVENT_NUMBER_COUNTER: &[u8] = b"alert event number counter";
/// The last arrival time stamped on a detection event, in epoch nanoseconds
/// as a big-endian `i64`; absent before the first event a build with the
/// arrival index stored. It is written with every index row, so arrival
/// times continue from it, never decreasing, after the store is reopened.
pub(crate) const LAST_DETECTION_EVENT_ARRIVAL: &[u8] = b"last detection event arrival";
/// The last allocated signature source version id, as a big-endian `u64`;
/// absent before the first version. Ids are never reused, so the counter is
/// kept apart from the versions it numbers.
pub(crate) const SIGNATURE_VERSION_ID_COUNTER: &[u8] = b"signature version id counter";
/// The last allocated indicator list version id, as a big-endian `u64`;
/// absent before the first version. Ids are never reused, so the counter is
/// kept apart from the versions it numbers.
pub(crate) const INDICATOR_VERSION_ID_COUNTER: &[u8] = b"indicator list version id counter";
/// The record of the last restore and whether confirmation mode is on; absent
/// in a store that was never restored. See `restore_record`.
pub(super) const RESTORE_RECORD: &[u8] = b"restore record";
/// The state of the backups of the installation; absent before the first write of
/// it. See `installation_backup`.
pub(super) const INSTALLATION_BACKUP_STATE: &[u8] = b"installation backup state";

/// The directories of the states databases a [`StateDb`] in this process has
/// open.
///
/// RocksDB recognizes a lock this process holds only under the path string it
/// was taken with, and probing the same database under another spelling of
/// its path releases that lock instead of reporting it. Directories are
/// therefore recorded by file system identity, which every spelling shares,
/// for [`crate::backup::restore_states_offline`] to refuse them. A [`StateDb`]
/// is recorded before it opens its database, so a caller that holds this lock
/// keeps any more from opening one until it lets go.
static OPEN_STATE_DBS: Mutex<Vec<DirId>> = Mutex::new(Vec::new());

/// Locks the record of the states databases open in this process.
pub(crate) fn open_state_dbs() -> MutexGuard<'static, Vec<DirId>> {
    // Nothing panics while holding the lock with the list half-changed.
    OPEN_STATE_DBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The file system identity of a directory, shared by every path to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirId {
    dev: u64,
    ino: u64,
}

impl DirId {
    /// Returns the identity of the directory at `path`, or `None` if `path`
    /// is not a directory.
    pub(crate) fn of_dir(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;
        metadata.is_dir().then(|| Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

/// An entry in [`OPEN_STATE_DBS`], removed again when dropped.
struct OpenStateDb(DirId);

impl Drop for OpenStateDb {
    fn drop(&mut self) {
        let mut open = open_state_dbs();
        if let Some(i) = open.iter().position(|id| *id == self.0) {
            open.swap_remove(i);
        }
    }
}

/// The most that the journals (WAL) of the database take together, in bytes,
/// before RocksDB writes out the tables that hold the oldest of them.
///
/// RocksDB deletes a journal once every table with a change in it has been
/// written to a table file, which by itself happens only when the table has
/// collected 64 MB. Most tables never do, so without a limit of its own the
/// database keeps its journals until RocksDB's default is reached, which grows
/// with the number of tables and is about 116 GB for those of [`MAP_NAMES`].
/// Every backup made without writing the tables out copies the journals, and
/// every start reads them.
///
/// The value costs small table files: when it is reached, the tables that hold
/// the oldest journal are written out, however little they have collected.
/// RocksDB merges such files once a table has four of them. With 512 MB this
/// happens every other day if 100 sensors report their metrics once a minute,
/// and a start still has little to read.
const MAX_TOTAL_WAL_SIZE: u64 = 512 * 1024 * 1024;

/// Returns the limit for the journals, [`MAX_TOTAL_WAL_SIZE`] unless a test of
/// this thread has lowered it.
fn max_total_wal_size() -> u64 {
    #[cfg(test)]
    if let Some(limit) = journal_tests::lowered_limit() {
        return limit;
    }
    MAX_TOTAL_WAL_SIZE
}

#[allow(clippy::module_name_repetitions)]
pub(crate) struct StateDb {
    /// Shared only with the export and backup handles counted below.
    inner: Option<Arc<rocksdb::OptimisticTransactionDB>>,
    detached: Arc<DetachedReads>,
    /// Non-interruptible backup handles, counted separately from exports.
    backup_handles: Arc<DetachedReads>,
    /// Coordination for operations on this backup directory.
    pub(crate) backups: Arc<crate::backup::BackupLocks>,
    /// How often the database was reopened; see [`StateDb::reopens`].
    reopens: u64,
    /// The arrival lock every detection-event view of the database shares.
    arrival: Arc<event::ArrivalState>,
    backup: PathBuf,
    db: PathBuf,
    /// Declared after `inner` so that the database is closed by the time the
    /// entry is removed.
    _open: OpenStateDb,
}

impl StateDb {
    pub fn open(path: &Path, backup: PathBuf) -> Result<Self> {
        let open = Self::record_open(path)?;
        let state = Self::open_db(path).map(|db| Self {
            inner: Some(Arc::new(db)),
            detached: Arc::default(),
            backup_handles: Arc::default(),
            backups: Arc::default(),
            reopens: 0,
            arrival: Arc::default(),
            backup,
            db: path.to_owned(),
            _open: open,
        })?;
        // An offline restore leaves the move of the DAI cursors to the first
        // open of the restored database.
        if dai::is_marked_restored(state.db())? {
            state.dai().after_restore(now_nanos()?)?;
        }
        // The DAI restore generation is drawn here, not by the first call
        // that reads it, so a call promised to write nothing never writes it.
        state.dai().restore_generation()?;
        Ok(state)
    }

    /// Records the database directory at `path` in [`OPEN_STATE_DBS`],
    /// creating it as RocksDB would if it is missing.
    fn record_open(path: &Path) -> Result<OpenStateDb> {
        let mut open = open_state_dbs();
        match std::fs::create_dir(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let id = DirId::of_dir(path)
            .ok_or_else(|| anyhow!("states database {} is not a directory", path.display()))?;
        open.push(id);
        Ok(OpenStateDb(id))
    }

    /// Returns the open database.
    pub(crate) fn db(&self) -> &rocksdb::OptimisticTransactionDB {
        self.inner.as_ref().expect("database must be open")
    }

    /// Returns the database, or `None` if a failed restore left it closed.
    pub(crate) fn open_db_handle(&self) -> Option<&rocksdb::OptimisticTransactionDB> {
        self.inner.as_deref()
    }

    /// Returns a handle to the database for a long read that is to hold no
    /// guard of the store, or `None` if a failed restore left it closed.
    ///
    /// The caller drops the handle before the store itself is dropped.
    pub(crate) fn detach(&self) -> Option<DetachedDb> {
        let db = Arc::clone(self.inner.as_ref()?);
        Some(DetachedDb::new(db, Arc::clone(&self.detached)))
    }

    /// Detaches a backup handle, counted separately from interruptible exports.
    pub(crate) fn detach_backup(&self) -> Option<(DetachedDb, PathBuf)> {
        let db = Arc::clone(self.inner.as_ref()?);
        Some((
            DetachedDb::new(db, Arc::clone(&self.backup_handles)),
            self.backup.clone(),
        ))
    }

    /// Returns the backup-engine directory.
    pub(crate) fn backup_path(&self) -> &Path {
        &self.backup
    }

    /// Returns the directory of the database.
    pub(crate) fn path(&self) -> &Path {
        &self.db
    }

    /// Returns how often the database was reopened since this value was
    /// created. A restore that changes it has put the restored database in
    /// place and opened it, whatever the restore returns; one that does not
    /// was refused or has left the database closed.
    pub(crate) fn reopens(&self) -> u64 {
        self.reopens
    }

    /// Returns the read view of the previous training results.
    #[must_use]
    pub(crate) fn previous_training_results(&self) -> PreviousTrainingResults<'_> {
        PreviousTrainingResults::open(self.db())
            .expect("StateDb::open creates every previous-result column family")
    }

    #[must_use]
    pub(crate) fn agents(&self) -> Table<'_, Agent> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<Agent>::open(inner).expect("{AGENTS} table must be present")
    }

    #[must_use]
    pub(crate) fn external_service(&self) -> Table<'_, ExternalService> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<ExternalService>::open(inner).expect("{EXTERNAL_SERVICES} table must be present")
    }

    #[must_use]
    pub(crate) fn batch_info(&self) -> Table<'_, BatchInfo> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<BatchInfo>::open(inner).expect("{BATCH_INFO} table must be present")
    }

    #[must_use]
    pub(crate) fn model_indicators(&self) -> Table<'_, ModelIndicator> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<ModelIndicator>::open(inner).expect("{MODEL_INDICATORS} table must be present")
    }

    #[must_use]
    pub(crate) fn scores(&self) -> Table<'_, Scores> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<Scores>::open(inner).expect("{SCORES} table must be present")
    }

    #[must_use]
    pub(crate) fn templates(&self) -> Table<'_, Template> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<Template>::open(inner).expect("{TEMPLATES} table must be present")
    }

    #[must_use]
    pub(crate) fn tor_exit_nodes(&self) -> Table<'_, TorExitNode> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<TorExitNode>::open(inner).expect("{TOR_EXIT_NODES} table must be present")
    }

    #[must_use]
    pub(crate) fn categories(&self) -> IndexedTable<'_, Category> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<Category>::open(inner).expect("{CATEGORY} table must be present")
    }

    #[must_use]
    pub(crate) fn qualifiers(&self) -> IndexedTable<'_, Qualifier> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<Qualifier>::open(inner).expect("{QUALIFIERS} table must be present")
    }

    #[must_use]
    pub(crate) fn statuses(&self) -> IndexedTable<'_, Status> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<Status>::open(inner).expect("{STATUSES} table must be present")
    }

    #[must_use]
    pub(crate) fn csv_column_extras(&self) -> IndexedTable<'_, CsvColumnExtra> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<CsvColumnExtra>::open(inner)
            .expect("{CSV_COLUMN_EXTRAS} table must be present")
    }

    #[must_use]
    pub(crate) fn networks(&self) -> IndexedTable<'_, Network> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<Network>::open(inner).expect("{NETWORKS} table must be present")
    }

    #[must_use]
    pub(crate) fn time_series_generation_policies(
        &self,
    ) -> IndexedTable<'_, TimeSeriesGenerationPolicy> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<TimeSeriesGenerationPolicy>::open(inner)
            .expect("{TIME_SERIES_GENERATION_POLICY} table must be present")
    }

    #[must_use]
    pub(crate) fn customer_networks(&self) -> OwnedNetworkTable<'_> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        OwnedNetworkTable::open(inner)
            .expect("StateDb::open initializes the customer networks column family")
    }

    #[must_use]
    pub(crate) fn network_lists(&self) -> NetworkListTable<'_> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        NetworkListTable::open(inner)
            .expect("StateDb::open initializes the network lists column family")
    }

    #[must_use]
    pub(crate) fn detection_scenarios(&self) -> DetectionScenarioTable<'_> {
        DetectionScenarioTable::open(self.db())
            .expect("StateDb::open creates the detection scenarios column family")
    }

    #[must_use]
    pub(crate) fn channels(&self) -> ChannelTable<'_> {
        ChannelTable::open(self.db())
            .expect("StateDb::open creates the channel, meta and alert setting column families")
    }

    #[must_use]
    pub(crate) fn packet_holds(&self) -> PacketHoldTable<'_> {
        PacketHoldTable::open(self.db())
            .expect("StateDb::open creates the packet holds column family")
    }

    #[must_use]
    pub(crate) fn metrics(&self) -> MetricsTable<'_> {
        MetricsTable::open(self.db(), self.reopens)
            .expect("StateDb::open creates the metrics column families")
    }

    #[must_use]
    pub(crate) fn alerts(&self) -> AlertTable<'_> {
        AlertTable::open(self.db())
            .expect("StateDb::open creates the alert and meta column families")
    }

    #[must_use]
    pub(crate) fn alert_thresholds(&self) -> AlertThresholdTable<'_> {
        AlertThresholdTable::open(self.db())
            .expect("StateDb::open creates the alert setting column families")
    }

    #[must_use]
    pub(crate) fn installation_backups(&self) -> InstallationBackups<'_> {
        InstallationBackups::open(self.db()).expect("StateDb::open creates the meta column family")
    }

    #[must_use]
    pub(crate) fn alert_pauses(&self) -> AlertPauseTable<'_> {
        AlertPauseTable::open(self.db())
            .expect("StateDb::open creates the alert setting and excluded periods column families")
    }

    #[must_use]
    pub(crate) fn excluded_periods(&self) -> ExcludedPeriodTable<'_> {
        ExcludedPeriodTable::open(self.db())
            .expect("StateDb::open creates the excluded periods column family")
    }

    #[must_use]
    pub(crate) fn monitored_hosts(&self) -> MonitoredHostTable<'_> {
        MonitoredHostTable::open(self.db())
            .expect("StateDb::open creates the host and alert setting column families")
    }

    #[must_use]
    pub(crate) fn sensor_customers(&self) -> SensorCustomerTable<'_> {
        SensorCustomerTable::open(self.db())
            .expect("StateDb::open creates the sensor customers column family")
    }

    #[must_use]
    pub(crate) fn system_log_collectors(&self) -> SystemLogCollectorTable<'_> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        SystemLogCollectorTable::open(inner)
            .expect("StateDb::open initializes the system log collectors column family")
    }

    #[must_use]
    pub(crate) fn customer_data_deletion_jobs(&self) -> Table<'_, CustomerDataDeletionJob> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        Table::<CustomerDataDeletionJob>::open(inner)
            .expect("StateDb::open initializes the customer deletion jobs column family")
    }

    #[must_use]
    pub(crate) fn core_components(&self) -> Table<'_, CoreComponent> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        Table::<CoreComponent>::open(inner)
            .expect("StateDb::open initializes the core components column family")
    }

    #[must_use]
    pub(crate) fn operation_attempts(&self) -> Table<'_, OperationAttempt> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        Table::<OperationAttempt>::open(inner)
            .expect("StateDb::open initializes the operation attempts column family")
    }

    #[must_use]
    pub(crate) fn port_allocations(&self) -> Table<'_, PortAllocation> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        Table::<PortAllocation>::open(inner)
            .expect("StateDb::open initializes the port allocation column families")
    }

    #[must_use]
    pub(crate) fn instance_allocations(&self) -> Table<'_, InstanceAllocation> {
        let inner = self
            .inner
            .as_ref()
            .expect("table access requires a successfully opened StateDb");
        Table::<InstanceAllocation>::open(inner)
            .expect("StateDb::open initializes the instance allocation column family")
    }

    pub(crate) fn senta_endpoint_active_list(&self) -> SentaEndpointActiveListTable<'_> {
        SentaEndpointActiveListTable::open(self.db())
            .expect("StateDb::open creates the senta active list family")
    }

    pub(crate) fn senta_endpoint_giganto_entries(&self) -> SentaEndpointGigantoEntryTable<'_> {
        SentaEndpointGigantoEntryTable::open(self.db())
            .expect("StateDb::open creates the senta giganto entries family")
    }

    pub(crate) fn senta_endpoint_unenroll_requests(&self) -> SentaEndpointUnenrollRequestTable<'_> {
        SentaEndpointUnenrollRequestTable::open(self.db())
            .expect("StateDb::open creates the senta unenroll requests family")
    }

    pub(crate) fn senta_endpoint_document_results(&self) -> SentaEndpointDocumentResultTable<'_> {
        SentaEndpointDocumentResultTable::open(self.db())
            .expect("StateDb::open creates the senta document results family")
    }

    pub(crate) fn senta_endpoint_status_reports(&self) -> SentaEndpointStatusReportTable<'_> {
        SentaEndpointStatusReportTable::open(self.db())
            .expect("StateDb::open creates the senta status reports family")
    }

    pub(crate) fn senta_endpoint_ip_history(&self) -> SentaEndpointIpHistoryTable<'_> {
        SentaEndpointIpHistoryTable::open(self.db())
            .expect("StateDb::open creates the senta endpoint ip history family")
    }

    pub(crate) fn senta_endpoint_events(&self) -> SentaEndpointEventTable<'_> {
        SentaEndpointEventTable::open(self.db())
            .expect("StateDb::open creates the senta endpoint events family")
    }

    pub(crate) fn senta_endpoint_giganto_losses(&self) -> SentaEndpointGigantoLossTable<'_> {
        SentaEndpointGigantoLossTable::open(self.db())
            .expect("StateDb::open creates the senta giganto losses family")
    }

    pub(crate) fn senta_endpoint_giganto_last_received(
        &self,
    ) -> SentaEndpointGigantoLastReceivedTable<'_> {
        SentaEndpointGigantoLastReceivedTable::open(self.db())
            .expect("StateDb::open creates the senta giganto last received family")
    }

    /// Returns the Clumit Endpoint (`senta`) trust-state, document, enrollment
    /// or command table of `R`.
    #[must_use]
    pub(crate) fn senta_endpoint_table<R: senta_endpoint::trust::Row>(&self) -> Table<'_, R> {
        Table::<R>::open_senta_endpoint(self.db())
            .expect("StateDb::open creates the senta endpoint column families")
    }

    pub(crate) fn dai(&self) -> Dai<'_> {
        Dai::open(self.db()).expect("StateDb::open creates the DAI families")
    }

    pub(crate) fn config_revisions(&self) -> ConfigRevisions<'_> {
        ConfigRevisions::open(self.db())
            .expect("StateDb::open creates the config revision families")
    }

    pub(crate) fn engine_instances(&self) -> EngineInstances<'_> {
        EngineInstances::open(self.db()).expect("StateDb::open creates the engine instances family")
    }

    pub(crate) fn engine_exclusion_reports(&self) -> EngineExclusionReports<'_> {
        EngineExclusionReports::open(self.db())
            .expect("StateDb::open creates the engine exclusion reports family")
    }

    pub(crate) fn training_definitions(&self) -> TrainingDefinitions<'_> {
        TrainingDefinitions::open(self.db())
            .expect("StateDb::open creates the training definitions family")
    }

    pub(crate) fn model_runs(&self) -> ModelRuns<'_> {
        ModelRuns::open(self.db()).expect("StateDb::open creates the model runs and meta families")
    }

    pub(crate) fn nodes(&self) -> NodeTable<'_> {
        let inner = self.inner.as_ref().expect("database must be open");
        NodeTable::open(inner).expect("{NETWORKS} table must be present")
    }

    #[must_use]
    pub(crate) fn label_dbs(&self) -> Table<'_, LabelDb> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<LabelDb>::open(inner).expect("{LABEL_DB} table must be present")
    }

    #[must_use]
    pub(crate) fn trusted_domains(&self) -> Table<'_, TrustedDomain> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<TrustedDomain>::open(inner).expect("{TRUSTED_DNS_SERVERS} table must be present")
    }

    pub(crate) fn trusted_user_agents(&self) -> Table<'_, TrustedUserAgent> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<TrustedUserAgent>::open(inner).expect("{TRUSTED_USER_AGENTS} table must be present")
    }

    pub(crate) fn traffic_filters(&self) -> Table<'_, TrafficFilter> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<TrafficFilter>::open(inner).expect("{TRAFFIC_FILTER_RULES} table must be present")
    }

    pub(crate) fn outlier_infos(&self) -> Table<'_, OutlierInfo> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<OutlierInfo>::open(inner).expect("{OUTLIERS} table must be present")
    }

    #[must_use]
    pub fn events(
        &self,
        country_lookup: Option<crate::geo::SharedCountryLookup>,
    ) -> event::EventDb<'_> {
        let inner = self.inner.as_ref().expect("database must be open");
        event::EventDb::new_with_country_lookup(inner, Arc::clone(&self.arrival), country_lookup)
    }

    /// Returns the arrival lock every detection-event view shares.
    #[cfg(test)]
    pub(crate) fn arrival(&self) -> &event::ArrivalState {
        &self.arrival
    }

    #[must_use]
    pub(crate) fn column_stats(&self) -> Table<'_, ColumnStats> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<ColumnStats>::open(inner).expect("{COLUMN_STATS} table must be present")
    }

    #[must_use]
    pub(crate) fn time_series(&self) -> Table<'_, TimeSeries> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<TimeSeries>::open(inner).expect("{TIME_SERIES} table must be present")
    }

    #[must_use]
    pub(crate) fn clusters(&self) -> Table<'_, Cluster> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<Cluster>::open(inner).expect("{CLUSTER} table must be present")
    }

    #[must_use]
    pub(crate) fn models(&self) -> IndexedTable<'_, Model> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedTable::<Model>::open(inner).expect("{MODELS} table must be present")
    }

    #[must_use]
    pub(crate) fn configs(&self) -> Table<'_, String> {
        let inner = self.inner.as_ref().expect("database must be open");
        Table::<String>::open(inner).expect("{CONFIGS} table must be present")
    }

    #[must_use]
    pub(super) fn indexed_set(&self, name: &'static [u8]) -> Option<IndexedSet<'_>> {
        let inner = self.inner.as_ref().expect("database must be open");
        IndexedSet::new(inner, META, name).ok()
    }

    #[cfg(test)]
    pub(super) fn create_new_backup_flush(
        &mut self,
        flush: bool,
        num_of_backups_to_keep: u32,
    ) -> Result<()> {
        self.backup_handles.wait();
        let (db, path) = self
            .detach_backup()
            .ok_or_else(|| anyhow!("database is closed"))?;
        crate::backup::copy_and_purge(&db, &path, &self.backups, flush, num_of_backups_to_keep)
    }

    /// Restores the latest backup over the database and reopens it. Changes made
    /// after the backup are gone, as with [`Self::restore_from_backup`].
    ///
    /// Waits for backup handles before opening the engine. The caller keeps
    /// exclusive store access throughout the wait and restore.
    ///
    /// The reopened database gets a new DAI restore generation and every DAI
    /// cursor moved back by its lookback window (see
    /// [`crate::Store::restore_from_backup`]).
    ///
    /// # Errors
    ///
    /// Returns a [`RestoreRefusal`] inside the error, before closing anything,
    /// if the backups cannot be opened, if there is none, or if the format of
    /// the latest backup cannot be determined or is not the current one. Only
    /// the latest backup is checked; an older one is never restored in its
    /// place. A refused call leaves `states.db`, the backups and the `VERSION`
    /// markers unchanged, and the database stays open. A backup taken at
    /// another format is restored offline with
    /// [`crate::backup::restore_states_offline`] followed by
    /// [`crate::write_version_markers`].
    ///
    /// Returns an error if the backup engine fails to restore the backup, or
    /// the restored database cannot be marked for the DAI restore step or
    /// reopened, in which case the database is left closed, or if the DAI
    /// state of the reopened database cannot be written, in which case the
    /// next open of the database writes it.
    pub fn restore_from_latest_backup(&mut self) -> Result<()> {
        self.backup_handles.wait();
        let locks = Arc::clone(&self.backups);
        let _directory = locks
            .directory
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut engine = open_rocksdb_backup_engine(self.backup.as_path())
            .map_err(|source| RestoreRefusal::OpenBackupEngine { source })?;

        let latest = engine
            .get_backup_info()
            .iter()
            .map(|info| info.backup_id)
            .max()
            .ok_or(RestoreRefusal::NoBackup)?;
        check_backup_format(&engine, &self.backup, latest)?;

        self.close();

        restore_rocksdb_backup(&mut engine, &self.db, latest)?;

        self.finish_restore()
    }

    /// Restores backup `id` over the database and reopens it.
    ///
    /// Waits for backup handles before opening the engine. The caller keeps
    /// exclusive store access throughout the wait and restore.
    ///
    /// The reopened database gets a new DAI restore generation and every DAI
    /// cursor moved back by its lookback window (see
    /// [`crate::Store::restore_from_backup`]).
    ///
    /// # Errors
    ///
    /// Returns a [`RestoreRefusal`] inside the error, before closing anything,
    /// if the backups cannot be opened, if no backup has id `id`, or if the
    /// backup's format cannot be determined or is not the current one. A
    /// refused call leaves `states.db`, the backups and the `VERSION` markers
    /// unchanged, and the database stays open. A backup taken at another
    /// format is restored offline with
    /// [`crate::backup::restore_states_offline`] followed by
    /// [`crate::write_version_markers`].
    ///
    /// Returns an error if the backup engine fails to restore the backup, or
    /// the restored database cannot be marked for the DAI restore step or
    /// reopened, in which case the database is left closed, or if the DAI
    /// state of the reopened database cannot be written, in which case the
    /// next open of the database writes it.
    pub fn restore_from_backup(&mut self, id: u32) -> Result<()> {
        self.backup_handles.wait();
        let locks = Arc::clone(&self.backups);
        let _directory = locks
            .directory
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut engine = open_rocksdb_backup_engine(self.backup.as_path())
            .map_err(|source| RestoreRefusal::OpenBackupEngine { source })?;

        check_backup_format(&engine, &self.backup, id)?;

        self.close();

        restore_rocksdb_backup(&mut engine, &self.db, id)?;

        self.finish_restore()
    }

    /// Marks the restored, still closed, database for the DAI restore step,
    /// reopens it and runs that step.
    ///
    /// The marker is written before the reopen, so a process that stops
    /// before the step commits leaves it to the next open of the database,
    /// as after an offline restore; the step removes it in the transaction
    /// that writes the new restore generation.
    fn finish_restore(&mut self) -> Result<()> {
        mark_restored(&self.db)?;
        self.reboot()?;
        self.dai().after_restore(now_nanos()?)
    }

    /// Reads finished backup metadata while excluding purge, without waiting for copy.
    pub fn get_backup_info(&self) -> Result<Vec<rocksdb::backup::BackupEngineInfo>> {
        crate::backup::read_backup_info(&self.backup, &self.backups)
    }

    /// Waits for backup handles, then excludes listing throughout purge.
    /// Exclusive store access prevents new backup handles during the wait.
    pub fn purge_old_backups(&mut self, num_of_backups_to_keep: u32) -> Result<()> {
        self.backup_handles.wait();
        let _directory = self
            .backups
            .directory
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut engine = open_rocksdb_backup_engine(self.backup.as_path())?;
        engine.purge_old_backups(usize::try_from(num_of_backups_to_keep)?)?;
        Ok(())
    }

    /// Closes the database, after interrupting the reads that hold a
    /// [`DetachedDb`] and waiting for them to end.
    fn close(&mut self) {
        self.backup_handles.wait();
        self.detached.interrupt();
        if let Some(db) = self.inner.as_ref() {
            db.cancel_all_background_work(true);
        }
        self.inner = None;
    }

    fn reboot(&mut self) -> Result<()> {
        self.inner = Some(Arc::new(Self::open_db(&self.db)?));
        self.reopens += 1;
        // The reopened database may be a restored one, so the last arrival
        // time is read from its `meta` again.
        self.arrival.forget();
        Ok(())
    }

    fn open_db(path: &Path) -> Result<rocksdb::OptimisticTransactionDB> {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_max_total_wal_size(max_total_wal_size());

        Ok(rocksdb::OptimisticTransactionDB::open_cf(
            &opts, path, MAP_NAMES,
        )?)
    }
}

/// The opt-in list of record types whose [`Table`] may be scanned generically.
///
/// A [`Table`] scan covers the whole column family, so it is safe only where
/// the column family holds nothing but records. Most tables are of that shape
/// and are listed below; `operation_attempt` is not, because it reserves the
/// top of its key space for secondary indexes, and is therefore deliberately
/// absent. `port_allocation` is absent too, for a different reason: its rows
/// are reachable from outside the crate through
/// [`Store::port_allocation_map`](crate::Store::port_allocation_map), which
/// promises its three keyed reads and nothing more.
///
/// The trait is not exported, so this list is the only way in: nothing outside
/// the crate can implement it, and a record type added here gets generic
/// iteration only once someone writes it down. That is the point — the
/// exclusion holds unless it is removed on purpose, rather than lapsing the
/// next time a bound elsewhere is broadened.
mod iteration {
    use crate::{tables, types};

    pub trait Eligible {}

    impl Eligible for tables::Agent {}
    impl Eligible for crate::BatchInfo {}
    impl Eligible for crate::Category {}
    impl Eligible for tables::Cluster {}
    impl Eligible for tables::ColumnStats {}
    impl Eligible for tables::CoreComponent {}
    impl Eligible for tables::CsvColumnExtra {}
    impl Eligible for tables::CustomerDataDeletionJob {}
    impl Eligible for tables::ExternalService {}
    impl Eligible for tables::InstanceAllocation {}
    impl Eligible for tables::InnerNode {}
    impl Eligible for tables::LabelDb {}
    impl Eligible for tables::Model {}
    impl Eligible for tables::ModelIndicator {}
    impl Eligible for tables::Network {}
    impl Eligible for tables::OutlierInfo {}
    impl Eligible for types::Qualifier {}
    impl Eligible for tables::SentaEndpoint {}
    impl Eligible for tables::SentaEndpointAddressRoot {}
    impl Eligible for tables::SentaEndpointCommand {}
    impl Eligible for tables::SentaEndpointCurrentDocument {}
    impl Eligible for tables::SentaEndpointCustomer {}
    impl Eligible for tables::SentaEndpointEnrollmentAttempt {}
    impl Eligible for tables::SentaEndpointInstall {}
    impl Eligible for tables::SentaEndpointKeysetDocument {}
    impl Eligible for tables::SentaEndpointRecoveryKeyDocument {}
    impl Eligible for types::Status {}
    impl Eligible for tables::Template {}
    impl Eligible for tables::TimeSeries {}
    impl Eligible for tables::TimeSeriesGenerationPolicy {}
    impl Eligible for tables::TorExitNode {}
    impl Eligible for tables::TrafficFilter {}
    impl Eligible for tables::TrustedDomain {}
    impl Eligible for tables::TrustedUserAgent {}
}

/// The opt-in list of record types whose [`Table`] may be written through the
/// generic writers `put`, `put_with_transaction`, `insert`,
/// `insert_with_transaction`, `update_with_transaction` and
/// `delete_with_transaction`, which store a record exactly as the caller
/// built it.
///
/// `tables::Agent` is deliberately absent: an agent row that gives an engine
/// instance its applied configuration document is stored completed, with the
/// instance's configuration revision recorded in the same transaction, so the
/// agent table has writers of its own. The trust-state, document, enrollment
/// and command record types of Clumit Endpoint (`senta`) agents are absent
/// too: their rows are created only by the `Store` transaction methods, which
/// check the customer's data deletion job, and by the narrow writers of
/// `senta_endpoint::trust`. As with [`iteration`], the trait is
/// not exported, so nothing outside the crate can add a type to the list.
mod plain_writes {
    use crate::{tables, types::FromKeyValue};

    pub trait Eligible: FromKeyValue {}

    impl Eligible for crate::BatchInfo {}
    impl Eligible for tables::Cluster {}
    impl Eligible for tables::ColumnStats {}
    impl Eligible for tables::CoreComponent {}
    impl Eligible for tables::CustomerDataDeletionJob {}
    impl Eligible for tables::ExternalService {}
    impl Eligible for tables::OutlierInfo {}
    impl Eligible for crate::Scores {}
    impl Eligible for tables::TimeSeries {}
    impl Eligible for tables::TrafficFilter {}
    impl Eligible for tables::TrustedDomain {}
    impl Eligible for tables::TrustedUserAgent {}
}

/// The opt-in list of record types whose [`IndexedTable`] may be written
/// through the generic method `update_with_transaction`, and, for the subsets
/// that also implement [`indexed_writes::Inserting`],
/// [`indexed_writes::Deactivating`] or [`indexed_writes::Recycling`], `put`,
/// `deactivate` or `remove`.
///
/// `tables::Model` is deliberately absent: a model row is created, changed
/// and removed only together with its per-model records and classifier files,
/// through the `Store` methods that hold the model-files lock, or has its
/// instance alone changed by `Store::assign_model` and by the detach of an
/// uninstalled engine instance, which write no classifier file and so take
/// no lock. The generic writers are not reachable for it.
///
/// `tables::TimeSeriesGenerationPolicy` is deliberately absent too: a time
/// series generation policy is created as an unassigned draft with its spec
/// checked by the table's own `insert`, changed by the table's own `update`,
/// which checks a draft's spec and refuses a change of a fixed policy's spec or
/// site, moved to another site only by a write of its customer's sites, and
/// assigned, unassigned, fixed and deleted only by the table's own methods,
/// each of which checks what it writes. A generic writer stores a record as
/// the caller built it, so a caller holding a transaction could otherwise
/// save a draft that fails those checks. As with [`iteration`], the trait is
/// not exported, so nothing outside the crate can add a type to the list.
mod indexed_writes {
    use crate::{tables, types};

    pub trait Eligible {}

    impl Eligible for crate::Category {}
    impl Eligible for tables::CsvColumnExtra {}
    impl Eligible for tables::InnerNode {}
    impl Eligible for tables::Network {}
    impl Eligible for types::Qualifier {}
    impl Eligible for types::Status {}

    /// The opt-in list of [`Eligible`] record types whose [`IndexedTable`]
    /// may be written through `remove` and `remove_with_transaction`, which
    /// put the freed ID on the free list for the next insert to reuse.
    ///
    /// `tables::InnerNode` is deliberately absent: a node ID is never
    /// reused, so that an engine instance, named by its node ID and agent
    /// key, names one node only and its configuration revisions and history
    /// stay that node's. A node is removed with
    /// [`NodeTable::remove`](crate::NodeTable::remove), which retires its ID.
    /// Every other `Eligible` type recycles.
    ///
    /// [`IndexedTable`]: super::IndexedTable
    pub trait Recycling: Eligible {}

    impl Recycling for crate::Category {}
    impl Recycling for tables::CsvColumnExtra {}
    impl Recycling for tables::Network {}
    impl Recycling for types::Qualifier {}
    impl Recycling for types::Status {}

    /// The opt-in list of [`Eligible`] record types whose [`IndexedTable`]
    /// may be written through `put` and `put_with_transaction`, which store
    /// a record exactly as the caller built it.
    ///
    /// `tables::InnerNode` is deliberately absent: these writers take
    /// the next ID off the free list, and a node ID is never reused. A node
    /// is created with [`NodeTable::put`](crate::NodeTable::put), which
    /// gives it an ID never handed out before. Every other `Eligible` type is
    /// inserted freely.
    ///
    /// [`IndexedTable`]: super::IndexedTable
    pub trait Inserting: Eligible {}

    impl Inserting for crate::Category {}
    impl Inserting for tables::CsvColumnExtra {}
    impl Inserting for tables::Network {}
    impl Inserting for types::Qualifier {}
    impl Inserting for types::Status {}

    /// The opt-in list of [`Eligible`] record types whose [`IndexedTable`]
    /// may be written through `deactivate`, which deletes a record without
    /// asking what still refers to it.
    ///
    /// Every `Eligible` type is deactivated freely.
    ///
    /// [`IndexedTable`]: super::IndexedTable
    pub trait Deactivating: Eligible {}

    impl Deactivating for crate::Category {}
    impl Deactivating for tables::CsvColumnExtra {}
    impl Deactivating for tables::InnerNode {}
    impl Deactivating for tables::Network {}
    impl Deactivating for types::Qualifier {}
    impl Deactivating for types::Status {}
}

/// Represents a table that can be iterated over.
///
/// A [`Table`] offers this only for a record type whose column family holds
/// records and nothing else, because both scans cover key ranges the caller
/// does not choose: [`iter`](Iterable::iter) covers the whole column family,
/// and [`prefix_iter`](Iterable::prefix_iter) covers whatever the given
/// prefix spans, which for an empty prefix is again the whole of it. A table
/// that reserves part of its key space for secondary index entries — at
/// present only `operation_attempt`, whose keys are described on
/// [`OperationAttempt`] — is therefore left out, and offers a bounded
/// iterator of its own that stops below the reserved range. `port_allocation`
/// is left out as well, so that the view
/// [`Store::port_allocation_map`](crate::Store::port_allocation_map) returns
/// reads its rows only by key.
pub trait Iterable<'i, I>
where
    I: Iterator,
{
    /// Returns an iterator over the records in the table.
    fn iter(&'i self, direction: Direction, from: Option<&[u8]>) -> I;
    /// Returns an iterator over the records with prefix in the table.
    fn prefix_iter(&'i self, direction: Direction, from: Option<&[u8]>, prefix: &[u8]) -> I;
}

/// An iterator over the records in a table.
pub struct TableIter<'i, R> {
    inner: rocksdb::DBIteratorWithThreadMode<
        'i,
        rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>,
    >,
    _phantom: std::marker::PhantomData<R>,
}

impl<'i, R> TableIter<'i, R> {
    fn new(
        inner: rocksdb::DBIteratorWithThreadMode<
            'i,
            rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded>,
        >,
    ) -> Self {
        Self {
            inner,
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<R> Iterator for TableIter<'_, R>
where
    R: FromKeyValue,
{
    type Item = Result<R, anyhow::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let serialized_item = self.inner.next()?;
        match serialized_item {
            Ok((mut key, mut value)) => {
                if key.is_empty() {
                    match self.inner.next()? {
                        Ok((k, v)) => {
                            key = k;
                            value = v;
                        }
                        Err(e) => return Some(Err(e.into())),
                    }
                }
                let item = R::from_key_value(&key, &value);
                Some(item)
            }
            Err(e) => Some(Err(e.into())),
        }
    }
}

/// A database table storing records of type `R`.
#[derive(Clone)]
pub struct Table<'d, R> {
    map: Map<'d>,
    _phantom: std::marker::PhantomData<R>,
}

impl<'d, R> Table<'d, R> {
    fn new(map: Map<'d>) -> Self {
        Self {
            map,
            _phantom: std::marker::PhantomData,
        }
    }
    pub(crate) fn transaction(&self) -> rocksdb::Transaction<'_, rocksdb::OptimisticTransactionDB> {
        self.map.db.transaction()
    }
}

impl<R: FromKeyValue> Table<'_, R> {
    /// Replaces the row `old`, a key and a value, by `new`.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error as [`Map::update`] does. Returns an error if the
    /// stored row is not `old` and cannot be decoded, or if the database operation fails.
    fn replace_row(&self, old: (&[u8], &[u8]), new: (&[u8], &[u8])) -> Result<()> {
        self.map
            .update_checked(old, new, |stored| Self::check_row(old.0, stored))
    }

    /// Checks that the stored row decodes.
    fn check_row(key: &[u8], value: &[u8]) -> Result<()> {
        R::from_key_value(key, value)
            .map(drop)
            .context("invalid entry in database")
    }
}

impl<R: UniqueKey + Value + plain_writes::Eligible> Table<'_, R> {
    /// Stores a record into the database.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn put(&self, record: &R) -> Result<()> {
        self.map
            .put(record.unique_key().as_ref(), record.value().as_ref())
    }

    /// Stores a record into the database within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn put_with_transaction(
        &self,
        record: &R,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        self.map
            .put_with_transaction(record.unique_key().as_ref(), record.value().as_ref(), txn)
    }

    /// Adds a record into the database.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error if a record with the
    /// same key exists. Returns an error if the database operation fails.
    pub fn insert(&self, record: &R) -> Result<()> {
        self.map
            .insert(record.unique_key().as_ref(), record.value().as_ref())
    }

    /// Adds a record into the database within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error if a record with the
    /// same key exists. Returns an error if the database operation fails.
    pub fn insert_with_transaction(
        &self,
        record: &R,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        self.map
            .insert_with_transaction(record.unique_key().as_ref(), record.value().as_ref(), txn)
    }

    /// Updates a record in the database within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and stages nothing, checked in this order:
    /// `NotFound` if the old key does not exist; `Changed` if the old value does not match the
    /// value in the database; `Taken` if the new key is not the old one and a record has it.
    /// Returns an error if somebody else changed the old record while the new key was read, which
    /// calls for a new transaction as a conflict at the commit does, or if the database operation
    /// fails.
    pub fn update_with_transaction(
        &self,
        old: &R,
        new: &R,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()>
    where
        R: Value,
    {
        let key = old.unique_key();
        self.map.update_with_transaction(
            (key.as_ref(), old.value().as_ref()),
            (new.unique_key().as_ref(), new.value().as_ref()),
            txn,
            |stored| Self::check_row(key.as_ref(), stored),
        )
    }

    /// Deletes a record from the database within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not exist or the database operation fails.
    pub fn delete_with_transaction(
        &self,
        key: &[u8],
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        self.map.delete_with_transaction(key, txn)
    }
}

// The `iteration::Eligible` bound is what keeps `Table<OperationAttempt>` out
// of this implementation, whose scans reach the index key spaces that table
// reserves, and `Table<PortAllocation>`, whose public view offers only keyed
// reads. `IndexedTable` below does not carry the bound: no table that
// reserves part of its key space is indexed, and `NodeTable` iterates through
// that implementation.
impl<'i, 'j, 'k, R> Iterable<'i, TableIter<'k, R>> for Table<'j, R>
where
    'j: 'k,
    'i: 'k,
    R: FromKeyValue + iteration::Eligible,
{
    fn iter(&self, direction: Direction, from: Option<&[u8]>) -> TableIter<'k, R> {
        use rocksdb::IteratorMode;

        match direction {
            Direction::Forward => match from {
                Some(from) => TableIter::new(
                    self.map
                        .db
                        .iterator_cf(self.map.cf, IteratorMode::From(from, Direction::Forward)),
                ),
                None => TableIter::new(self.map.db.iterator_cf(self.map.cf, IteratorMode::Start)),
            },
            Direction::Reverse => match from {
                Some(from) => TableIter::new(
                    self.map
                        .db
                        .iterator_cf(self.map.cf, IteratorMode::From(from, Direction::Reverse)),
                ),
                None => TableIter::new(self.map.db.iterator_cf(self.map.cf, IteratorMode::End)),
            },
        }
    }

    fn prefix_iter(
        &'i self,
        direction: Direction,
        from: Option<&[u8]>,
        prefix: &[u8],
    ) -> TableIter<'k, R> {
        let mut readopts = rocksdb::ReadOptions::default();
        readopts.set_iterate_range(rocksdb::PrefixRange(prefix));
        let mode = {
            match from {
                Some(from) => rocksdb::IteratorMode::From(from, direction),
                None => match direction {
                    Direction::Forward => rocksdb::IteratorMode::Start,
                    Direction::Reverse => rocksdb::IteratorMode::End,
                },
            }
        };
        let iter = self.map.db.iterator_cf_opt(self.map.cf, readopts, mode);

        TableIter::new(iter)
    }
}

pub struct IndexedTable<'d, R> {
    indexed_map: IndexedMap<'d>,
    _phantom: std::marker::PhantomData<R>,
}

impl<'d, R> IndexedTable<'d, R> {
    fn new(indexed_map: IndexedMap<'d>) -> Self {
        Self {
            indexed_map,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Returns the number of entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the map index is not found or the database operation fails.
    pub fn count(&self) -> Result<usize> {
        self.indexed_map.count()
    }

    /// Stores a record with the given ID.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the key of the record
    /// is empty, and [`EntryError::Taken`] if a record has it. Returns an
    /// error if the database operation fails.
    pub fn put(&self, entry: R) -> Result<u32>
    where
        R: Indexable + indexed_writes::Inserting,
    {
        self.indexed_map.insert(entry)
    }

    /// Stores a record with the given ID within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the key of the record
    /// is empty, and [`EntryError::Taken`] if a record has it. Returns an
    /// error if the database operation fails.
    pub fn put_with_transaction(
        &self,
        entry: R,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<u32>
    where
        R: Indexable + indexed_writes::Inserting,
    {
        self.indexed_map.insert_with_transaction(entry, txn)
    }

    /// Removes a record with the given ID.
    ///
    /// The ID goes on the free list, and the next insert reuses it. A table
    /// whose IDs must not be reused deletes in a way that retires the ID,
    /// such as [`deactivate`](Self::deactivate).
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no record has the
    /// ID. Returns an error if the database operation fails.
    pub fn remove(&self, id: u32) -> Result<Vec<u8>>
    where
        R: Indexable + indexed_writes::Recycling,
    {
        self.indexed_map.remove::<R>(id)
    }

    /// Removes a record with the given ID within a transaction.
    ///
    /// The ID goes on the free list, as with [`remove`](Self::remove).
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no record has the
    /// ID. Returns an error if the database operation fails.
    pub fn remove_with_transaction(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<Vec<u8>>
    where
        R: Indexable + indexed_writes::Recycling,
    {
        self.indexed_map.remove_with_transaction::<R>(id, txn)
    }

    /// Get a record with the given ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn get_by_id(&self, id: u32) -> Result<Option<R>>
    where
        R: Indexable + FromKeyValue,
    {
        self.indexed_map.get_by_id(id)
    }

    /// Gets a record with the given ID within a transaction, acquiring an
    /// exclusive lock on the entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn get_by_id_in_transaction(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<Option<R>>
    where
        R: Indexable + FromKeyValue,
    {
        self.indexed_map.get_by_id_in_transaction(id, txn)
    }

    /// Deactivates a key-value pair with the given ID.
    ///
    /// The record is deleted and its ID marked inactive, so no later insert
    /// is given it.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no record has the
    /// ID. Returns an error if the database operation fails.
    pub fn deactivate(&self, id: u32) -> Result<Vec<u8>>
    where
        R: indexed_writes::Deactivating,
    {
        self.indexed_map.deactivate(id)
    }

    /// Updates a record within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and stages nothing, checked
    /// in this order: `Empty` if the new key is empty; `NotFound` if no record
    /// has the ID; `Changed` if the stored record is not `old`; `Taken` if
    /// another record has the new key. Returns an error if somebody else
    /// changed the record while it was read, which calls for a new
    /// transaction as a conflict at the commit does, or if the database
    /// operation fails.
    pub fn update_with_transaction<O, V>(
        &self,
        id: u32,
        old: &O,
        new: &V,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()>
    where
        R: indexed_writes::Eligible,
        O: IndexedMapUpdate,
        O::Entry: Indexable + FromKeyValue,
        V: IndexedMapUpdate,
        V::Entry: Indexable + From<O::Entry>,
    {
        self.indexed_map.update_with_transaction(id, old, new, txn)
    }
}

impl<'i, 'j, 'k, R> Iterable<'i, TableIter<'k, R>> for IndexedTable<'j, R>
where
    'j: 'k,
    'i: 'k,
    R: FromKeyValue,
{
    fn iter(&'i self, direction: Direction, from: Option<&[u8]>) -> TableIter<'k, R> {
        use rocksdb::IteratorMode;

        match direction {
            Direction::Forward => match from {
                Some(from) => TableIter::new(self.indexed_map.db().iterator_cf(
                    self.indexed_map.cf(),
                    IteratorMode::From(from, Direction::Forward),
                )),
                None => TableIter::new(
                    self.indexed_map
                        .db()
                        .iterator_cf(self.indexed_map.cf(), IteratorMode::Start),
                ),
            },
            Direction::Reverse => match from {
                Some(from) => TableIter::new(self.indexed_map.db().iterator_cf(
                    self.indexed_map.cf(),
                    IteratorMode::From(from, Direction::Reverse),
                )),
                None => TableIter::new(
                    self.indexed_map
                        .db()
                        .iterator_cf(self.indexed_map.cf(), IteratorMode::End),
                ),
            },
        }
    }

    fn prefix_iter(
        &'i self,
        direction: Direction,
        from: Option<&[u8]>,
        prefix: &[u8],
    ) -> TableIter<'k, R> {
        let mut readopts = rocksdb::ReadOptions::default();
        readopts.set_iterate_range(rocksdb::PrefixRange(prefix));
        let mode = {
            match from {
                Some(from) => rocksdb::IteratorMode::From(from, direction),
                None => match direction {
                    Direction::Forward => rocksdb::IteratorMode::Start,
                    Direction::Reverse => rocksdb::IteratorMode::End,
                },
            }
        };
        let iter = self
            .indexed_map
            .db()
            .iterator_cf_opt(self.indexed_map.cf(), readopts, mode);

        TableIter::new(iter)
    }
}

/// Represents entities that can be uniquely identified by a key.
///
/// The `UniqueKey` trait is designed to provide a standardized way to retrieve
/// a unique, opaque key for instances of structs that implement this trait. The
/// key is returned as a `AsRef<[u8]>`, allowing for flexible ownership
/// models.
///
/// Implementing this trait allows for unique identification of instances, which
/// can be used for indexing, identification in collections, or any scenario
/// where a distinct, non-colliding identifier is necessary.
///
/// # Examples
///
/// ```
/// # use review_database::UniqueKey;
/// struct User {
///     id: u32,
///     username: String,
/// }
///
/// impl UniqueKey for User {
///     type AsBytes<'a> = [u8; 4];
///
///     fn unique_key(&self) -> [u8; 4] {
///         self.id.to_be_bytes()
///     }
/// }
/// ```
pub trait UniqueKey {
    type AsBytes<'a>: AsRef<[u8]> + 'a
    where
        Self: 'a;

    /// Returns a unique, opaque key for the instance.
    ///
    /// This method should return an object that implements `AsRef<[u8]>` and
    /// uniquely identifies the instance of the struct.
    ///
    /// # Examples
    ///
    /// Using the `UniqueKey` implementation for a `User` struct defined in the
    /// trait-level documentation:
    ///
    /// ```
    /// # use review_database::UniqueKey;
    /// # struct User {
    /// #     id: u32,
    /// #     username: String,
    /// # }
    /// # impl UniqueKey for User {
    /// #     type AsBytes<'a> = [u8; 4];
    /// #     fn unique_key(&self) -> [u8; 4] {
    /// #         self.id.to_be_bytes()
    /// #     }
    /// # }
    /// let user = User { id: 1, username: String::from("alice") };
    /// assert_eq!(user.unique_key().as_ref(), b"\x00\x00\x00\x01");
    /// ```
    ///
    /// In this example, the `unique_key` method returns the user's `id` as a
    /// byte array, providing a unique key for the user instance.
    fn unique_key(&self) -> Self::AsBytes<'_>;
}

pub trait Value {
    type AsBytes<'a>: AsRef<[u8]> + 'a
    where
        Self: 'a;

    fn value(&self) -> Self::AsBytes<'_>;
}

fn serialize<I: Serialize>(input: &I) -> anyhow::Result<Vec<u8>> {
    use bincode::Options;
    Ok(bincode::DefaultOptions::new().serialize(input)?)
}

fn deserialize<'de, O: Deserialize<'de>>(input: &'de [u8]) -> anyhow::Result<O> {
    use bincode::Options;
    Ok(bincode::DefaultOptions::new().deserialize(input)?)
}

/// Opens a RocksDB backup engine using the default options and environment.
pub(crate) fn open_rocksdb_backup_engine(
    path: &Path,
) -> Result<rocksdb::backup::BackupEngine, rocksdb::Error> {
    let opts = rocksdb::backup::BackupEngineOptions::new(path)?;
    let db_env = rocksdb::Env::new()?;
    rocksdb::backup::BackupEngine::open(&opts, &db_env)
}

/// Checks that backup `id` in the backup engine directory `backup` exists and
/// is in the current database format, without restoring it.
///
/// A backup is taken to be in the current format exactly when its column
/// families other than `default` are [`MAP_NAMES`]. The format is deployed by
/// a fresh install only, so a backup that lacks a family, or has one the
/// format does not, was not taken by this build and is refused; nothing
/// converts it. The backup engine keeps each backup's `CURRENT` and
/// `MANIFEST` in `private/<id>`, which is where RocksDB opens a backup from,
/// so the families are listed from there. Listing them reads those two files
/// only and writes nothing.
///
/// # Errors
///
/// Returns the [`RestoreRefusal`] that says why the backup is refused.
fn check_backup_format(
    engine: &rocksdb::backup::BackupEngine,
    backup: &Path,
    id: u32,
) -> Result<(), RestoreRefusal> {
    if !engine
        .get_backup_info()
        .iter()
        .any(|info| info.backup_id == id)
    {
        return Err(RestoreRefusal::BackupNotFound { id });
    }

    let families = rocksdb::DB::list_cf(
        &rocksdb::Options::default(),
        backup.join("private").join(id.to_string()),
    )
    .map_err(|source| RestoreRefusal::UnknownFormat { id, source })?;

    let found: BTreeSet<&str> = families
        .iter()
        .map(String::as_str)
        .filter(|name| *name != "default")
        .collect();
    let expected: BTreeSet<&str> = MAP_NAMES.into_iter().collect();
    if found == expected {
        return Ok(());
    }

    let names = |names: BTreeSet<&str>| names.into_iter().map(str::to_string).collect();
    Err(RestoreRefusal::OtherFormat {
        id,
        unexpected: names(&found - &expected),
        missing: names(&expected - &found),
    })
}

/// Restores backup `id` into the closed database at `db`.
///
/// Both the online restore through [`StateDb::restore_from_backup`] and the
/// offline one in [`crate::backup::restore_states_offline`] go through here,
/// so the two write the same files with the same options.
pub(crate) fn restore_rocksdb_backup(
    engine: &mut rocksdb::backup::BackupEngine,
    db: &Path,
    id: u32,
) -> Result<(), rocksdb::Error> {
    let opts = rocksdb::backup::RestoreOptions::default();
    engine.restore_from_backup(db, db, &opts, id)
}

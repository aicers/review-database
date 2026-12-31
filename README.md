# review-database

This crate provides a permanent storage solution for data collected and
maintained by REview, a cybersecurity analysis system. It offers a robust and
flexible database interface for efficient data management.

[![Coverage Status](https://codecov.io/gh/aicers/review-database/branch/main/graphs/badge.svg)](https://codecov.io/gh/aicers/review-database)

## Features

- High-performance persistent storage
- Comprehensive data models for cybersecurity events, network information, and
  system configurations
- Advanced querying capabilities including time series data and statistical
  analysis
- Support for various cybersecurity-related entities such as agents, data
  sources, and traffic filters
- Database format version checks that refuse data directories and backups
  of an unsupported format
- Backup and restore functionalities for data integrity
- Consistent copies of the running store and exports of its endpoint tables
  for a backup of a whole installation, in a
  [documented format](docs/store-copy-format.md)
- Efficient data structures for handling large-scale datasets

## Key Components

- Event Management: Store and retrieve the detection events detection engines
  report, filter and count them, and score them against triage policies
- Network Configuration: Handle trusted domains and Tor exit nodes
- Model Management: Store and update machine learning models with versioning
  support
- Data Analysis: Support for outlier detection, time series analysis, and
  statistical computations

## EmergingPattern Engine Compatibility

The server using this crate must be released together with an engine that
understands `detectors.detection_models.emerging_pattern`. Detector completion
adds this section with `enabled = true` for catalog raw-event centroid clustering
types. Older engines can reject the whole completed configuration document.

Custom definitions receive no detection models, including `ClusterNovelty` and
`EmergingPattern`.

## Rule Likeness Engine Compatibility

Completing an Unsupervised Engine document adds `[detectors.rule_likeness]` with
`enabled = false` to every detector whose model was trained as `http_url`,
`http_user_agent`, `process_command_line_windows` or
`process_command_line_linux`. An engine that reads a completed document must know
this section, even while it is off, so the server using this crate must be
released together with such an engine. Explicit `true` and `false` values are
preserved. A detector of any other model must not have the section.

## Semi-supervised Engine Compatibility

Completing a Semi-supervised Engine document adds the missing
`periodic_connections`, `large_outbound_transfer`, `new_destination_upload`,
`remote_execution_first_seen`, `remote_admin_first_seen`, `remote_admin_fan_out`,
`listed_address_logon` and `roasted_account_logon` sections with `enabled = true`.
An engine that reads a completed document must know all eight sections. Explicit
`enabled = false` values are preserved.

Completion also adds `[detection_models.snort_signature]` with `enabled = true`.
An engine that reads a completed document must know this section too. An explicit
`enabled = false` is preserved.

Completion adds `[detection_models.yara_signature]` with `enabled = false`.
An engine that reads a completed document must know this section, even while
the model is off. Explicit `true` and `false` values are preserved.

Completion also adds the missing `network_password_spray`,
`network_password_guessing`, `account_enumeration`, `network_kerberoasting`,
`as_rep_roasting`, `rogue_ipv6_router` and `ipv6_address_conflict` sections with
`enabled = true`, and refuses a document that still has an `ldap_brute_force`
section. An engine that reads a completed document must know all seven sections
and must not need the removed one. Values already given are preserved.

Completion adds the missing `remote_file_encryption` and `credential_store_read`
sections with `enabled = true`. An engine that reads a completed document must
know both sections, so the server using this crate must be released together
with such an engine. An explicit `enabled = false` is preserved.

Completion adds the missing `reverse_connection` section with `enabled = true`.
An engine that reads a completed document must know this section, so the server
using this crate must be released together with such an engine. An explicit
`enabled = false` is preserved.

Completion adds `site_wide = true` to the `arp_dhcp_mismatch` and
`rogue_dhcp_server` sections, creating either section if it is missing. Explicit
`site_wide` values, including `false`, are preserved. An engine that reads a
completed document must know the key in both sections, so the server using this
crate must be released together with such an engine.

## Stored Data Compatibility

Model file format 4 adds a training sample stored in the separate `model samples`
table. Format 3 and all other model file formats are refused. The server must be
released together with an engine that writes format 4, and must not be released
or installed before that engine release is available. Previously stored models
have no sample and must be deleted and trained again. An online restore refuses
a backup made by an earlier version because it lacks the `model samples` table.
There is no migration, and the database format and compatibility markers stay
unchanged.

Adding cluster first-seen times and column values and outlier source and
destination addresses changes their stored forms. Clusters and outliers stored
by an earlier version, including those in backups, can no longer be read;
nothing refuses them up front. Delete the models they belong to and train them
again. Training such a model again without deleting it first leaves its
previous training result unreadable. This change alone needs no new
installation. There is no migration or reader for the earlier forms, and the
database format and compatibility markers are unchanged.

The upgrade to `review-protocol` 0.67.0, from 0.65.0, adds an optional rule
likeness to the stored forms of `FarOutlier` detections of prefix clustering
models and of `RepeatedOutlier`, `ClusterNovelty` and `ClusterInflowSurge`
detections. Stored clusters have one as well. Detections and clusters stored by
an earlier version, and backups made with one, must not be used with this
version: opening such a data directory refuses nothing, but its rows of these
forms can no longer be read. A new installation is needed. There is no migration
or reader for the earlier forms, and the database format and compatibility
markers are unchanged.

The upgrade to `review-protocol` 0.65.0 changes the stored forms of events about
`Smb` and `DceRpc` and of `RemoteExecutionFirstSeen`, `RemoteAdminFirstSeen` and
`RemoteAdminFanOut` detections. Detections stored by an earlier version, and
backups made with one, must not be used with this version: nothing refuses them
up front. A new installation is needed. There is no migration or reader for the
earlier format, and the database format and compatibility markers are unchanged.

The upgrade to `review-protocol` 0.64.0 changes the stored bytes of most
detection events. Detections stored by an earlier version, and backups made with
one, must not be used with this version: nothing refuses them, and their
detections can be read as those of another model. A new installation is needed.
There is no migration or reader for the earlier format, and the database format
and compatibility markers are unchanged.

The upgrade to `review-protocol` 0.63.0 appends optional `yara` scan counts to
stored signature status reports. Previously stored reports no longer decode.
There is no migration or reader for their earlier format; format and
compatibility markers are unchanged. Existing detection-event bytes are
unchanged.

The upgrade to `review-protocol` 0.62.0 adds `dropped_records` and `script_content`
to stored signature status reports (`SignatureStatus.report`). Reports stored
with 0.61.0 no longer decode. The stored bytes of existing detection-event models
are unchanged.

The upgrade to `review-protocol` 0.61.0 changes the stored forms of
`Kerberoasting` detections and signature status reports. Previously stored rows
of these types no longer decode. There is no migration or reader for their
earlier formats, and the database format and compatibility markers are unchanged.
A previously stored signature status report can cause the entire
`signature_statuses()` listing to fail until a new report replaces that row;
each instance with an old report must report again.

## Country Codes At Ingestion

Open an IP2Location database in the caller application and pass it to
`Store::new` as `Some(Arc<ip2location::DB>)` to share it with event writers.
`EventDb::put` then resolves the country code of each endpoint address of a
detection event and stores it with the record, outside the event itself.
Producers do not provide country codes. See the public rustdoc for
[`COUNTRY_CODE_UNKNOWN`](https://docs.rs/review-database/latest/review_database/constant.COUNTRY_CODE_UNKNOWN.html)
and
[`COUNTRY_CODE_UNRESOLVED`](https://docs.rs/review-database/latest/review_database/constant.COUNTRY_CODE_UNRESOLVED.html)
for placeholder semantics. `StoredDetectionEvent::country_codes` returns each
endpoint address with its stored code.

## License

Copyright 2018-2025 Petabi, Inc.
Copyright 2025-2026 ClumL Inc.

Licensed under [Apache License, Version 2.0][apache-license] (the "License");
you may not use this crate except in compliance with the License.

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See [LICENSE](LICENSE) for
the specific language governing permissions and limitations under the License.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the [Apache-2.0
license][apache-license], shall be licensed as above, without any additional
terms or conditions.

[apache-license]: http://www.apache.org/licenses/LICENSE-2.0

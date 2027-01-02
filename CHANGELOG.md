# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic
Versioning](https://semver.org/spec/v2.0.0.html).

## [0.119.1](https://github.com/aicers/review-database/compare/0.119.0...0.119.1) - 2027-01-02

### Added

- create accounts from NTLM logons of known domains only and keep late NTLM observations out of evidence gaps ([#1642](https://github.com/aicers/review-database/pull/1642))

### Fixed

- let metrics deletion continue past unreadable sensor minutes ([#1645](https://github.com/aicers/review-database/pull/1645))

## [0.119.0](https://github.com/aicers/review-database/compare/0.118.0...0.119.0) - 2027-01-01

### Fixed

- describe FarOutlier and WindowClusterNovelty scores by cluster radius ([#1638](https://github.com/aicers/review-database/pull/1638))

### Other

- *(deps)* [**breaking**] use review-protocol 0.69.0 ([#1639](https://github.com/aicers/review-database/pull/1639))

## [0.118.0](https://github.com/aicers/review-database/compare/0.117.0...0.118.0) - 2027-01-01

### Added

- [**breaking**] store cluster first-seen times, column values and outlier addresses, add cluster filters, and count textual IP addresses ([#1628](https://github.com/aicers/review-database/pull/1628))
- apply sensor answers when releasing confirmation mode ([#1623](https://github.com/aicers/review-database/pull/1623))
- [**breaking**] store clustering model training samples ([#1627](https://github.com/aicers/review-database/pull/1627))
- store sensor answers and keep moved sensors unowned ([#1616](https://github.com/aicers/review-database/pull/1616))
- [**breaking**] add the ReverseConnection detection model and its settings section ([#1617](https://github.com/aicers/review-database/pull/1617))

### Fixed

- delete detections naming moved sensors and bound confirmation receipts ([#1634](https://github.com/aicers/review-database/pull/1634))
- disable cluster inflow surge by default ([#1630](https://github.com/aicers/review-database/pull/1630))
- replace label databases atomically ([#1632](https://github.com/aicers/review-database/pull/1632))
- keep the store available during backups ([#1621](https://github.com/aicers/review-database/pull/1621))
- preserve marked sensor move times when nodes return to the same name ([#1622](https://github.com/aicers/review-database/pull/1622))

## [0.117.0](https://github.com/aicers/review-database/compare/0.116.0...0.117.0) - 2026-12-30

### Added

- [**breaking**] store rule likeness with detections and clusters and add its per-detector switch ([#1600](https://github.com/aicers/review-database/pull/1600))
- [**breaking**] add site_wide defaults to ArpDhcpMismatch and RogueDhcpServer detection models ([#1598](https://github.com/aicers/review-database/pull/1598))

## [0.116.0](https://github.com/aicers/review-database/compare/0.115.0...0.116.0) - 2026-12-30

### Added

- add consistent copies of the running store, exports of the endpoint tables, and a check for both ([#1611](https://github.com/aicers/review-database/pull/1611))
- [**breaking**] store the state of installation backups and add three backup alert kinds ([#1612](https://github.com/aicers/review-database/pull/1612))

## [0.115.0](https://github.com/aicers/review-database/compare/0.114.0...0.115.0) - 2026-12-30

### Added

- [**breaking**] add the Arc external service kind ([#1609](https://github.com/aicers/review-database/pull/1609))
- add a restore record with a confirmation mode that can be written, read and released ([#1605](https://github.com/aicers/review-database/pull/1605))

## [0.114.0](https://github.com/aicers/review-database/compare/0.113.0...0.114.0) - 2026-12-29

### Added

- [**breaking**] add omitted file counts to built-in HTTP clustering types ([#1597](https://github.com/aicers/review-database/pull/1597))
- [**breaking**] add remote file encryption and credential store read detection models and new SMB and DCE/RPC triage attributes ([#1594](https://github.com/aicers/review-database/pull/1594))

## [0.113.0](https://github.com/aicers/review-database/compare/0.112.0...0.113.0) - 2026-12-28

### Added

- [**breaking**] add account attack and IPv6 spoofing detection models and remove LdapBruteForce ([#1591](https://github.com/aicers/review-database/pull/1591))

## [0.112.0](https://github.com/aicers/review-database/compare/0.111.0...0.112.0) - 2026-12-28

### Added

- [**breaking**] store YARA-Forge detections and scan status ([#1590](https://github.com/aicers/review-database/pull/1590))
- [**breaking**] store Snort Community detections and rule versions ([#1588](https://github.com/aicers/review-database/pull/1588))

### Fixed

- prevent database permit deadlocks in parallel tests ([#1587](https://github.com/aicers/review-database/pull/1587))

## [0.111.0](https://github.com/aicers/review-database/compare/0.110.0...0.111.0) - 2026-12-28

### Added

- [**breaking**] store logon detection details and signature status counts ([#1585](https://github.com/aicers/review-database/pull/1585))
- [**breaking**] register connection, transfer, remote administration and logon models and add a time series for bytes sent externally ([#1578](https://github.com/aicers/review-database/pull/1578))

## [0.110.0](https://github.com/aicers/review-database/compare/0.109.0...0.110.0) - 2026-12-27

### Added

- [**breaking**] store alerts with their events, thresholds and pauses, watched channels, and excluded periods of hosts ([#1581](https://github.com/aicers/review-database/pull/1581))
- [**breaking**] count signature conversion attempts, give up versions that keep failing to convert, and discard a version still converting ([#1575](https://github.com/aicers/review-database/pull/1575))
- [**breaking**] add EmergingPattern support and require the server to ship with an engine that supports it ([#1571](https://github.com/aicers/review-database/pull/1571))

### Other

- compare the hour rows with unknown storage values ([#1574](https://github.com/aicers/review-database/pull/1574))

## [0.109.0](https://github.com/aicers/review-database/compare/0.108.0...0.109.0) - 2026-12-27

### Added

- [**breaking**] report critical devices and servers that have gone silent with a new DAI check ([#1566](https://github.com/aicers/review-database/pull/1566))
- [**breaking**] store one-minute and one-hour metrics of sensors, hosts and Data Stores, and tell who owned a sensor name over a time range ([#1565](https://github.com/aicers/review-database/pull/1565))
- [**breaking**] store refused FTP login counts and clarify detection scores ([#1564](https://github.com/aicers/review-database/pull/1564))

### Fixed

- limit the journals of the store and drop later ones in a restore ([#1568](https://github.com/aicers/review-database/pull/1568))

## [0.108.0](https://github.com/aicers/review-database/compare/0.107.0...0.108.0) - 2026-12-27

### Added

- support macOS endpoint events in triage policies and list macOS process execution and file events for `SigmaSignature` ([#1563](https://github.com/aicers/review-database/pull/1563))
- [**breaking**] record DAI slots with observations left out, list them, and lower the certainty of answers they touch ([#1547](https://github.com/aicers/review-database/pull/1547))
- return a typed error when a restore is refused before anything changes ([#1559](https://github.com/aicers/review-database/pull/1559))
- [**breaking**] store manually entered indicator versions and writer revisions ([#1554](https://github.com/aicers/review-database/pull/1554))
- [**breaking**] store detection scenarios, their detections and engine status, and filter events by scenario ([#1515](https://github.com/aicers/review-database/pull/1515))

### Fixed

- keep events of other models out of the filter by scenario ([#1555](https://github.com/aicers/review-database/pull/1555))
- stop giving a DHCPv6 lease to a device first seen after the lease ended ([#1552](https://github.com/aicers/review-database/pull/1552))

### Other

- tell whose a DHCPv6 lease is apart from whether a MAC was seen ([#1562](https://github.com/aicers/review-database/pull/1562))
- say when the part after a split lease is decided anew ([#1561](https://github.com/aicers/review-database/pull/1561))

## [0.107.0](https://github.com/aicers/review-database/compare/0.106.0...0.107.0) - 2026-12-26

### Added

- [**breaking**] add ten customer network time series types and include each policy's unit and customer in engine settings ([#1545](https://github.com/aicers/review-database/pull/1545))
- read the channels of all customers in one pass with `ChannelTable::iter` ([#1544](https://github.com/aicers/review-database/pull/1544))
- return a typed error for a hostname in use, an overlapping traffic filter rule and missing entries ([#1543](https://github.com/aicers/review-database/pull/1543))
- [**breaking**] record when the ranges of a customer's networks change, and store network subjects in TimeOfWeekDeviation detections ([#1512](https://github.com/aicers/review-database/pull/1512))
- [**breaking**] count IPv6 addresses in DAI coverage only where sensors see evidence, and list networks without evidence, last receipts per sensor and IPv6 networks without a device ([#1536](https://github.com/aicers/review-database/pull/1536))
- [**breaking**] suggest devices that share a DHCPv6 client ID across leases as duplicate candidates in DAI ([#1533](https://github.com/aicers/review-database/pull/1533))

### Other

- correct the release numbers and a deletion rule in the DAI docs ([#1540](https://github.com/aicers/review-database/pull/1540))
- read each device once when telling which device used which IP ([#1538](https://github.com/aicers/review-database/pull/1538))
- cover a sensor that changed customers for all settings of both ([#1535](https://github.com/aicers/review-database/pull/1535))

## [0.106.0](https://github.com/aicers/review-database/compare/0.105.0...0.106.0) - 2026-12-26

### Added

- tell which device used which IP when, for the IPs of one window of a time series policy ([#1526](https://github.com/aicers/review-database/pull/1526))
- [**breaking**] read a sensor's DAI state only for the customer it belongs to, and keep the earlier customer's evidence gaps after a move ([#1523](https://github.com/aicers/review-database/pull/1523))
- list in a customer's site map the times in which a sensor was not that customer's ([#1530](https://github.com/aicers/review-database/pull/1530))
- return a typed error when a table refuses a taken, empty, changed or missing entry ([#1522](https://github.com/aicers/review-database/pull/1522))
- [**breaking**] find the device of a DHCPv6 lease through neighbor discovery in DAI ([#1516](https://github.com/aicers/review-database/pull/1516))
- read the sites of a customer's sensors and policies over the last 30 days as one site map ([#1511](https://github.com/aicers/review-database/pull/1511))
- [**breaking**] suggest unregistered IPv6 ranges from router advertisements in DAI ([#1514](https://github.com/aicers/review-database/pull/1514))

### Fixed

- stop reporting an agent as changed when nobody else wrote it ([#1532](https://github.com/aicers/review-database/pull/1532))
- list the IP addresses of a column whose most frequent value is none ([#1525](https://github.com/aicers/review-database/pull/1525))

## [0.105.0](https://github.com/aicers/review-database/compare/0.104.0...0.105.0) - 2026-12-26

### Added

- [**breaking**] store the device history of time-series detections ([#1518](https://github.com/aicers/review-database/pull/1518))
- [**breaking**] keep with a customer's data deletion job which sensors the customer had, and when ([#1517](https://github.com/aicers/review-database/pull/1517))
- [**breaking**] apply DAI retention in short steps so that other callers can use the store in between ([#1510](https://github.com/aicers/review-database/pull/1510))
- [**breaking**] remove triage responses and event tags ([#1507](https://github.com/aicers/review-database/pull/1507))
- [**breaking**] store the part number and omitted-entry counts of network events and test them in triage policies ([#1503](https://github.com/aicers/review-database/pull/1503))
- [**breaking**] bind IPv6 addresses to devices from neighbor discovery observations in DAI ([#1495](https://github.com/aicers/review-database/pull/1495))
- read the customers that the tables name from one snapshot ([#1506](https://github.com/aicers/review-database/pull/1506))
- [**breaking**] resolve internal addresses to their site with device identification off, and by capture channel ([#1486](https://github.com/aicers/review-database/pull/1486))
- [**breaking**] keep engines' truncation sums and exclusion reports per customer, and remove those of one customer ([#1483](https://github.com/aicers/review-database/pull/1483))
- [**breaking**] start device identification of a sensor anew when it moves to another customer ([#1497](https://github.com/aicers/review-database/pull/1497))
- list every sensor a customer has or had, with the times it had it ([#1498](https://github.com/aicers/review-database/pull/1498))
- [**breaking**] end a DAI device's DHCP server flag, and the role that rests on it, with the customer's history ([#1493](https://github.com/aicers/review-database/pull/1493))
- [**breaking**] accept min_cluster_size in custom multidimension definitions ([#1457](https://github.com/aicers/review-database/pull/1457))

### Fixed

- refuse to take up a finished customer deletion again ([#1521](https://github.com/aicers/review-database/pull/1521))
- [**breaking**] keep a customer's late DHCP subnets when another node takes over the sensor's hostname ([#1509](https://github.com/aicers/review-database/pull/1509))
- close a sensor's old name when its hostname and customer change together ([#1496](https://github.com/aicers/review-database/pull/1496))

### Other

- *(deps)* [**breaking**] move review-protocol to 0.54.0 and attrievent to 0.26.0 for the packet storage messages ([#1490](https://github.com/aicers/review-database/pull/1490))
- *(dai)* race the assignment of a policy against a site write ([#1494](https://github.com/aicers/review-database/pull/1494))

## [0.104.0](https://github.com/aicers/review-database/compare/0.103.0...0.104.0) - 2026-12-25

### Added

- [**breaking**] keep the history of which customer each sensor name belonged to ([#1458](https://github.com/aicers/review-database/pull/1458))
- [**breaking**] filter detection events and their direction by the customer they are stored for ([#1473](https://github.com/aicers/review-database/pull/1473))
- [**breaking**] give each time series generation policy a site that follows its records or blocks a site change ([#1484](https://github.com/aicers/review-database/pull/1484))
- [**breaking**] store the site of detection events and keep DAI observations of capture channels apart ([#1479](https://github.com/aicers/review-database/pull/1479))
- [**breaking**] store packet holds and a per-channel packet storage setting, read a sensor's role, and leave storage sensors out of DAI evidence gaps and collection status ([#1472](https://github.com/aicers/review-database/pull/1472))
- [**breaking**] mark DAI bindings, resolve answers and device MACs that rest on an adapter several computers share ([#1470](https://github.com/aicers/review-database/pull/1470))
- [**breaking**] store the customer with each detection event and delete a customer's events by it ([#1460](https://github.com/aicers/review-database/pull/1460))
- [**breaking**] say why a time series generation policy's name or update is refused ([#1459](https://github.com/aicers/review-database/pull/1459))
- [**breaking**] assign capture channels to sites, and take sensors and channels from another site in one save ([#1448](https://github.com/aicers/review-database/pull/1448))
- [**breaking**] filter detection events by destination port, protocol, VLAN and channel, and read the arrival time of the latest event ([#1443](https://github.com/aicers/review-database/pull/1443))

### Other

- *(dai)* tell a disproportionate resolve read from a slow machine ([#1485](https://github.com/aicers/review-database/pull/1485))
- *(dai)* cover shared-adapter marks over windows and merges ([#1481](https://github.com/aicers/review-database/pull/1481))

## [0.103.0](https://github.com/aicers/review-database/compare/0.102.0...0.103.0) - 2026-12-25

### Added

- [**breaking**] keep the capture origin and the new network columns in the built-in network clustering types ([#1440](https://github.com/aicers/review-database/pull/1440))
- [**breaking**] let each customer name combinations of sensor, input port and VLAN tag as channels, marked as before or after decryption ([#1434](https://github.com/aicers/review-database/pull/1434))
- [**breaking**] report accounts added to privileged groups in the DAI change feed, find devices without an endpoint by identifier, and mark new services a detection already covers ([#1424](https://github.com/aicers/review-database/pull/1424))
- [**breaking**] store detection events with their capture origin and test new network fields in triage policies ([#1423](https://github.com/aicers/review-database/pull/1423))
- [**breaking**] resolve an endpoint id to its device in DAI, and list the accounts logged on to a device first in resolve answers ([#1425](https://github.com/aicers/review-database/pull/1425))

### Other

- name the exception to the promise that channel IDs are not reused ([#1439](https://github.com/aicers/review-database/pull/1439))

## [0.102.0](https://github.com/aicers/review-database/compare/0.101.0...0.102.0) - 2026-12-24

### Added

- [**breaking**] bind DHCPv6 leases in DAI to the PC that reported an address of the same client, where its client id holds no known MAC ([#1419](https://github.com/aicers/review-database/pull/1419))
- [**breaking**] mark DAI accounts in privileged domain groups as privileged, let operators overrule it, and keep a change history of each account ([#1415](https://github.com/aicers/review-database/pull/1415))
- [**breaking**] suggest unregistered ranges in DAI from domain controller, logon and server address evidence ([#1416](https://github.com/aicers/review-database/pull/1416))
- [**breaking**] bind the address of a docking station or network adapter shared by several PCs to the PC using it in DAI, with low certainty when that cannot be decided ([#1410](https://github.com/aicers/review-database/pull/1410))

### Fixed

- return the SID of DAI host administrators who are administrators through a domain group ([#1427](https://github.com/aicers/review-database/pull/1427))

### Other

- cover bound and unbound sensor evidence of another device in DAI certainty ([#1418](https://github.com/aicers/review-database/pull/1418))
- update shared instruction blocks to 0.7.4 ([#1414](https://github.com/aicers/review-database/pull/1414))

## [0.101.0](https://github.com/aicers/review-database/compare/0.100.0...0.101.0) - 2026-12-24

### Added

- [**breaking**] identify accounts and machine accounts in DAI from the Kerberos ticket logs of domain controllers ([#1412](https://github.com/aicers/review-database/pull/1412))

### Fixed

- [**breaking**] keep a DAI device's classification when its endpoints' os and hardware tables are only confirmed ([#1411](https://github.com/aicers/review-database/pull/1411))

## [0.100.0](https://github.com/aicers/review-database/compare/0.99.1...0.100.0) - 2026-12-24

### Added

- [**breaking**] bind IP addresses to DAI devices from the addresses endpoints report, and give static addresses high certainty when confirmed reports support it ([#1402](https://github.com/aicers/review-database/pull/1402))
- [**breaking**] record who was logged on to Windows and Linux hosts and count their logons and sudo use in DAI ([#1398](https://github.com/aicers/review-database/pull/1398))
- [**breaking**] classify devices from what their hosts report, read classification pack format 3, and add reads of host details, installed software and open ports ([#1401](https://github.com/aicers/review-database/pull/1401))
- [**breaking**] give each endpoint that reports its interfaces a DAI device, and merge devices of one machine automatically when it is safe ([#1394](https://github.com/aicers/review-database/pull/1394))
- [**breaking**] create DAI accounts from endpoint logons and keep local accounts separate for each endpoint ([#1393](https://github.com/aicers/review-database/pull/1393))

### Fixed

- leave no DAI rows behind when an operator splits or merges devices during a customer's deletion ([#1399](https://github.com/aicers/review-database/pull/1399))

### Other

- cover DAI endpoint linking and the safety checks of automatic device merges ([#1400](https://github.com/aicers/review-database/pull/1400))

## [0.99.1](https://github.com/aicers/review-database/compare/0.99.0...0.99.1) - 2026-12-23

### Upgrading

- Rows that 0.99.0 wrote to `dai endpoints` are read as they are; no migration
  is needed. With this release, the two endpoint report functions may be
  called, including again for stored reports after a restart.

### Fixed

- keep DAI devices and conflicts unchanged when an endpoint report is processed again ([#1391](https://github.com/aicers/review-database/pull/1391))

## [0.99.0](https://github.com/aicers/review-database/compare/0.98.0...0.99.0) - 2026-12-23

### Upgrading

- The online restore refuses backups made before the tables added in this
  release existed: `dai endpoint reports`, `dai endpoint addresses`,
  `dai endpoints`, `dai endpoint hardware`, `dai host state`,
  `dai host snapshots`, `dai host snapshot parts`, `dai network sites` and
  `dai unknown site addresses`. No migration is needed, and
  `DATABASE_FORMAT_VERSION` stays as it is.
- Both endpoint enrollment approval functions take a new `vdi: bool`.
- Create the customer's deletion job before calling `delete_dai_customer`.
  An approval stores the VDI state even while DAI is off.
- Replacing the network-to-site table of a customer without a stored DAI site
  with an empty one is refused with `NoStoredSite`. Configure DAI first.
- Processing stored endpoint reports again after a restart can still link an
  endpoint that found no match the first time, and can rewrite a conflict's
  times. Do not call the two endpoint report functions until a later release
  fixes this. Rows this release writes stay readable by that release.

### Added

- [**breaking**] tie endpoints to DAI devices by endpoint id and hardware, and take the VDI state when approving an endpoint ([#1384](https://github.com/aicers/review-database/pull/1384))
- [**breaking**] let operators map networks to sites and use the map for endpoint ids in dai_resolve ([#1382](https://github.com/aicers/review-database/pull/1382))
- [**breaking**] return criticality and matched checks in DAI resolve answers, device names in search and earlier owners of identifiers, and look up current device and account names by id ([#1383](https://github.com/aicers/review-database/pull/1383))
- store the latest state tables each endpoint reports to DAI and count the endpoints with recent ones ([#1381](https://github.com/aicers/review-database/pull/1381))

### Fixed

- include subnets with only shared or account-only addresses in DAI subnet coverage ([#1389](https://github.com/aicers/review-database/pull/1389))

### Other

- *(deps)* move attrievent to 0.23.0 so only one review-protocol is built ([#1387](https://github.com/aicers/review-database/pull/1387))

## [0.98.0](https://github.com/aicers/review-database/compare/0.97.0...0.98.0) - 2026-12-23

### Upgrading

- The stored forms of `dai conflicts` rows and of `dai customer settings` rows
  change without a migration, and `DATABASE_FORMAT_VERSION` stays as it is.
  Rows in the earlier forms are not converted, and reading one is an error.
  While one is left, merging devices and the conflict list fail for its
  customer, and `Store::apply_dai_retention` fails for every customer. When
  updating, delete the earlier rows of both tables once, then save each
  customer's DAI settings again.
- The online restore refuses backups made before the tables added in this
  release existed.

### Added

- [**breaking**] store DAI host observations, extractor status and gaps, and let each customer switch the host kinds ([#1380](https://github.com/aicers/review-database/pull/1380))
- [**breaking**] let each customer set how long DAI keeps device and account history ([#1379](https://github.com/aicers/review-database/pull/1379))
- [**breaking**] check DAI devices and report new matches ([#1375](https://github.com/aicers/review-database/pull/1375))
- suggest DAI devices that may be duplicates ([#1374](https://github.com/aicers/review-database/pull/1374))
- [**breaking**] let operators list and settle DAI identifier conflicts, and page a device's change history across merges ([#1373](https://github.com/aicers/review-database/pull/1373))
- [**breaking**] report new services, SSH server versions and accounts' first use of a device in the DAI change feed ([#1370](https://github.com/aicers/review-database/pull/1370))

### Other

- check that a DAI conflict recreated after a machine account is set or removed gets a new id ([#1378](https://github.com/aicers/review-database/pull/1378))

## [0.97.0](https://github.com/aicers/review-database/compare/0.96.0...0.97.0) - 2026-12-23

### Added

- [**breaking**] report the share of active IPs that resolve to a DAI device per site and record in the change feed when it falls below a threshold or recovers ([#1371](https://github.com/aicers/review-database/pull/1371))
- [**breaking**] add tags, an owner and a criticality to DAI devices and refuse merges that would lose differing values ([#1352](https://github.com/aicers/review-database/pull/1352))

## [0.96.0](https://github.com/aicers/review-database/compare/0.95.1...0.96.0) - 2026-12-22

### Added

- [**breaking**] read classification pack format 2 with OS version matching and end-of-support dates ([#1351](https://github.com/aicers/review-database/pull/1351))
- add a per-customer feed of DAI device changes ([#1349](https://github.com/aicers/review-database/pull/1349))

## [0.95.1](https://github.com/aicers/review-database/compare/0.95.0...0.95.1) - 2026-12-22

### Added

- list the customers with device identification on ([#1336](https://github.com/aicers/review-database/pull/1336))

## [0.95.0](https://github.com/aicers/review-database/compare/0.94.0...0.95.0) - 2026-12-20

### Added

- [**breaking**] add accounts and past IPs to DAI resolve answers ([#1333](https://github.com/aicers/review-database/pull/1333))

### Other

- cover shared-IP ownership with pack roles and evidence gaps ([#1331](https://github.com/aicers/review-database/pull/1331))

## [0.94.0](https://github.com/aicers/review-database/compare/0.93.0...0.94.0) - 2026-12-20

### Added

- [**breaking**] add shared-IP candidates and device ownership ([#1328](https://github.com/aicers/review-database/pull/1328))
- [**breaking**] add shared IP declarations and DAI answer certainty ([#1324](https://github.com/aicers/review-database/pull/1324))
- *(dai)* [**breaking**] expose accounts and mark device machine accounts ([#1321](https://github.com/aicers/review-database/pull/1321))
- *(dai)* [**breaking**] bind devices and accounts by RADIUS sessions ([#1317](https://github.com/aicers/review-database/pull/1317))
- *(dai)* [**breaking**] list and label unknown device fingerprints ([#1316](https://github.com/aicers/review-database/pull/1316))

### Fixed

- *(dai)* follow account aliases during concurrent NetBIOS merges ([#1326](https://github.com/aicers/review-database/pull/1326))
- *(dai)* prevent RADIUS references to deleted accounts ([#1323](https://github.com/aicers/review-database/pull/1323))

### Other

- complete DAI certainty and lease expiry coverage ([#1329](https://github.com/aicers/review-database/pull/1329))
- cover fingerprint type and vendor label precedence against overrides and pack conflicts ([#1320](https://github.com/aicers/review-database/pull/1320))
- document the software-product storage contract in the public API ([#1315](https://github.com/aicers/review-database/pull/1315))

## [0.93.0](https://github.com/aicers/review-database/compare/0.92.0...0.93.0) - 2026-12-20

### Added

- [**breaking**] bind DAI devices by DHCPv6 leases ([#1308](https://github.com/aicers/review-database/pull/1308))
- *(dai)* [**breaking**] track device software products and versions ([#1309](https://github.com/aicers/review-database/pull/1309))
- [**breaking**] learn NetBIOS domain realms and merge DAI accounts on confirmed mappings ([#1310](https://github.com/aicers/review-database/pull/1310))
- *(dai)* [**breaking**] infer device roles and fill empty device types from them ([#1307](https://github.com/aicers/review-database/pull/1307))

### Other

- clarify role-derived type conflicts regardless of grade ([#1313](https://github.com/aicers/review-database/pull/1313))

## [0.92.0](https://github.com/aicers/review-database/compare/0.91.0...0.92.0) - 2026-12-19

### Added

- [**breaking**] fill time-series policies into Hog documents and keep selected policies from deletion ([#1306](https://github.com/aicers/review-database/pull/1306))
- [**breaking**] add the WindowClusterNovelty, WindowClusterShift, TimeOfWeekDeviation and TimeSeriesFirstSeen detection models and run WindowOutlier on every trained time-series type ([#1305](https://github.com/aicers/review-database/pull/1305))
- [**breaking**] bind DAI devices and addresses by ARP sender pairs ([#1295](https://github.com/aicers/review-database/pull/1295))
- [**breaking**] let operators override device classifications and recompute them after a pack change ([#1299](https://github.com/aicers/review-database/pull/1299))
- [**breaking**] add DAI accounts with canonical names and logon counts ([#1294](https://github.com/aicers/review-database/pull/1294))
- [**breaking**] infer device type, OS and vendor from DAI observations ([#1296](https://github.com/aicers/review-database/pull/1296))

### Other

- correct service removal and O4/O5 server IP rustdoc ([#1301](https://github.com/aicers/review-database/pull/1301))

## [0.91.0](https://github.com/aicers/review-database/compare/0.90.0...0.91.0) - 2026-12-18

### Added

- [**breaking**] store device classification packs and load their rule tables ([#1293](https://github.com/aicers/review-database/pull/1293))
- [**breaking**] add DAI fingerprints, observed attributes and name sources ([#1283](https://github.com/aicers/review-database/pull/1283))

## [0.90.0](https://github.com/aicers/review-database/compare/0.89.0...0.90.0) - 2026-12-18

### Added

- [**breaking**] receive the new DAI kinds and enable them per customer ([#1281](https://github.com/aicers/review-database/pull/1281))

## [0.89.0](https://github.com/aicers/review-database/compare/0.88.1...0.89.0) - 2026-12-18

### Added

- [**breaking**] support endpoint verdict and first-seen binary detections ([#1280](https://github.com/aicers/review-database/pull/1280))
- [**breaking**] store endpoint conversion results and customer rule packs ([#1267](https://github.com/aicers/review-database/pull/1267))

## [0.88.1](https://github.com/aicers/review-database/compare/0.88.0...0.88.1) - 2026-12-16

### Added

- add the conn_shape and http_request clustering model types ([#1266](https://github.com/aicers/review-database/pull/1266))
- add the dns_query clustering model type ([#1264](https://github.com/aicers/review-database/pull/1264))

## [0.88.0](https://github.com/aicers/review-database/compare/0.87.0...0.88.0) - 2026-12-16

### Added

- [**breaking**] add the tls_sni, http_user_agent and http_url_profile clustering model types ([#1262](https://github.com/aicers/review-database/pull/1262))

## [0.87.0](https://github.com/aicers/review-database/compare/0.86.0...0.87.0) - 2026-12-16

### Added

- [**breaking**] add the raw-event clustering models and v2 prefix clustering model types ([#1260](https://github.com/aicers/review-database/pull/1260))

## [0.86.0](https://github.com/aicers/review-database/compare/0.85.2...0.86.0) - 2026-12-16

### Added

- [**breaking**] add the shell close statement table ([#1258](https://github.com/aicers/review-database/pull/1258))

## [0.85.2](https://github.com/aicers/review-database/compare/0.85.1...0.85.2) - 2026-12-14

### Added

- set a signature source's flag and its indicator list in one transaction ([#1252](https://github.com/aicers/review-database/pull/1252))

## [0.85.1](https://github.com/aicers/review-database/compare/0.85.0...0.85.1) - 2026-12-11

### Fixed

- record Giganto 0.40.1 in the CSV column snapshot ([#1248](https://github.com/aicers/review-database/pull/1248))

## [0.85.0](https://github.com/aicers/review-database/compare/0.84.0...0.85.0) - 2026-12-10

### Added

- [**breaking**] support Siro and flared external services, managed-config apply attempts and managed-secret records ([#1240](https://github.com/aicers/review-database/pull/1240))

## [0.84.0](https://github.com/aicers/review-database/compare/0.83.1...0.84.0) - 2026-12-10

### Added

- [**breaking**] support host detection models and endpoint sensor events ([#1238](https://github.com/aicers/review-database/pull/1238))

## [0.83.1](https://github.com/aicers/review-database/compare/0.83.0...0.83.1) - 2026-12-08

### Fixed

- set measured clustering values for the time-series types ([#1230](https://github.com/aicers/review-database/pull/1230))

### Other

- update shared instruction blocks to 0.7.0 ([#1228](https://github.com/aicers/review-database/pull/1228))
- name the measured clustering values of the time-series types ([#1232](https://github.com/aicers/review-database/pull/1232))

## [0.83.0](https://github.com/aicers/review-database/compare/0.82.0...0.83.0) - 2026-12-07

### Added

- [**breaking**] add indicator list storage and threat feed and agentic attack models ([#1226](https://github.com/aicers/review-database/pull/1226))

## [0.82.0](https://github.com/aicers/review-database/compare/0.81.0...0.82.0) - 2026-12-07

### Added

- [**breaking**] read DNS Answer and TTL triage attributes from structured answer records ([#1224](https://github.com/aicers/review-database/pull/1224))

## [0.81.0](https://github.com/aicers/review-database/compare/0.80.1...0.81.0) - 2026-12-06

### Added

- [**breaking**] resolve DAI sites from sensors and read devices by id ([#1222](https://github.com/aicers/review-database/pull/1222))

## [0.80.1](https://github.com/aicers/review-database/compare/0.80.0...0.80.1) - 2026-12-06

### Added

- add the WindowOutlier pcap_sessions operator value ([#1220](https://github.com/aicers/review-database/pull/1220))
- *(signature)* validate proposed snapshots before commit ([#1217](https://github.com/aicers/review-database/pull/1217))

### Other

- unify transactional contention detection and retries ([#1200](https://github.com/aicers/review-database/pull/1200))
- *(tables)* share allocation key codec and move allocator tests into sibling modules ([#1204](https://github.com/aicers/review-database/pull/1204))

## [0.80.0](https://github.com/aicers/review-database/compare/0.79.1...0.80.0) - 2026-12-05

### Added

- [**breaking**] store operator-set host-to-host addresses on nodes ([#1214](https://github.com/aicers/review-database/pull/1214))

## [0.79.1](https://github.com/aicers/review-database/compare/0.79.0...0.79.1) - 2026-12-03

### Fixed

- record Giganto 0.39.0's HTTP columns in the CSV column snapshot ([#1210](https://github.com/aicers/review-database/pull/1210))

## [0.79.0](https://github.com/aicers/review-database/compare/0.78.0...0.79.0) - 2026-12-03

### Added

- [**breaking**] add the senta endpoint IP history table ([#1207](https://github.com/aicers/review-database/pull/1207))

## [0.78.0](https://github.com/aicers/review-database/compare/0.77.0...0.78.0) - 2026-12-02

### Added

- [**breaking**] read triage attributes of Sysmon 4/16/255, AMSI and ETW events ([#1205](https://github.com/aicers/review-database/pull/1205))

### Other

- update shared instruction blocks to 0.6.6 ([#1198](https://github.com/aicers/review-database/pull/1198))

## [0.77.0](https://github.com/aicers/review-database/compare/0.76.0...0.77.0) - 2026-11-29

### Added

- [**breaking**] add the ARP/DHCP mismatch and rogue DHCP server models and ARP triage attributes ([#1195](https://github.com/aicers/review-database/pull/1195))

## [0.76.0](https://github.com/aicers/review-database/compare/0.75.0...0.76.0) - 2026-11-28

### Other

- *(deps)* [**breaking**] move review-protocol to 0.37.0 ([#1191](https://github.com/aicers/review-database/pull/1191))

## [0.75.0](https://github.com/aicers/review-database/compare/0.74.0...0.75.0) - 2026-11-27

### Added

- [**breaking**] add the process command line clustering types, endpoint scopes and record-filter report storage ([#1187](https://github.com/aicers/review-database/pull/1187))

## [0.74.0](https://github.com/aicers/review-database/compare/0.73.0...0.74.0) - 2026-11-27

### Added

- [**breaking**] add active query answers to DAI reads ([#1184](https://github.com/aicers/review-database/pull/1184))
- [**breaking**] add DAI active query settings, target selection and round storage ([#1180](https://github.com/aicers/review-database/pull/1180))

### Fixed

- treat an active query round at the stored query time as stale ([#1183](https://github.com/aicers/review-database/pull/1183))

## [0.73.0](https://github.com/aicers/review-database/compare/0.72.0...0.73.0) - 2026-11-26

### Added

- [**breaking**] add the ET and Sigma signature detection models and signature rule source storage ([#1178](https://github.com/aicers/review-database/pull/1178))

## [0.72.0](https://github.com/aicers/review-database/compare/0.71.1...0.72.0) - 2026-11-26

### Added

- approve a new enrollment attempt of an already enrolled endpoint ([#1174](https://github.com/aicers/review-database/pull/1174))

### Other

- [**breaking**] refuse backups that lack a column family of the current format ([#1173](https://github.com/aicers/review-database/pull/1173))

## [0.71.1](https://github.com/aicers/review-database/compare/0.71.0...0.71.1) - 2026-11-26

### Added

- refuse endpoint detection events of a deleted or mismatched customer ([#1164](https://github.com/aicers/review-database/pull/1164))

### Other

- stamp arrival only when a record is written ([#1167](https://github.com/aicers/review-database/pull/1167))

## [0.71.0](https://github.com/aicers/review-database/compare/0.70.0...0.71.0) - 2026-11-26

### Added

- [**breaking**] support endpoint detection events and treat endpoint subject IPs as host addresses ([#1160](https://github.com/aicers/review-database/pull/1160))

### Fixed

- *(deps)* [**breaking**] move review-protocol to 0.34.0 ([#1163](https://github.com/aicers/review-database/pull/1163))

## [0.70.0](https://github.com/aicers/review-database/compare/0.69.0...0.70.0) - 2026-11-25

### Added

- [**breaking**] index detection events by arrival order and read them in that order ([#1159](https://github.com/aicers/review-database/pull/1159))
- [**breaking**] replace the result JWS of an approved senta enrollment ([#1158](https://github.com/aicers/review-database/pull/1158))
- [**breaking**] rename the [csv] time_intervals setting to slot_sizes ([#1157](https://github.com/aicers/review-database/pull/1157))
- [**breaking**] rename network lists to exclusion list and watchlist, store Hog exclusion counts, and remove triage-policy exclusion ([#1147](https://github.com/aicers/review-database/pull/1147))

## [0.69.0](https://github.com/aicers/review-database/compare/0.68.0...0.69.0) - 2026-11-25

### Added

- [**breaking**] filter header-less time-series events by their policy's sensors and record the cluster count at training ([#1155](https://github.com/aicers/review-database/pull/1155))
- count an extranet network inside an intranet as outside the customer ([#1152](https://github.com/aicers/review-database/pull/1152))
- add DAI resolve, device list, detail, search and collection status reads ([#1148](https://github.com/aicers/review-database/pull/1148))
- add DAI device import, merge, split, state change and service removal ([#1146](https://github.com/aicers/review-database/pull/1146))
- apply pending DAI observations to devices and bindings with device retention and customer deletion ([#1140](https://github.com/aicers/review-database/pull/1140))
- collect DAI unregistered range days and list candidate ranges with ignore and unignore ([#1139](https://github.com/aicers/review-database/pull/1139))
- [**breaking**] store DAI observations with read cursors, restore generations and retention ([#1132](https://github.com/aicers/review-database/pull/1132))
- [**breaking**] add DAI customer settings, sites and sensor site history, keep time series generation policies within one site and remove the hosts table ([#1131](https://github.com/aicers/review-database/pull/1131))
- [**breaking**] add senta endpoint trust-state, document, enrollment and command tables with deletion-guarded transactions and list endpoint ids in customer data deletion jobs ([#1123](https://github.com/aicers/review-database/pull/1123))
- add senta endpoint observation tables for the active list, Giganto entries, document results, status reports, events and losses ([#1122](https://github.com/aicers/review-database/pull/1122))
- [**breaking**] add twelve IP-unit time-series types, check timeseries training definitions against them and fill detector source_sensors ([#1118](https://github.com/aicers/review-database/pull/1118))
- [**breaking**] replace sampling policies with time-series generation policies checked at save ([#1117](https://github.com/aicers/review-database/pull/1117))

### Fixed

- conflict-check the existing gaps a DAI catch-up skip relies on ([#1138](https://github.com/aicers/review-database/pull/1138))

### Other

- keep owned-network test data within private and documentation ranges ([#1154](https://github.com/aicers/review-database/pull/1154))
- delete a DAI customer's bindings and evidence per address under the IP state lock ([#1145](https://github.com/aicers/review-database/pull/1145))
- cover model read failures on the creating write paths ([#1110](https://github.com/aicers/review-database/pull/1110))

## [0.68.0](https://github.com/aicers/review-database/compare/0.67.0...0.68.0) - 2026-11-23

### Added

- [**breaking**] complete REconverge detection model sections by clustering model type and re-complete applied documents when a run changes the type ([#1108](https://github.com/aicers/review-database/pull/1108))
- [**breaking**] store clustering model format 3 with model type, training read and detection model states ([#1107](https://github.com/aicers/review-database/pull/1107))
- [**breaking**] check training definitions by clustering model type and fix the log kind once a model exists ([#1106](https://github.com/aicers/review-database/pull/1106))
- [**breaking**] add the clustering model type catalog and the LabelDbMatch and FarOutlier properties ([#1105](https://github.com/aicers/review-database/pull/1105))

### Other

- cover concurrent first insertion of detection events ([#1102](https://github.com/aicers/review-database/pull/1102))
- cover a committed key move through update_with_transaction ([#1103](https://github.com/aicers/review-database/pull/1103))

## [0.67.0](https://github.com/aicers/review-database/compare/0.66.0...0.67.0) - 2026-11-22

### Added

- record engine config revisions with history and stop reusing node ids ([#1093](https://github.com/aicers/review-database/pull/1093))
- [**breaking**] store detection events in place of per-kind events and port filtering and triage scoring ([#1094](https://github.com/aicers/review-database/pull/1094))
- add detection model properties and engine document completion ([#1091](https://github.com/aicers/review-database/pull/1091))
- [**breaking**] rename the training event kind to raw event kind and add a log kind ([#1090](https://github.com/aicers/review-database/pull/1090))
- [**breaking**] add entry ids and item readers to the allowlist and blocklist ([#1089](https://github.com/aicers/review-database/pull/1089))

## [0.66.0](https://github.com/aicers/review-database/compare/0.65.0...0.66.0) - 2026-11-22

### Added

- [**breaking**] require a fresh install for database format 0.63.0 ([#1088](https://github.com/aicers/review-database/pull/1088))

### Other

- update shared instruction blocks to 0.6.4 ([#1086](https://github.com/aicers/review-database/pull/1086))
- update shared instruction blocks to 0.6.3 ([#1077](https://github.com/aicers/review-database/pull/1077))

## [0.65.0](https://github.com/aicers/review-database/compare/0.64.0...0.65.0) - 2026-11-21

### Changed

- **BREAKING**: The public API uses `jiff` in place of `chrono`. Every
  `DateTime<Utc>` or `NaiveDateTime` field, parameter and return type is now
  `jiff::Timestamp`, or `Option<jiff::Timestamp>` where it is optional, and
  `RetentionBound.max_age` is a `jiff::SignedDuration`. Field names are
  unchanged. Public structs that are not stored, such as `Node`,
  `tables::Cluster` and `Statistics`, serialize their timestamps in jiff's
  default RFC 3339 form (`…Z`).
- **BREAKING**: The database format is 0.62. `migrate_data_dir` converts a 0.61
  database by rewriting every timestamp stored as a chrono string as an `i64`
  count of Unix-epoch nanoseconds; a value outside 1677-09-21 to 2262-04-11 is
  stored saturated to the nearer end. There is no migration back, so an earlier
  release cannot open a 0.62 database: to go back, restore a copy of the
  database taken before the upgrade and set both `VERSION` files to `0.61.0`.
  Online restore rejects a backup taken in format 0.61.

### Added

- `review_database::timestamp` converts between `jiff::Timestamp` and `i64`
  nanoseconds (`to_i64_nanos`, `from_i64_nanos`, `TimestampError`).

## [0.64.0] - 2026-11-18

### Changed

- **BREAKING**: Bumped `jiff` to 1.0. The `jiff` types in this crate's public
  API, such as the `time` fields of the event types and the argument of
  `EventDb::remove_before`, are now jiff 1 types, so a crate that names them
  must use jiff 1 as well. `structured::Element::DateTime`, from `structured`
  0.17, still carries jiff 0.2's `civil::DateTime`. Updated review-protocol to
  `0.27.0`, taken from `https://github.com/aicers/review-protocol.git` at that
  tag instead of tag `0.26.0`; it also moves to jiff 1, and the re-exported
  `review_database::ThreatLevel` is now the type from that release. The
  storage format is unchanged, so there is no migration.

## [0.63.0] - 2026-11-14

### Changed

- **BREAKING**: `get_top_time_series_of_cluster` and
  `get_top_time_series_of_model` take `TimeSeriesRange` instead of separate
  start and end bounds. Use `Between` for inclusive optional bounds or
  `Latest` for a window relative to the latest stored value. Queries no longer
  apply a default two-hour window, and cluster queries return only stored
  points without filling vacant slots.
- **BREAKING**: `InvalidEvent` has a new `Iteration` variant; downstream
  exhaustive matches must handle it.
- **BREAKING**: Updated `structured` to 0.17, which uses Apache Arrow 57.3.2
  instead of Arrow 56. The `structured` types in this crate's public API, such
  as `ColumnStatistics`, `Description`, `Element` and `NLargestCount`, are now
  the types from that release, so a crate that passes them to or from this
  crate must use `structured` 0.17 as well. Arrow 57.3.2 fixes the
  out-of-bounds read on RunEndEncoded arrays in `arrow-data` 56.2.1
  (RUSTSEC-2026-0442).
- **BREAKING**: Updated review-protocol to `0.26.0`, taken from
  `https://github.com/aicers/review-protocol.git` at that tag instead of tag
  `0.24.0`. The re-exported `review_database::ThreatLevel` is now the type from
  that release, so a crate that also depends on `review-protocol` directly must
  use the same Git source and tag for its `ThreatLevel` to be interchangeable
  with this crate's.

### Fixed

- `EventIterator` reports RocksDB iteration errors and stops instead of
  silently ending iteration.
- `TorExitNode::replace_all` reports RocksDB iteration errors without
  committing a partial replacement.
- Malformed database records now return errors instead of being misinterpreted,
  skipped, counted as valid, or causing a panic. Prefix-based deletion also
  removes malformed records.

## [0.62.0] - 2026-11-08

### Added

- `EventKind` implements `Hash`, so it can key a `HashMap` such as the counter
  `Event::count_kind` fills.

### Changed

- **BREAKING**: `EventFilter::new` takes `kinds` as `Option<Vec<EventKind>>`
  instead of `Option<Vec<String>>`, and an event matches when its own
  `EventKind` is in the list. `EventFilter::moderate_kinds`, which expanded
  kind names into display labels, is removed. `kinds` no longer selects
  `HttpThreat` events by their attack kind: `EventKind::HttpThreat` selects
  every `HttpThreat` event.
- **BREAKING**: `Event::count_kind` counts into `HashMap<EventKind, usize>`, one
  bucket per kind, instead of `HashMap<String, usize>` keyed by display label.
  Blocklist kinds are no longer merged into one `"Blocklist"` bucket, and
  `HttpThreat` events are no longer split by attack kind. The keys can be
  passed back as `kinds` to select the events counted under them.

### Fixed

- A `kinds` filter selects only events of the listed kinds. Words shared
  between kind names used to pull in other kinds as well: FTP Plain Text also
  selected LDAP Plain Text, Blocklist Conn selected both Tor kinds, and Tor
  Connection and Tor Connection (Conn) could not be selected apart. Some kinds,
  such as Unusual Destination Pattern, could not be selected at all.

## [0.61.0] - 2026-10-30

### Added

- `Agent::run_as_root` is the operator's applied switch for running a Sensor as
  root, `false` by default.
- `Agent::run_as_root_draft` is an unapplied change to that switch, with the
  semantics of `Agent::draft`: `None` means no change is pending, and applying
  the node copies `Some(v)` into `run_as_root` and clears it to `None`.
- `Agent::privilege_profile` is the privilege profile the host last confirmed
  applied, as its serialized name, and `None` for an agent whose package
  declares no profiles and for one never confirmed.
- `OperationAttempt::privilege_profile` is the profile name the attempt's sends
  carry, stored verbatim; an attempt carries one only under an install or an
  update, and `Table<OperationAttempt>::upsert` refuses it under any other
  action.
- `InstallIntent::run_as_root` is whether the operator asked for the Sensor to
  run as root; a resubmission under the same request key with a different switch
  is refused as `RequestKeyError::RequestKeyReused`, and every digest computed
  for a request not asking for root is unchanged.

### Changed

- **BREAKING**: Bumped the database format to `0.61.0` (the database format
  marker, not a crate version). The migration from `0.60.x`, and through the
  earlier steps from every older supported format, gives every agent
  `run_as_root = false` with no draft and no profile, gives every operation
  attempt no profile, and adds the empty `format 0.61` column family. Nothing
  else in the store changes, and an interrupted run can be retried. A backup
  taken before the migration is refused by `Store::restore_from_backup` and
  `Store::restore_from_latest_backup`, and is restored offline with
  `backup::restore_states_offline` followed by `write_version_markers`. `Agent`,
  `OperationAttempt` and `InstallIntent` gained public fields, which breaks
  struct literals.
- **BREAKING**: Updated review-protocol to `0.24.0`, taken from
  `https://github.com/aicers/review-protocol.git` at that tag instead of tag
  `0.23.0`. The re-exported `review_database::ThreatLevel` is now the type from
  that release, so a crate that also depends on `review-protocol` directly must
  use the same Git source and tag for its `ThreatLevel` to be interchangeable
  with this crate's.

## [0.60.1] - 2026-10-29

### Fixed

- `Store::restore_from_backup`, `Store::restore_from_latest_backup` and
  `backup::restore` refuse a backup whose database format is not the current
  one, such as one taken before the `0.60.0` or `0.52.0` migration, and leave
  the open database in place and serving. They used to restore it over
  `states.db` and then fail to reopen it with "Column families not opened",
  after which every use of the `Store` panicked and the next `Store::new` failed
  as well. A backup taken at another format is restored with
  `backup::restore_states_offline` followed by `write_version_markers`. They now
  also refuse a backup id that does not exist, and a latest restore when there
  are no backups, before closing the database, which these used to leave closed.
  The latest restore checks only the latest backup and never falls back to an
  older one.

## [0.60.0] - 2026-10-29

### Changed

- **BREAKING**: Bumped the database format to `0.60.0` (the database format
  marker, not a crate version). The migration from `0.59.x`, and through the
  earlier steps from every older supported format, deletes the `data sources`
  column family and every row in it. Those rows survive only in backups taken
  before the migration; such a backup can be restored with
  `backup::restore_states_offline` followed by `write_version_markers` naming
  the format the backup was taken at, for use with a `0.59.x` build, not with
  `Store::restore_from_backup` or `Store::restore_from_latest_backup`. Nothing
  else in the store changes, and an interrupted run can be retried.

### Removed

- **BREAKING**: Removed data sources: `Store::data_source_map`, `DataSource`,
  `DataType` and `DataSourceUpdate` no longer exist.

## [0.59.0] - 2026-10-28

### Added

- `Table<CustomerDataDeletionJob>::give_up` writes a job whole, as `update`
  does, when giving up on hosts: the abandoned hosts, which keep every host
  already given up, the service results with the retry's status reset, and
  the policy IDs, in one write. It refuses a stale job, and service results
  whose services or host FQDNs differ from the stored job's at any position.
- `CustomerDataDeletionJob::new` creates a job with no policy IDs and no
  abandoned hosts.

### Changed

- **BREAKING**: `CustomerDataDeletionService::DataStore` records the deletion of
  a customer's data in the Data Store; its result names the Data Store's server
  name, `<instance:03>.giganto.<hostname>`, as its only host FQDN.
  `CustomerDataDeletionService::ModuleRemoval` records the uninstall of the
  modules installed on one of the customer's hosts, one result per host, which
  names that host as its only host FQDN. An exhaustive match on
  `CustomerDataDeletionService` must handle the new variants.
- **BREAKING**: `CustomerDataDeletionJob` has `periodic_time_series_ids`, the
  decimal IDs of the sampling policies whose periodic time series the Data Store
  deletes, kept with the job because the policies are removed in the Review
  stage, and `abandoned_hosts`, the hosts a System Administrator gave up on,
  sorted, without duplicates, and each a host FQDN of the job's `Review` result.
  `add_service` and `update_service` leave both unchanged, and `update` compares
  and writes them with the results; it refuses abandoned hosts that break those
  rules. A struct literal of `CustomerDataDeletionJob` must name both fields, or
  be replaced by `CustomerDataDeletionJob::new`.
- A customer deletion job's `Review` result may have no host FQDN, for a
  customer with no node left that still has records in the Central Manager.
- **BREAKING**: Bumped the database format to `0.59.0` (the database format
  marker, not a crate version). The migration from `0.58.x`, and through the
  earlier steps from every older supported format, rewrites every stored
  customer deletion job with no periodic time series IDs and no abandoned
  hosts. Other tables are not changed. An interrupted run can be retried.

## [0.58.0] - 2026-10-28

### Added

- `Store::remove_customer_unsupervised_records` removes every Unsupervised
  Engine model and training definition of a customer, with everything stored
  for them, for the customer's deletion. Unlike `Store::delete_model` and
  `Store::remove_training_definition`, it removes models and definitions that
  name each other's indicators. It refuses with a `RemovalRefused` while an
  engine document still names one of the models or a run concerning one of
  them is active, which cannot happen once the customer's nodes are removed,
  and while an engine document or another customer's training definition
  names one of the models' indicators, which can happen after that too. It
  can be called again once the references are removed, and continues where
  it stopped.

### Changed

- **BREAKING**: An engine instance's detector ids are never reused, also after
  the engine is removed and installed again on the same host.
  `EngineInstanceState` has `last_detector_id`, the highest detector id any
  document of the instance has named, kept under the instance's agent lookup
  key, `<agent_key>.<hostname>`, so that it outlives the removal of the agent
  and of its node. `NodeTable::update_with_engine_documents` refuses, with the
  new `EngineDocumentError::DetectorIdRetired`, a document naming an id at
  most `last_detector_id` that neither stored document of the instance names.
  The engine keeps a detector's state under its id, and a new detector given
  a removed one's id inherited it.
- **BREAKING**: Bumped the database format to `0.58.0` (the database format
  marker, not a crate version). The migration from `0.57.x`, and through the
  earlier steps from every older supported format, creates the column family
  of the detector id marks and gives every stored engine instance on a node
  with a hostname the mark of its agent lookup key: the highest detector id
  its applied and pending documents name, or 0. Other tables are not changed.
  An interrupted run can be retried.

## [0.57.0] - 2026-10-27

### Added

- A sampling policy is now a draft until it is fixed. A draft's definition
  (kind, interval, period, offset, source and destination IP, `node` and
  column) and name can change; `IndexedTable<SamplingPolicy>::fix` makes it
  `PolicyState::Fixed`, after which only its name can change, and nothing
  makes it a draft again. A new policy is inserted with
  `IndexedTable<SamplingPolicy>::insert`, which takes a `NewSamplingPolicy`
  with its customer and stores it as an unassigned draft.
- `IndexedTable<SamplingPolicy>::assign` assigns a fixed policy to a Time
  Series Generator agent of its customer, provided its `node` is the sensor
  name of one of the customer's sensors, recording the generator's
  `giganto_name` as the policy's Data Store, or unassigns it; it can fix a
  draft in the same step. `Store::sampling_policies_assigned_to` lists the
  policies assigned to a generator. Removing a generator's agent leaves its
  policies unassigned.
- `Store::sampling_policy_uses` lists what uses a sampling policy: the
  timeseries training definitions, the detectors of timeseries models and the
  timeseries models that name its ID as a source. While a policy is in use it
  cannot be unassigned, can be reassigned only to a generator with the same
  Data Store, and cannot be deleted. Refusals are `SamplingPolicyError`s.
- `IndexedTable<SamplingPolicy>::remove_unused` deletes a sampling policy
  that is not in use, and `remove_customer_policies` deletes every policy of
  a customer, for the customer's deletion.

### Changed

- **BREAKING**: `SamplingPolicy` no longer has `immutable`, and has
  `customer_id`, `state`, `assignee` and `data_store`; `SamplingPolicyUpdate`
  no longer has `immutable`, and an update that changes a fixed policy's
  definition is refused. The table `Store::sampling_policy_map` returns no
  longer offers `put`, `put_with_transaction`, `deactivate`, `remove` or
  `remove_with_transaction`: insert with `insert`, and delete with
  `remove_unused`. A sampling-policy ID is no longer reused once its policy
  is deleted, because the Data Store and the Time Series Generator keep a
  policy's time series and checkpoint under its ID, and a new policy given
  the old ID inherited both. A deleted policy's name can be used again, under
  a new ID. The other indexed tables still reuse freed IDs.
- **BREAKING**: `Model` has `trained_sources`, the sources of the training
  definition that produced its current classifier, and `TrainedWith` has the
  `sources` it is written from.
- **BREAKING**: Bumped the database format to `0.57.0` (the database format
  marker, not a crate version). The migration from `0.56.x`, and through the
  earlier steps from every older supported format, retires every
  sampling-policy ID freed before the upgrade, so the next policy inserted
  takes an ID never used before. It makes every stored sampling policy fixed
  and unassigned, with no Data Store, and gives one whose `node` is the
  sensor name of a customer's sensor that customer, and any other none. It
  gives a stored timeseries model the sources of its training definition,
  and every other model none. Other tables are not changed. An interrupted
  run can be retried.
- Updated review-protocol to 0.23.0.

## [0.56.0] - 2026-10-23

### Added

- `Store::system_log_collector_map` returns a `SystemLogCollectorTable` over a
  new table holding one `SystemLogCollector` per host — the host's
  operational-log collector instance, the install request keys used for it,
  its installed build, its chosen Data Store, its configuration and the last
  install refusal — with lookups by host and by host and instance, an atomic
  install-key append, and setters, one of them conditional on the stored Data
  Store; pruning an operation attempt also drops its key from these rows.

### Changed

- **BREAKING**: Bumped the database format to `0.56.0` (the database format
  marker, not a crate version). The migration from `0.55.x`, and through the
  earlier steps from every older supported format, creates the empty column
  family of the system log collectors table and changes nothing else in the
  store. An interrupted run can be retried.

## [0.55.0] - 2026-10-23

### Added

- `Store::replace_model` inserts a model trained by a run, or gives the model
  of the same name a new classifier. It takes the decoded model, the owner
  (`ModelOwner`: a customer ID and the engine instance, `ModelInstance`), the
  time the run succeeded and the run that trained it (`TrainedWith`: its run
  ID and exact training definition text), and returns a `ReplacedModel` with
  the model's ID and whether it was inserted. Replacing a model keeps its ID,
  owner, method and event kind, and refuses any other; its current batch
  information, scores, clusters, column statistics, CSV column extras, time
  series and outliers become its previous training result, and its record's
  `previous` summary (`PreviousTraining`) keeps the time, version, run ID and
  definition of the training replaced. A model using the `Distribution`
  method, or a new model whose name is empty, longer than 255 bytes, or
  contains `..`, `/`, `\`, a control character or one of `:<>|*?"`, is
  refused.
- `Store::previous_training_results` returns `PreviousTrainingResults`, a
  read-only view of every model's previous training result, with the same
  table types as the `Store` methods of the same names.
- `Store::update_clusters` applies a model's cluster updates once per
  classification: a repeated call for the classification ID already applied
  returns `false` and changes nothing.
- `EventDb::put_unless_stored` stores an event unless the same event is
  already stored, returning a `PutOutcome`: `Stored` with its key,
  `AlreadyStored`, or `Rejected` with the reason for an event that can never
  be stored. Only a database failure is an error.
- `NodeTable::update_with_engine_documents` updates a node as
  `NodeTable::update` does and, in the same transaction, stores the references
  of the engine documents of its Unsupervised Engine agents, given as
  `EngineDocumentWrite`s: for each detector (`EngineDetectorRef`), its ID,
  model, sources and indicator, for the applied (`config`) and pending
  (`draft`) document (`EngineDocumentRefs`). It refuses, with an
  `EngineDocumentError` and changing nothing, a model that does not exist or
  belongs to another instance, a model or detector ID repeated in one
  document, an indicator that does not exist, an agent key that is not an
  Unsupervised Engine agent of the node or is listed twice, a kind change to
  or from Unsupervised, a changed `draft` or `config` without its
  references, and references of a `draft` or `config` that is no longer the
  stored one.
- `Store::engine_instance_state` and `Store::engine_instance_states` return an
  engine instance's references and stopped state (`EngineInstanceState`), and
  `Store::model_users` returns the detectors whose applied or pending document
  names a model (`ModelUse`).
- `Store::set_detector_status` stores the last status a detector of an engine
  instance reported (`DetectorStatus`, with `DetectorState`, `RoundOutcome`,
  `DetectorSourceStatus` and `SourceState`), and `Store::detector_statuses`
  returns an instance's statuses ordered by detector ID. Writing an instance's
  references drops the statuses of detectors neither document names.
- `Store::set_engine_instance_stopped` records whether an engine instance is
  stopped. Stopping an instance also fails its active model runs.
- Training definitions (`TrainingDefinition`), the settings each Unsupervised
  Engine model is trained from, share one name namespace with models.
  `Store::insert_training_definition` stores one (`NewTrainingDefinition`, with
  its `ModelMethod`) for an Unsupervised Engine instance of the customer of the
  instance's node; `Store::update_training_definition` replaces its settings
  (`TrainingDefinitionUpdate`) between runs, keeping its method and event kind
  once its model exists; `Store::remove_training_definition` removes one that
  has no model and no active run, with its runs; and
  `Store::training_definition` and `Store::training_definitions` read them.
  `Store::training_definition_state` returns a definition's
  `TrainingDefinitionState`.
- Model runs (`ModelRun`, identified by a `RunId`, with a `RunKind` and a
  `RunState`) train or clone models, at most one at a time on each engine
  instance. `Store::start_training_run` requests a training of a definition
  and returns a `StartedTrainingRun` with the definition text to relay;
  `Store::start_clone_run` requests a clone of a model into a new definition,
  reserving its name; `Store::report_run` records the `ReportedRunState` an
  engine reports; `Store::fail_run` fails a run; and `Store::complete_run`
  accepts a run's uploaded model, inserting or replacing it and recording on
  it the definition the run trained with. A clone that fails or is cancelled
  frees its target name. `Store::reconcile_runs` fails the runs an instance no
  longer reports after it reconnects and returns, in a `RunReconciliation`,
  the reported runs it has to cancel. `Store::model_run`, `Store::model_runs`
  and `Store::active_run` read runs.
- Training definition and model run writes, model deletes and assigns, and
  model indicator writes refuse, changing nothing, with a `TrainingError`
  (with `FixedField` and `Referrer`) naming what they refused.
- Removing an agent through `NodeTable::update`,
  `NodeTable::update_with_engine_documents` or `NodeTable::remove` removes its
  engine references, detector statuses and stopped state, fails the model runs
  its instance performs and the clone runs creating a training definition on
  it, and leaves its models and training definitions with no instance.
- `Store::assign_model` gives a model with no instance, and its training
  definition, an Unsupervised Engine instance of the model's customer.
  `Store::detach_engine_instance` detaches the runs, models and training
  definitions of an engine instance whose agent row is already gone, as
  removing the agent does. `Store::engine_instance_owns_models` returns the
  names of the models and training definitions of an instance, and
  `Store::source_references` returns the engine detectors and training
  definitions that list given sources (`SourceReference`, naming each holder
  with a `Referrer`). `Store::insert_model_indicator`,
  `Store::update_model_indicator` and `Store::remove_model_indicators` write
  model indicators, refusing to change or remove one that an engine document
  or a training definition names, and to move one to another model.

### Changed

- **BREAKING**: `NodeTable::update` refuses, with an `EngineDocumentError`, a
  change of the `config`, `draft` or kind of an Unsupervised Engine agent;
  `NodeTable::update_with_engine_documents` writes engine documents.
- `NodeTable::remove` removes the node, its agents and its external services
  in one transaction, so a failure changes nothing, and the lists of agents
  and external services it could not remove are always empty.
- **BREAKING**: Models are in format 2. `Model` and `Digest` carry the event
  kind the model was trained on, `event_kind`, in place of `data_source_id`,
  and `Model::from_serialized` refuses format 1.
- **BREAKING**: `ModelDigest` gains `event_kind`, `customer_id`, `instance`,
  `trained_at`, `trained_run_id`, `trained_definition`,
  `classifier_generation`, `previous` and `clusters_applied`, and loses
  `data_source_id`.
- **BREAKING**: `Store::delete_model` refuses, with a `TrainingError`, a model
  an engine document names, a model with an active run, and a model one of
  whose indicators an engine document or another model's training definition
  names. It also removes the model's training definition and runs, its
  previous training result and every classifier file of the model, and
  removes the model and all its records in one transaction.
- **BREAKING**: Bumped the database format to `0.55.0`. The migration
  from `0.53.x` and `0.54.x`, and through the earlier steps from every older
  supported format, removes every stored model, all of its records and its
  classifier files, and creates the empty column families of the previous
  training results, the engine instances, the training definitions and the
  model runs; nothing else in the store changes, and an interrupted run can be
  retried. The migration cannot be rolled back by a snapshot of the states
  database: a model restored from one has no classifier file and has to be
  deleted.
- `Store::load_model_by_name` returns the model's stored scores instead of
  empty scores.
- Repeating identical `Table<ColumnStats>::insert_column_statistics` or
  `Table<TimeSeries>::add_time_series` calls succeeds and leaves the rows as
  the first call did, instead of failing.
- `Store::update_model` writes each upload's classifier to a new file and
  switches the model to it in the same commit that stores the upload's record,
  batch information and scores, instead of overwriting the classifier file
  after the record was stored. It refuses an upload whose ID, method or event
  kind is not the stored model's.

### Fixed

- `Store::update_model` stores the uploaded `classification_id`; it kept the
  one the model was added with.

### Removed

- **BREAKING**: Removed `Store::add_model`; `Store::replace_model` creates
  models.
- **BREAKING**: The table-level model writers — `add_model`, `update`,
  `update_model` and `delete_model` on `IndexedTable<ModelDigest>`, and its
  generic `put`, `put_with_transaction`, `remove`, `remove_with_transaction`,
  `deactivate` and `update_with_transaction` —
  `Table<Cluster>::update_clusters`, and `insert` and `remove` on
  `Table<ModelIndicator>` are no longer public.
  `Table<ModelIndicator>::update` was removed; use
  `Store::update_model_indicator`.

## [0.54.0] - 2026-10-22

### Changed

- **BREAKING**: `AgentKind` gains `LogCollector`, the kind of the log collector
  (REproduce), deployed from the `reproduce` package. An exhaustive match on
  `AgentKind` must handle the new variant.

## [0.53.0] - 2026-10-18

### Added

- `Store::network_lists_map` returns a `NetworkListTable` over a new table
  holding one `NetworkListSet` per customer ID: the customer's allowlist and
  blocklist, each a list of `NetworkListEntry` (a name and a
  `HostNetworkGroup`), with the writer's revision and the time of the last
  write. `replace` stores both lists atomically, refuses a lower revision with
  `NetworkListReplaceOutcome::Stale` and returns the replaced set with
  `Written`; `remove` returns the removed set.

### Changed

- **BREAKING**: Bumped the database format to `0.53.0`. The migration
  from `0.52.x`, and through the earlier steps from every older supported
  format, creates the empty column family of the network lists table and
  changes nothing else in the store. An interrupted run can be retried.

## [0.52.0] - 2026-10-18

### Changed

- **BREAKING**: `EventFilter::new` no longer takes the `customers` parameter,
  and events can no longer be filtered by a customer's network ranges.
- **BREAKING**: Networks no longer carry tag IDs: `Network::new` and
  `NetworkUpdate::new` no longer take them, and `Network::tag_ids` and
  `IndexedTable<Network>::remove_tag` no longer exist.
- **BREAKING**: Bumped the database format to `0.52.0`. The migration
  — from `0.50.x` and `0.51.x`, and through the earlier steps from every older
  supported format — deletes the `access_tokens`, `accounts`, `allow networks`,
  `block networks`, `customers` and `filters` column families and every row in
  them, together with the stored network tags. Those rows survive only in
  backups taken before the migration; such a backup can be restored with
  `backup::restore_states_offline` followed by `write_version_markers` naming
  the format the backup was taken at, for use with a `0.51.x` build, not with
  `Store::restore_from_backup` or `Store::restore_from_latest_backup`. Nothing
  else in the store changes, and an interrupted run can be retried.

### Removed

- **BREAKING**: Removed accounts, access tokens and saved filters:
  `Store::account_map`, `Store::access_token_map`, `Store::filter_map`,
  `types::Account`, `AccessToken`, `Filter`, `FilterValue`, `PeriodForSearch`,
  `event::FilterEndpoint` and `event::Id` no longer exist.
- **BREAKING**: Removed the account policy API: `Store::init_account_policy`,
  `Store::update_account_policy`, `Store::account_policy`, `AccountPolicy` and
  `AccountPolicyUpdate` no longer exist.
- **BREAKING**: Removed customers: `Store::customer_map`, `Customer`,
  `CustomerNetwork` and `CustomerUpdate` no longer exist.
  `Store::customer_networks_map` holds the networks each customer owns.
- **BREAKING**: Removed allow and block networks: `Store::allow_network_map`,
  `Store::block_network_map`, `AllowNetwork`, `AllowNetworkUpdate`,
  `BlockNetwork` and `BlockNetworkUpdate` no longer exist.
- **BREAKING**: Removed network tags: `Store::network_tag_set` and
  `CustomerTagSet` no longer exist. Event and workflow tags are unchanged.
- **BREAKING**: Removed `InternalNetworks::Shared`; use
  `InternalNetworks::PerSensor`.

## [0.51.0] - 2026-10-15

### Changed

- **BREAKING**: Replaced `From<ExclusionReason>` with `TryFrom<ExclusionReason>`
  for `TriageExclusion`. An IP address exclusion whose network filter cannot be
  built now returns an error instead of silently substituting an empty filter.

### Fixed

- An empty domain list now becomes a triage exclusion that excludes nothing.
- A domain exclusion list exceeding the regex size limit now returns an error
  instead of panicking.

## [0.50.0] - 2026-10-13

### Added

- `Store::customer_networks_map` returns an `OwnedNetworkTable` over a new
  table holding one `OwnedNetworkSet` per customer ID: the customer's owned
  networks, each an `OwnedNetwork` with a name, a `NetworkType` and a
  `HostNetworkGroup`, together with the writer's revision and the time of the
  last write. `replace` stores a customer's full set atomically, refuses
  duplicate network names, and returns `ReplaceOutcome::Stale` without writing
  when the stored revision is higher; otherwise it returns
  `ReplaceOutcome::Written` with the row it overwrote. `get`, `remove` and
  `iter`, in ascending customer ID order, complete the table, and
  `OwnedNetworkSet::internal_groups` and `OwnedNetworkSet::merged_group`
  derive the internal groups and a single merged group from a set. The table
  is separate from the `customers` table, which is unchanged.
- `event::InternalNetworks` selects the networks the `directions` filter
  treats as internal: `Shared` tests every event against the same groups, as
  before, and `PerSensor` tests each event only against the groups listed for
  its own sensor. An event whose sensor is not listed has no internal address
  and never matches a `directions` filter.
- `NetworkType` implements `Debug`.

### Changed

- **BREAKING**: Replaced `From<(i32, i32)>` with `TryFrom<(i32, i32)>` for
  `StructuredColumnType`. Callers must handle errors for unknown type IDs.
- **BREAKING**: The `directions` parameter of `EventFilter::new` is now
  `Option<(Vec<FlowKind>, InternalNetworks)>` instead of
  `Option<(Vec<FlowKind>, Vec<HostNetworkGroup>)>`. Wrap the existing groups
  in `InternalNetworks::Shared` to keep the previous behavior.
- **BREAKING**: Bumped the database format to `0.50.0`. The migration
  from `0.49.x` creates the empty column family of the customer networks
  table and changes nothing else in the store; in particular, nothing is
  copied from the `customers` table. An interrupted run can be retried,
  including a migration from an older format interrupted after the step to
  this one.

### Fixed

- Address and network aggregation no longer drops every responder address
  from RDP brute-force and multi-host port-scan events, every originator
  address from external DDoS events, or all but one responder address from
  unusual destination-pattern events. Each matching event now contributes
  once per distinct stored address, address pair, or network bucket.
  Identical originator and responder addresses, or addresses mapping to the
  same network, now contribute 1 instead of 2 to their address or network
  bucket.
- `WindowsThreat` and `ExtraThreat`, which carry no addresses, no longer match
  any address-based filter, including ranges such as `0.0.0.0/0`, or IP address
  triage exclusions.
- Time-series queries now return an error on arithmetic overflow instead of
  panicking or returning wrapped results. Failure to reserve capacity for a
  cluster query's filled-slot result now returns an error instead of aborting.
- `get_top_time_series_of_cluster` and `get_top_time_series_of_model` now
  query an inclusive two-hour range anchored at a lone `start` or `end`,
  clamping calculated endpoints to the `i64` range. Previously, they ignored
  a lone bound and queried the last two hours instead.
- Model deserialization now returns an error for inputs shorter than the
  16-byte header instead of panicking.
- Column-statistics round pagination now handles excessive limits normally,
  without allocating memory proportional to the limit.
- Column-statistics APIs now reject used timestamps outside the i64 epoch
  nanosecond range instead of panicking or returning incorrect results.
  Invalid insertion timestamps and removal cutoffs leave stored data intact;
  unused pagination bounds remain ignored.
- Structured column type conversion now returns an error for unknown type IDs
  instead of panicking.
- Column-statistics queries return errors instead of panicking or returning
  wrapped values when counts cannot be converted to `i64` or added without overflow.
- Large counts no longer drop values from ratio-based selection at the default ratio.
- `update_clusters` returns an error instead of storing a wrapped size when size
  accumulation overflows.

## [0.49.0] - 2026-10-05

### Changed

- **BREAKING**: `InstallIntent` gains a public `config_template` field: the
  configuration template id an install is submitted with. It enters the
  request digest: a request key resubmitted with a different template, or
  with a template where the first submission had none, is refused
  `RequestKeyReused`. Every install request's digest changes, so resubmitting
  a request key whose attempt was recorded before the upgrade is refused
  once as reused. A struct literal must now set the field.
- **BREAKING**: `OperationAttempt` gains a public `config_template` field
  that keeps the template an install was submitted with. Every write refuses
  an attempt that carries one under any action but install.
  `allocate_instance` and `allocate_instance_and_addrs` refuse a request
  whose template is not the attempt's. A struct literal must now set the field.
- **BREAKING**: Bumped the database format to `0.49.0`. The migration
  from `0.48.x` rewrites every stored operation attempt to the layout carrying
  `config_template`, with no template. Every other field, every index entry
  and the latest attempt pointer are left as they were, and nothing else in
  the store changes. An interrupted run can be retried, including a migration
  from `0.47.x` interrupted during or after the step to this format.
- **BREAKING**: Updated review-protocol to `0.21.0`, taken from
  `https://github.com/aicers/review-protocol.git` at that tag instead of tag
  `0.20.0`. The re-exported `review_database::ThreatLevel` is now the type
  from that release, so a crate that also depends on `review-protocol`
  directly must use the same Git source and tag for its `ThreatLevel` to be
  interchangeable with this crate's.

## [0.48.0] - 2026-10-04

### Changed

- **BREAKING**: `OperationAttempt` now records why a failed attempt failed,
  through the new public `failure_kind` field. It holds a new public
  `OperationFailureKind` type naming the remedy for the failure, with ten
  variants: `HostDiskSpace`, `HostAgentUnsupported`, `HostNotPrepared`,
  `UnmanagedInstance`, `ServiceFailed`, `NotApplied`, `TrustAnchorRefused`,
  `BuildNotServable`, `NoConfirmation` and `Other`. The field is set exactly
  when `outcome` is `Failed`, and every write to the table refuses an attempt
  that says otherwise — a `Failed` attempt without a kind, including a later
  discharge of its owed cleanup that drops it, or a kind on any other attempt.
  `sweep_expired` now records `NoConfirmation` on each attempt it finalizes.
  A struct literal of `OperationAttempt` must now set the field.
- **BREAKING**: Bumped the database format to `0.48.0`. The migration
  from `0.47.x` rewrites every stored operation attempt to the layout carrying
  `failure_kind`. A `Failed` attempt gets `Other`, which keeps an attempt that
  still owes a teardown dischargeable; every other attempt gets no kind. Every
  other field, every index entry and the latest attempt pointer are left as
  they were, nothing else in the store changes, and an interrupted run can be
  retried.

## [0.47.0] - 2026-10-01

### Added

- Added `EventDb::remove_by_sensors` to delete events whose sensor exactly
  matches one of the specified service FQDNs, with batched database writes.
- Added persistent customer data deletion jobs through
  `Store::customer_data_deletion_map`, with public job, service, result, and
  status types for REview, Sensor, and SemiSupervised services. The table
  provides atomic APIs for managing results: `add_service` adds a result to
  an existing job while rejecting duplicates; `update_service` updates one
  existing result's status, timestamps, and error while preserving other
  results; and `update` replaces the entire result list only when the stored
  results exactly match the caller's original copy, preventing stale updates
  from overwriting newer service results. REview results retain all target
  host FQDNs for reliable deletion retries, while Sensor and SemiSupervised
  results retain exactly one host FQDN per result.
- Added the `CoreComponent` record, the registry of the platform's own
  host-fixed infrastructure — `review`, `aice-web-next`, `roxyd` and
  `bootroot` — which is neither an agent nor an external service. A row is
  keyed by its component and host, and records the installed version and
  commit that together identify a build, the install and run lifecycle, and
  whether the component is installer-managed and so excluded from update
  through the user interface. Components are single-instance, so a second row
  for a component and host that already has one is refused rather than given
  another number. These records live in a table reachable through
  `Store::core_component_map`.
- Added the `OperationAttempt` record and its supporting `OperationAction`,
  `OperationPhase`, `OperationCleanupState`, `OperationOutcome`,
  `OperationRetryPolicy`, and `OperationRetentionBound` types, describing a
  package install, update, or removal on a host, or a pending host onboarding.
  An attempt is identified by its idempotency key alone, which must not be
  empty, so resuming an interrupted operation finalizes the same row instead of
  adding another, and it records the host, the instance, the resolved version
  and commit, the coarse phase, the retry budget, an absolute expiry deadline,
  when it was finished with, and any compensation still owed.
  `is_terminal` reports whether the operation reached a result, and
  `is_fully_discharged` whether it also owes no compensation; the finalization
  instant is set exactly when both hold, so an operation that failed with a
  teardown still owed starts no retention clock until that teardown is
  discharged. The table answers three further questions about the attempts it
  holds: whether a host, target, and instance already has a live attempt,
  which attempt still owes a compensation for one, and which deadlines have
  passed. At most one live attempt is accepted per host, target, and instance,
  so a double-click cannot drive one operation twice, while a second instance
  of the same module may install alongside the first, and the record of which
  attempt owes a compensation holds one entry per host, target, and instance,
  so a second attempt owing one for the same three replaces the first in it
  rather than queueing beside it. `latest_attempt` reports the current
  attempt for a host, target, and instance as one ordered lookup: a running
  attempt, else one that is finished but still owes a compensation, else the
  one that finalized last. `sweep_expired` finalizes every attempt whose
  deadline has passed as failed, which frees that slot but leaves any
  compensation still recorded as owed, and `prune` bounds the table by age
  measured from the finalization and by count per host, target, and instance,
  keeping the current attempt of each along with every attempt that is
  unfinished or still owes something. Both take the instant to measure
  against and neither reads the clock, so a caller decides what "now" means.
  An install also carries the digest of the request it was submitted with,
  taken over the byte-exact transcript that `InstallIntent`, `BuildSelector`,
  and `OperationOnFailure` describe; the table requires one of an install, of
  no other action, and only under a request key that is a UUIDv4 in canonical
  hyphenated form, which is lowercase. `resolve_request_key` uses it to answer
  a resubmitted request key: the same request returns the attempt already held
  under it, and a different one is refused with a non-retryable
  `RequestKeyError` naming the key. That answer is not a reservation, so an
  install is written with `create_or_resolve`, which decides under the request
  key's own lock whether to create the attempt, return the one already held
  under that key, or refuse the key as used for a different request, while
  `upsert` carries an attempt already held under its key forward and creates
  none that carries a digest. Two requests carrying one key therefore cannot
  both create an attempt under it: the one that gets there second is handed
  the attempt the first created, or refused where the request differs. These
  records live in a table reachable through `Store::operation_attempt_map`.
- Added instance-number and bind-address allocation for an install, through
  `allocate_instance` and `allocate_instance_and_addrs` on the table
  `Store::operation_attempt_map` returns. Each takes what the install needs
  and stores the attempt that owns it in one transaction, so a resource held
  by no record cannot outlive the crash that orphaned it. An install of a
  module takes the smallest free instance number in `1..=999` for its host and
  component, which reuses a number a teardown gave back rather than drifting
  upward, and a core component takes none.
  `allocate_instance_and_addrs` additionally takes one address per listener
  the install names: no two instances on a host may hold the same transport
  and port, whatever address each names it with, and the loser of a race is
  refused with `AddressAllocationError::PortAllocationConflict` naming the
  owner that holds it. Both answer a repeated idempotency key with the attempt
  already recorded under it and take nothing further, so one operator action
  stays one instance, and both release what the attempt they store gives back
  — when it ended owing no compensation without succeeding, when its
  compensation is discharged, and on a confirmed removal; a terminal success
  keeps its number and its addresses for as long as the instance exists. The
  addresses a call names are the new public `ListenerBinding` and
  `ListenerTransport` types, refusals are `InstanceAllocationError` and
  `AddressAllocationError`, and `InstanceAllocation`, `PortAllocation`, and
  `PortOwner` describe the rows the two new tables hold. The allocated
  addresses can be read through `Store::port_allocation_map`, which exposes
  `get`, `allocated_by`, and `allocated_for`. The allocated numbers, and the
  attempt that allocated each, can be read through
  `Store::instance_allocation_map`, which exposes `get`, `allocated`,
  `allocated_by`, and the `Iterable` scans.
- Added `write_version_markers`, which records a caller-supplied database
  format version in the `VERSION` files of a data directory and a backup
  directory. It is the metadata companion to restoring a rollback snapshot:
  the snapshot covers `states.db` alone, so putting an older database back
  leaves both markers naming the newer format and the earlier binary finds no
  migration for them. The version is parsed before anything is written and
  reaches each file in its canonical form; a missing directory is created, and
  each marker is replaced through the same temporary-file, sync, and rename
  path a migration uses. The two files can live on different filesystems, so a
  failure on the second reports which directory it was and the call can simply
  be repeated once the failure is corrected.
- Added `backup::restore_states_offline`, which restores `states.db` from a
  given backup id using only the data and backup directory paths. It never
  loads or migrates the database it replaces, so a rollback can put back the
  pre-update snapshot even after a newer build has migrated the database into a
  shape the older binary cannot open. It uses the same restore options as
  `backup::restore` and never substitutes the latest backup for a missing id.
  The backup is restored into a working directory beside `states.db` and
  swapped in only afterwards, and the call refuses to replace a database that
  another process, or another handle in this one, has open, checking both
  before the restore and around the swap. A `Store` in the same process is
  recognized under any path to the database, including symbolic links, and
  opening one waits while the swap runs. Failures are the new
  `backup::OfflineRestoreError`, whose `BackupNotFound` and `DatabaseInUse`
  variants leave the database and the backups untouched. It does not write the
  `VERSION` markers; call `write_version_markers` afterwards.
- Added `AgentKind::package_id` and `ExternalServiceKind::package_id`, each
  returning the package-id the kind is deployed from as an
  `Option<&'static str>` — `piglet`, `reconverge`, `hog`, `crusher`, and
  `giganto`. They give a consumer that keys operation history or
  available-update state on a package-id one conversion it does not have to
  write itself. `None` means no package deploys the kind, which is the answer
  for `ExternalServiceKind::TiContainer`, and is a state to render as nothing
  to update rather than an error. The strings are the canonical package-id
  registry's, for which `aicers/bootler` `core/src/product.rs` is the
  authority.

### Changed

- **BREAKING**: `Event::count_category` now takes a
  `HashMap<Option<EventCategory>, usize>` and includes matching events without a
  category in the `None` bucket. Callers must update their counter key type and
  wrap category keys in `Some(...)`.
- **BREAKING**: Swapped the stored event country-code placeholder meanings:
  `ZZ` now means a lookup was attempted but returned no valid country, following
  CLDR's Unknown or Invalid Territory code, while `XX` means no lookup was
  performed. `find_ip_country` now returns `ZZ` on lookup failure, and event
  country filters can match either placeholder explicitly. Stored events are
  converted by the database migration.
- **BREAKING**: `Agent` and `ExternalService` now record the build installed on
  the host and which instance the row is, through five new public fields:
  `installed_version` and `installed_commit` (the build's identity, both `None`
  until a host reports one), `lifecycle`, `bound_addrs` (the
  `(config key, host:port)` pairs the instance actually bound, which stay empty
  for agents), and `instance`. `lifecycle` is a new public `Lifecycle` type —
  `NotInstalled`, `Installing`, `Running`, `Stopped`, `Failed`, `Removing`,
  `Unknown` — describing the install and run state a host reports. It is
  distinct from `AgentStatus` / `ExternalServiceStatus`, which still report the
  outcome of a configuration reload, and nothing converts between the two.
  `instance` is the number allocated to the instance the row was created for,
  the same `Option<u32>` an `OperationAttempt` carries: a row with no instance
  dimension holds `None`, and the number is never parsed out of `key`, which
  has no documented format. Like the install-state fields it is observed state,
  so a configuration edit does not change it. `Agent::new` and
  `ExternalService::new` keep their parameter lists and start the new fields
  empty, at `NotInstalled`; install state and the instance number are assigned
  to a record afterwards.
- Classifier files are now created requesting owner-only permissions (`0o600`)
  instead of the previous `0o666` reduced by the umask. The umask still applies,
  so the resulting mode is not fixed, but no group or other bit is ever granted.
  Under the common `umask 022`, for example, a stored classifier that used to be
  `0o644` is now `0o600`, so anything reading these files as another account
  stops working.
- **BREAKING**: Bumped the database format to `0.47.0`. The migration from
  `0.46.x` does the following:
  - creates the eight column families such a store lacks — customer data
    deletion jobs, core components, operation attempts, the latest operation
    attempt pointer, instance allocations, and the port allocation table with
    its two indexes;
  - converts every stored agent and external-service value to the layout
    carrying install state and the instance number; each record keeps its key
    and every field it already had, and starts with no installed version or
    commit, `NotInstalled`, no bound addresses, and no instance number;
  - swaps the `ZZ` and `XX` country-code placeholders in every stored event,
    scalar and vector fields alike, committing a resume checkpoint with each
    batch so that a retry neither skips nor swaps an event twice;
  - deletes the `triage policy` and `triage exclusion reason` column families
    and every row in them; those rows survive only in backups taken before the
    migration.

  Migrations from older supported formats apply their intermediate steps over
  the column families the database physically holds, so an update interrupted
  part-way can simply be retried.
- **BREAKING**: Event timestamps now use `jiff::Timestamp` instead of chrono's
  `DateTime<Utc>`. Existing databases need no migration, because timestamps are
  still stored as `i64` epoch nanoseconds.
  - Returned `Event` values expose `jiff::Timestamp` for all timestamp
    fields: `time` on every event, plus the session start and
    sampling-window times carried across the returned event graph
    (`start_time`, `first_event_start_time`, `last_event_start_time`,
    `sampling_window_start_time`, `sampling_window_end_time`).
  - `EventMessage::time` and the `time` field on the `*Fields` structs that
    callers construct are now `jiff::Timestamp`.
  - `EventDb::remove_before` now takes a `jiff::Timestamp`.
  - `NetworkThreatFields::start_time`, which callers set, changes from
    `DateTime<Utc>` to `i64` epoch nanoseconds, aligning it with the `i64`
    `start_time` every other event's producer fields already use; it was the
    only caller-set `start_time` still typed as a timestamp.
- **BREAKING**: Updated review-protocol to 0.20.0, now taken from
  `https://github.com/aicers/review-protocol.git` at tag `0.20.0` instead of
  `https://github.com/petabi/review-protocol.git` at tag `0.19.0`. The
  re-exported `review_database::ThreatLevel` keeps its variants and derives,
  but it is now the type from that release, so a crate that also depends on
  `review-protocol` directly must use the same Git source and tag for its
  `ThreatLevel` to be interchangeable with this crate's.

### Removed

- **BREAKING**: Removed stored triage policies and exclusion reasons:
  `Store::triage_policy_map`, `Store::triage_exclusion_reason_map`,
  `TriagePolicy`, `TriagePolicyUpdate`, `TriageExclusionReason`,
  `TriageExclusionReasonUpdate`, and
  `TriagePolicy::into_input_with_exclusion_reason` no longer exist. Callers
  pass `TriagePolicyInput` values and `TriageExclusion` values (built from
  `ExclusionReason`) to `Event::score_against_policies` and
  `Event::matches_exclusion` instead.

### Fixed

- Country aggregation no longer drops every responder country from RDP
  brute-force and multi-host port-scan events, every originator country from
  external DDoS events, or all but one responder country from unusual
  destination-pattern events. Each event is now counted once per distinct
  country it carries, so aggregation agrees with country filtering.
- Corrected `EventDb` iteration to use signed chronological key order across
  the Unix epoch, and made `remove_before` consistently retain events exactly
  at its cutoff while deleting all earlier events.

## [0.46.0] - 2026-07-23

### Added

- Triage rules can now match DHCP option codes and option payloads, and
  DCE/RPC connection, context, and request attributes on blocklist events.

### Changed

- Event country filtering and `Event::count_country` aggregation now read
  stored origin and response country codes on event records instead of
  performing IP2Location lookups at query time. `EventFilter::countries`
  matches when either stored endpoint code equals a requested code; pending
  (`ZZ`) and invalid (`XX`) codes never match. Country-based search and
  aggregation no longer require an IP2Location database at query time.
- **BREAKING**: `Event::matches`, `Event::count_country`, and the other
  `Event::count_*` query helpers no longer take an IP2Location locator
  argument. IP2Location is now used only when events are stored or during
  migration.
- **BREAKING**: Renamed the public event counting helpers
  `Event::count_src_ip_address` and `Event::count_dst_ip_address` to
  `Event::count_originator_ip_address` and
  `Event::count_responder_ip_address` to match the `orig_`/`resp_`
  terminology used throughout session-oriented event APIs.
- **BREAKING**: Bumped the database format to `0.46.0`, changed `Store::new` to
  take an `Option<Arc<ip2location::DB>>` argument, and changed
  `migrate_data_dir` to accept the same optional shared database handle. Event
  stored schemas and runtime event types that track endpoints now include
  country-code fields. Producer-facing event fields still do not require
  country-code input; new writes resolve country codes when `Store::new`
  receives `Some(Arc<ip2location::DB>)` and store `ZZ` placeholders when no
  database is provided. The `0.45.x` to `0.46.0` migration rewrites existing
  endpoint event records into the new stored schema, resolves country codes when
  an IP2Location database is provided, preserves `ZZ` when no lookup is
  performed, and uses `XX` when lookup fails or returns an invalid code. Event
  `Display` output now includes country-code fields rendered as two-letter
  strings.
- **BREAKING**: Renamed multi-raw detection event time fields to clarify
  semantics. `PortScan`, `MultiHostPortScan`, `ExternalDdos`,
  `FtpBruteForce`, `LdapBruteForce`, `RdpBruteForce`, and
  `RepeatedHttpSessions` now use `first_event_start_time` and
  `last_event_start_time` instead of `start_time` and `end_time`.
  `UnusualDestinationPattern` now uses
  `sampling_window_start_time`/`sampling_window_end_time` to clarify that
  those timestamps represent the anomaly sampling window. This changes the
  Rust API and text output schema while preserving bincode compatibility.
- **BREAKING**: Renamed `TrafficFilter::agent` to `host_fqdn` to clarify
  that it stores a host fully-qualified domain name. Related
  `Table<'_, TrafficFilter>` method parameters were also renamed from
  `agent`/`agents` to `host_fqdn`/`host_fqdns`.
- **BREAKING**: Renamed `ExternalService::node` to `node_id` to clarify
  that it holds a node identifier. Related `Table::<ExternalService>::get`
  and `Table::<ExternalService>::delete` parameters were also renamed
  from `node` to `node_id`.
- **BREAKING**: Renamed `Agent.node` to `node_id` to align with
  `ExternalService.node_id`. Related `Table::<Agent>::get` and
  `Table::<Agent>::delete` parameters were also renamed from `node`
  to `node_id`.
- **BREAKING**: Renamed `BlocklistKerberos` and `BlocklistKerberosFields`
  fields `client_name` to `cname` and `service_name` to `sname` to match
  Kerberos protocol terminology and align with the existing
  `cname_type`/`sname_type` fields.
- Separated producer-facing event field schemas from on-disk storage schemas.
  The producer-facing `*Fields` types remain the public ingestion interface,
  while new repository-local `*FieldsStored` types are the schema written to
  disk and consumed on read. No external wire-format change is intended;
  the split is scaffolding so the stored schemas can evolve independently
  of the producer interface in future releases.
- Aligned the `ExtraThreat`, `NetworkThreat`, and `WindowsThreat` event
  families with the rest of the public event model: their producer-facing
  schemas are now `*Fields` types, and their `Event` variants expose
  runtime domain types.

### Fixed

- Fixed `review-migrate` producing no migration logs by initializing a
  `tracing` subscriber with an `RUST_LOG`-configurable environment filter.
- Domain and Hostname triage exclusions now apply to TLS events. Previously
  these exclusion kinds were silently ignored for TLS records, so a Domain or
  Hostname rule (e.g. `internal-cert.example.com`) had no effect on matching
  TLS events. Both kinds now match against the TLS `server_name` (SNI):
  Domain via subdomain-aware regex, Hostname via exact equality. URI
  exclusions remain unmatched for TLS, since TLS records do not carry URIs.
  NTLM remains intentionally out of scope: its `hostname` and `domainname`
  fields are NetBIOS-style identifiers, not DNS names.
- Fixed `Table<'_, ColumnStats>::load_rounds_by_cluster` pagination to seek
  from the round key itself, which preserves correct forward and reverse
  paging when an `after` or `before` boundary is supplied. Also, a zero
  `limit` now returns an empty round list instead of reading and returning
  one round as before.
- `NetworkFilter` no longer drops IPv4 or IPv6 exclusions when a
  `HostNetworkGroup` contains entries from both families. Mixed-family IP
  address exclusions now match addresses from each family independently.

## [0.45.0] - 2026-05-09

### Added

- Added `event_retention_period` and `set_event_retention_period`
  methods to `Store` for managing event retention configuration.
  `None` means unlimited retention (key absent); `Some(days)` sets
  a retention period in days.
- Added `EventDb::remove_before` method to delete all detected
  events older than a given timestamp. This enables periodic
  cleanup of expired events based on the retention policy.
- Added retention option for cluster statistics (column statistics) data. New
  `RetentionConfig` and `RetentionConfigUpdate` structs with
  `init_retention_config`, `update_retention_config`, `retention_config`, and
  `clear_retention_config` methods on `Store` for managing the retention
  period. Added `purge_old_column_stats` method to `Store` that deletes column
  statistics older than the configured retention period.
- Added `Event::matches_exclusion` and `Event::score_against_policies` public
  helpers so callers can perform inline triage exclusion matching and inline
  policy scoring without going through the full `Event::matches` filter
  pipeline. `score_against_policies` sums only `score_by_attr +
  score_by_confidence` and assumes exclusions have already been applied by the
  caller; policies whose `response` is empty contribute no score.

### Changed

- **BREAKING**: `Confidence::threat_category` is now
  `Option<EventCategory>`. `None` matches only events whose
  category is absent; `Some(category)` preserves existing
  behavior. A migration converts persisted records so previous
  category values become `Some(...)`.
- **BREAKING**: `tables::node::Table::update` is now fully atomic
  across the Node, Agent, and ExternalService tables. All Node,
  Agent, and ExternalService write operations execute inside a
  single optimistic transaction, so either the entire update
  commits or no state change is observable. Callers that relied
  on observing intermediate partial-update states are no longer
  supported.
- **BREAKING**: `tables::node::Table::update`'s return type changed
  from `Result<()>` to `Result<Node>`. The returned `Node` is
  assembled inside the successfully-committed transaction
  attempt: `creation_time` comes from the existing record;
  `name`, `name_draft`, `profile`, and `profile_draft` come from
  the applied update; and `agents` / `external_services` come
  from `new.agents` / `new.external_services` with each element's
  `node` field normalized to the node's `id`. Callers no longer
  need to issue a follow-up `get_by_id` read to observe the
  post-update state.

## [0.44.1] - 2026-04-16

### Fixed

- Fixed event migration failure introduced in 0.44.0 where
  `migrate_http_threat_fields`, `migrate_blocklist_dcerpc_fields`, and
  `migrate_blocklist_dhcp_fields` used `bincode::DefaultOptions` (varint
  encoding) to deserialize records that were stored with `bincode::serialize`
  (fixint encoding). The mismatch caused all records to fail deserialization
  and be counted as skipped, resulting in 0 events migrated. The migration
  functions now consistently use `bincode::serialize`/`bincode::deserialize`
  to match the runtime event storage path.

## [0.44.0] - 2026-04-10

### Added

- Added `init_backup_config`, `update_backup_config`, and `backup_config`
  methods to `Store` for managing backup configuration in the config table.
  This aligns with the `AccountPolicy` pattern where configuration is stored
  as separate key-value pairs.
- Added `BackupConfigUpdate` struct for partial backup configuration updates.
- Re-exported `ThreatLevel` from `review-protocol` as
  `review_database::ThreatLevel`.
- Added `options: Vec<(u8, Vec<u8>)>` field to
  `BlocklistDhcpFields` and `BlocklistDhcp` to support all
  DHCP option values. Existing records are migrated with an
  empty options list.

### Changed

- **BREAKING**: Updated `BlocklistDceRpcFields` to replace
  `rtt`, `named_pipe`, `endpoint`, and `operation` fields
  with `context: Vec<DceRpcContext>` and
  `request: Vec<String>` to support multiple DCE/RPC
  contexts and requests. Added `DceRpcContext` struct.
  Includes migration from the old format.
- **BREAKING**: Replaced hardcoded `NonZeroU8` threat level
  constants with `review-protocol`'s `ThreatLevel` enum.
  `EventFilter::levels` now uses `Vec<ThreatLevel>` instead of
  `Vec<NonZeroU8>`. `Event::count_level` now uses
  `HashMap<ThreatLevel, usize>` instead of `HashMap<NonZeroU8, usize>`.
- **BREAKING**: Refactored `BackupConfig` to remove embedded policy defaults.
- **BREAKING**: Removed `BackupConfig::default()` implementation. Applications
  that relied on default values must now explicitly construct `BackupConfig`.
- **BREAKING**: `backup_config` no longer returns a pre-defined default
  configuration when none has been initialized. It now indicates that nothing
  is stored.
- **BREAKING**: Backup configuration is now stored in `config_map` using
  separate keys (`backup_duration`, `backup_time`, `num_of_backups_to_keep`)
  instead of a single serialized entry.
- `EventIterator` now skips entries with unknown `EventKind` values
  instead of returning an error. A warning is logged for each
  skipped entry. This improves resilience when new event types
  are stored by newer agents.
- Added `#[repr(u32)]` and `#[non_exhaustive]` attributes to `EventKind` enum.
  Explicit discriminant values are now assigned to each variant to ensure
  stable serialization. The numeric values are guaranteed not to change in
  future versions. New variants must be appended to the end of the enum and
  assigned the next sequential value.
- Unified `cluster_id` and `model_id` types to `u32` across the
  codebase. This affects the following:
  - `Cluster::id` in `tables/cluster.rs` changed from `i32` to `u32`
  - `TimeSeries::cluster_id` in `tables/time_series.rs` changed from `i32` to
    `u32`
  - `UpdateClusterRequest::cluster_id` changed from `i32` to `u32`
  - `ClusterDbSchema` fields `cluster_id` and `model_id` changed from `i32` to
    `u32`
  - Event structs (`NetworkThreat`, `HttpThreat`, `HttpThreatFields`,
    `WindowsThreat`, `ExtraThreat`) now use `Option<u32>` instead of
    `Option<usize>` for `cluster_id`
  - Function signatures updated: `get_top_time_series_of_cluster`,
    `add_time_series`, `update_cluster`, `count_rounds_by_cluster`,
    `get_top_ip_addresses_of_cluster`, `insert` and `get_by_model` in
    `csv_column_extra`
  - `TopColumnsOfCluster::cluster_id` changed from `i32` to `u32`
  - `ModelIndicator` serialization now uses `u32` for `model_id`
  - Data migration is automatically performed for `HttpThreat` events with
    `cluster_id` field serialization change from `Option<usize>` to
    `Option<u32>`
  - No migration is needed for `Cluster` and `TimeSeries` tables because the
    big-endian byte representation is identical between `i32` and `u32` for
    non-negative values. Other event types (`NetworkThreat`, `WindowsThreat`,
    `ExtraThreat`) are not generated on production servers and do not require
    migration.
- Changed `Store::network_tag_set` signature to require a `customer_id: u32`
  parameter and now returns `CustomerTagSet` instead of `TagSet<NetworkTagId>`.
  Existing network tags are automatically migrated to be associated with the
  smallest customer ID found in the database.
- Removed `customer_ids` field from `Network` struct. Networks are now globally
  shared and managed by administrators, rather than being tied to specific
  customers. The database key for networks is now based solely on the name
  (enforcing global uniqueness) instead of name + id. The `id` is now stored in
  the value. A migration automatically deduplicates networks by name, keeping
  only the entry with the smallest id.
- Updated `Network::new` to no longer accept a `customer_ids` parameter.
- Updated `NetworkUpdate::new` to no longer accept a `customer_ids` parameter.

### Fixed

- Fixed `CsvColumnExtra::get_by_model` to use big-endian byte encoding for the
  `model_id` key lookup. Previously, `to_byte_slice` produced native-endian raw
  bytes, which mismatched the table's big-endian key encoding on little-endian
  architectures.

### Removed

- Removed `Store::backup_config_map()` method. Use `init_backup_config`,
  `update_backup_config`, and `backup_config` methods instead.
- Removed `IndexedTable<Network>::remove_customer` method.

## [0.43.0] - 2025-12-18

### Added

- Added `BackupConfig` entity to configure RocksDB backup settings (interval,
  execution time, retention). The configuration can be saved, updated, and
  read from persistent storage, with default values applied if none exist.
  Fields include `backup_duration` (backup interval in days),
  `backup_time` (execution time in HH:MM:SS UTC format), and
  `num_of_backups_to_keep` (maximum backup snapshots to retain).
- Added `customer_id: Option<u32>` field to `TriagePolicy` to support
  per-customer triage rules. `Some(id)` indicates the policy applies to a
  specific customer, while `None` indicates it applies to all customers.
- Added new `TriageExclusionReason` struct with `id`, `name`, `description`,
  and `exclusion_reason: ExclusionReason` fields.
- Added `triage_exclusion_reason_map` RocksDB indexed map to store
  `TriageExclusionReason` entries separately, using the `name` field as key.
- Added `TriagePolicy::into_input_with_exclusion_reason` method for converting
  `TriagePolicy` into `TriagePolicyInput` with externally-fetched exclusion
  reasons.
- Added `init_account_policy` and `update_account_policy` functions to `Store`
  for managing account policy settings in the config table. The new settings
  include `lockout_threshold` (number of failed sign-in attempts before
  lockout), `lockout_duration_in_secs` (duration of temporary lockout), and
  `suspension_threshold` (number of failed attempts before suspension). Both
  initialization and update functions utilize atomic batch operations (via newly
  added `init_multi` and `update_compare_multi`) to ensure consistency across
  all policy fields, preventing partial updates or race conditions.

### Changed

- **BREAKING**: Renamed `Tidb` struct to `LabelDb` to better reflect its
  purpose as a labeling database used during the clustering process. Related
  types are also renamed: `TidbKind` to `LabelDbKind`, `TidbRule` to
  `LabelDbRule`, `TidbRuleKind` to `LabelDbRuleKind`. The `Store::tidb_map`
  method is renamed to `Store::label_db_map`. The RocksDB column family is
  renamed from "TI database" to "label database" with automatic data
  migration.
- Updated `attrievent` dependency to rev `a360cd9`, adding support for new
  attribute variants and updated field names.
  - Updated HTTP attribute triage mappings: `OrigFilenames`/`RespFilenames`
    merged to `Filenames`, `OrigMimeTypes`/`RespMimeTypes` merged to `MimeTypes`,
    and `PostBody` renamed to `Body`.
  - Added session-related attribute mappings (`Duration`, `OrigPkts`, `RespPkts`,
    `OrigL2Bytes`, `RespL2Bytes`) to all protocol detection event attribute
    triage macros (HTTP, DNS, FTP, SSH, TLS, SMTP, DHCP, BOOTP, SMB, NFS, RDP,
    MQTT, LDAP, Kerberos, NTLM, Network).
  - Implemented `RadiusAttr` triage support for `BlocklistRadius` events.
  - Implemented `DnsAttr` triage support for `BlocklistMalformedDns` events,
    mapping available fields including `orig_addr`, `orig_port`, `resp_addr`,
    `resp_port`, `proto`, `duration`, `orig_pkts`, `resp_pkts`, `orig_l2_bytes`,
    `resp_l2_bytes`, and `trans_id`.
  - Implemented `ConnAttr::DstAddr` triage support for `UnusualDestinationPattern`
    events, mapping to the `destination_ips` field.
  - FTP protocol event attribute handling was enhanced to process all commands
    within the `commands: Vec<FtpCommand>` field. Previously, only the first
    command's fields were considered for comparison; now, relevant fields (e.g.,
    `command`, `reply_code`, `reply_msg`, `data_passive`, `data_orig_addr`,
    `data_resp_addr`, `data_resp_port`, `file`, `file_size`, `file_id`) are
    aggregated into vectors for comprehensive comparison.
- `AttrValue` vector variants now use `Cow` to avoid cloning on lookups:
  `VecAddr`, `VecBool`, `VecFloat`, `VecSInt`, `VecUInt`, and `VecString` can
  borrow existing slices and only allocate when new data must be built (e.g.,
  FTP command aggregation).
- **BREAKING**: `AllowNetwork` and `BlockNetwork` now include a `customer_id`
  field to support customer-specific blocklist and allowlist management.
  The database storage key has changed from `name` to `customer_id + name`,
  allowing multiple customers to have entries with the same name.
  Existing global entries are automatically migrated by creating a new
  customer-specific copy for each existing customer in the database.
- **BREAKING**: `AllowNetworkUpdate` and `BlockNetworkUpdate` now include a
  `customer_id` field. Both `customer_id` and `name` must be provided when
  updating to change the key.
- Migrations from versions earlier than 0.42.0 are no longer supported.
- **BREAKING**: Renamed the `TriageExclusionReason` enum to `ExclusionReason`.
- **BREAKING**: Changed `TriagePolicy::ti_db` to `triage_exclusion_id: Vec<u32>`
  to store IDs referencing the new `triage_exclusion_reason_map`.
- **BREAKING**: Changed `TriagePolicyUpdate::ti_db` to `triage_exclusion_id`.
- **BREAKING**: Changed `TriagePolicyInput::ti_db` to `triage_exclusion`.
- **BREAKING**: Changed `EventFilter::new` to accept
  `Option<Vec<TriagePolicyInput>>` directly. Applications must now manually
  convert `TriagePolicy` to `TriagePolicyInput` using
  `into_input_with_exclusion_reason`.
- **BREAKING**: Changed `TriagePolicy` key from `name` to `customer_id` + `name`.
  This composite key allows multiple customers to have policies with the same
  name. The key format is 4 bytes of `customer_id` (big-endian, using `u32::MAX`
  for `None`) followed by the name bytes.
- **BREAKING**: Unified address/port field naming in session-level detection
  event structures. All event structures containing below renamed fields are affected:
  - `src_addr` → `orig_addr`
  - `src_addrs` → `orig_addrs`
  - `src_port` → `orig_port`
  - `dst_addr` → `resp_addr`
  - `dst_addrs` → `resp_addrs`
  - `dst_port` → `resp_port`
  - `dst_ports` → `resp_ports`

### Removed

- The deprecated function, `Store::account_policy_map`, has been removed; use
  `Store::config_map` instead.

## [0.42.0] - 2025-11-20

### Added

- Added `UnusualDestinationPattern` event type for detecting anomalous
  destination IP patterns. This includes the `UnusualDestinationPatternFields`
  struct with fields for statistical analysis such as `sensor`, `start_time`,
  `end_time`, `destination_ips`, `count`, `expected_mean`, `std_deviation`,
  `z_score`, `confidence`, and `category`.
- Added `BlocklistMalformedDns` event type for detecting blocklist-matched
  malformed DNS traffic. This includes the `BlocklistMalformedDnsFields` struct
  with fields for DNS-specific attributes such as `trans_id`, `flags`,
  `question_count`, `answer_count`, `authority_count`, `additional_count`,
  `query_count`, `resp_count`, `query_bytes`, `resp_bytes`, `query_body`, and
  `resp_body`, along with network flow fields like `orig_pkts`, `resp_pkts`,
  `orig_l2_bytes`, `resp_l2_bytes`, and `duration`.
- Added `BlocklistRadius` event type for detecting blocklist-matched RADIUS
  traffic. This includes the `BlocklistRadiusFields` struct with fields for
  RADIUS-specific attributes such as `id`, `code`, `resp_code`, `auth`,
  `resp_auth`, `user_name`, `user_passwd`, `chap_passwd`, `nas_ip`, `nas_port`,
  `state`, `nas_id`, `nas_port_type`, and `message`.
- New `reset_last_signin_time` method in `Account` struct to reset the last
  signin time to `None`, typically used when an administrator resets a user's
  password to force a password change upon next sign-in.
- New `FtpCommand` struct containing individual FTP command details (`command`,
  `reply_code`, `reply_msg`, `data_passive`, `data_orig_addr`, `data_resp_addr`,
  `data_resp_port`, `file`, `file_size`, `file_id`).
- Added `start_time` field to all detection event structures to track when an
  event began. The field is stored as an `i64` timestamp (nanoseconds since
  Unix epoch) internally. This includes both Fields structs (e.g.,
  `DnsEventFields`, `BlocklistConnFields`) and main event structs (e.g.,
  `DnsCovertChannel`, `HttpThreat`). Event types that already had `start_time`
  (`RdpBruteForce`, `LdapBruteForce`, `FtpBruteForce`, `RepeatedHttpSessions`,
  `PortScan`, `MultiHostPortScan`, `ExternalDdos`) are unchanged.
- `start_time` fields in event outputs are now formatted using RFC3339 format
  (e.g., "1970-01-01T00:00:00+00:00") instead of raw nanosecond integers. This
  affects both `syslog_rfc5424()` method output and `Display` trait
  implementations for all detection events. The formatting uses `.to_rfc3339()`
  on `DateTime<Utc>` values.
- New `MigrateFrom<OldT>` trait for migrations that require additional context
  like `start_time`. Events with newly added `start_time` fields use this trait
  instead of the `From` trait for migration from v0.41 to v0.42.
- Added `Hosts` database. `Hosts` database will handle the information of hosts
  detected in the customer's internal network.
  The information to manage in this `Hosts` database.
  - The opened ports of hosts.
  - Ths OS and agent software names extracted from the HTTP user-agent header
    message.

### Changed

- Reduced redundant logging in migration code. Migration functions now return
  errors through `Result` types instead of logging errors before returning,
  allowing callers to handle errors appropriately. Progress messages that echo
  information already known to the caller have been removed. User-facing
  progress messages are now displayed by the `review-migrate` binary instead of
  internal library functions. Migration now fails fast on any individual error
  instead of attempting to continue after failures.
- **BREAKING**: Replaced `EventFilter::confidence` with
  `confidence_min`/`confidence_max` for range-based filtering. The single
  minimum threshold (`confidence`) is now split into two optional bounds:
  `confidence_min` (≥) and `confidence_max` (≤). Inclusive comparisons use a
  small epsilon (1e-6). Existing stored filters are automatically migrated
  during upgrade (`confidence = x` becomes `confidence_min = x`,
  `confidence_max = None`).
- Enhanced all detection event field structures with session information and
  unified time handling.
  - All single-raw event-based detection event field structures (e.g.,
    `DnsEventFields`, `HttpThreatFields`, `BlocklistDnsFields`, etc.) now
    include additional session tracking fields: `duration` (i64), `orig_pkts`
    (u64), `resp_pkts` (u64), `orig_l2_bytes` (u64), and `resp_l2_bytes` (u64).
  - The `end_time` field has been removed from single-raw event-based detection
    events. (e.g., blocklist events, DNS events, Tor events, etc.), as the
    combination of `start_time` and `duration` sufficiently represents the
    event’s time range, making `end_time` redundant.
  - Field structures (V0_42) use `i64` nanosecond timestamps for `start_time`,
    which are used when deserializing data stored in the database. In contrast,
    main event structures exposed externally use `DateTime<Utc>`.
- Modified FTP detection event structures to store all commands and responses
  from an FTP session instead of just the last command. The `FtpEventFields`,
  `FtpPlainText`, and `BlocklistFtp` structures now use a `commands:
  Vec<FtpCommand>` field instead of individual command-related fields.
- Added automatic migration for existing FTP event data from v0.41 to v0.42
  format.
- Changed `cluster_id` type from `String` to `i32` in both RocksDB and
  PostgreSQL databases. The `cluster_id` is now stored as a numerical ID,
  reducing storage overhead and improving query performance. The `Cluster`
  struct in RocksDB now uses `i32` for the `id` field, and
  `TopColumnsOfCluster` uses `i32` for `cluster_id`. User-facing string
  representations should be handled at the UI or service layer.
- Changed `model_id` and `cluster_id` types from `i32` to `u32` in RocksDB
  storage layer. Since these IDs are no longer generated by PostgreSQL,
  unsigned integers provide a more natural representation and double the
  positive ID range. This affects RocksDB-stored structures including
  `Cluster`, `TimeSeries`, `OutlierInfo`, `ColumnStats`, `BatchInfo`,
  `Scores`, `ModelIndicator`, and `CsvColumnExtra`.
- Changed `EventFilter.categories` type from `Option<Vec<EventCategory>>` to
  `Option<Vec<Option<EventCategory>>>` to support filtering for detection
  events with unspecified categories (where `category` is `None`).

### Removed

- Legacy PostgreSQL-based column statistics tables and APIs have been removed.
- Removed `triage_scores` field from syslog output for `NetworkThreat`,
  `WindowsThreat`, and `ExtraThreat` events. The field was always empty since
  triage scores are generated after REview processes the detection event.

### Fixed

- Fixed `migrate_0_42_filter` migration failure where the function incorrectly
  iterated over all database data instead of only the filters column family,
  causing deserialization errors when encountering non-filter data types.
- `BackupInfo.timestamp` now correctly interprets `BackupEngineInfo.timestamp`
  as seconds instead of nanoseconds, fixing incorrect backup timestamps that
  appeared as dates in 1970.

## [0.41.0] - 2025-09-17

### Added

- Added `confidence` field to various semi-supervised detection event structures:
  - `CryptocurrencyMiningPool` (default 1.0)
  - `RdpBruteForce` (default 0.3)
  - `FtpBruteForce` (default 0.3)
  - `FtpPlainText` (default 1.0)
  - `LdapBruteForce` (default 0.3)
  - `LdapPlainText` (default 1.0)
  - `PortScan` (default 0.3)
  - `MultiHostPortScan` (default 0.3)
  - `ExternalDdos` (default 0.3)
  - `RepeatedHttpSessions` (default 0.3)
  - `TorConnection` (default 1.0)
  - `NonBrowser` (default 1.0)
  - `BlocklistFtp`
  - `BlocklistLdap`
- Added `find_ip_county` utility function in new `util` module.
- Added `sensor` field to the following detection event structures:
  - `PortScan`
  - `MultiHostPortScan`
  - `ExternalDdos`
  - `RdpBruteForce`
  - `FtpBruteForce`
  - `LdapBruteForce`
- Added `start_time` and `end_time` fields to `RepeatedHttpSessions` detection
  event structure for consistency with other multi-raw event-based detection
  events and to provide necessary information for packet information requests
  in the UI.
- Implemented TI DB matching logic in triage policy to function as an
  allowlist. Detection events that match triage exclusion entries are now
  assigned `f64::MIN` scores to explicitly exclude them from being classified
  as malicious.
- Added new triage policy structures: `TriageExclusionReason` enum for storing
  different types of exclusion criteria (IP addresses, domains, hostnames,
  URIs), `TriageExclusion` enum for compiled matching rules, `NetworkFilter`
  for IP address filtering, and `TriagePolicyInput` for triage policy
  processing.

### Changed

- Changed `category` field type from `EventCategory` to `Option<EventCategory>`
  in all detection event structures to maintain compatibility with MITRE
  categories. Events with `EventCategory::Unknown` are migrated to `None` and
  display as "Unspecified" in syslog messages.
- Renamed session-related time fields in detection event structures to
  `end_time` for consistency: `BlocklistConn`, `TorConnectionConn`,
  `HttpThreat`, `DomainGenerationAlgorithm`, `TorConnection`, `NonBrowser`,
  `DnsCovertChannel`, `LockyRansomware`, and `CryptocurrencyMiningPool`.
- Removed re-exports of event types from the crate's top level for cleaner, more
  organized API. Event types are now accessed through the `event::` module path
  instead of directly at the crate root.
- Refactored `Ti` struct into `TriageExclusionReason` enum in triage
  policies. The old `Ti` struct with `ti_name`, `kind`, and `weight` fields has
  been replaced with a more efficient enum that directly stores exclusion data
  (IP address groups, domain lists, hostname lists, URI lists) eliminating the
  need for the `TiCmpKind` enum.
- Updated `Match` trait implementations for detection events to return actual
  `sensor` and `confidence` field values instead of placeholders.
- Time series data is now stored in RocksDB instead of PostgreSQL. A built-in
  migration will automatically move existing time series data from PostgreSQL
  to RocksDB.
- Simplified HTTP-related event structures by merging `orig_filenames` and
  `resp_filenames` as well as `orig_mime_types` and `resp_mime_types`, and
  renaming `body` to `post_body`.

### Removed

- Legacy PostgreSQL-based time series tables and APIs have been removed.

### Deprecated

- `LineSegment` and `Regression` structures are deprecated as they are no longer
  used in the codebase. They will be removed in a future version.
- Old helper structures (`TopTrendsByColumn`, `ClusterTrend`, `TimeCount`) are
  deprecated and will be fully removed in the future.

### Fixed

- Added missing migrations for `FtpPlainText` and `LdapPlainText`.

## [0.40.0] - 2025-08-13 [YANKED]

### Added

- Added `ClassifierFileManager` for file system-based storage of classifier
  binary data, replacing direct PostgreSQL storage.
- Added new `TorConnectionConn` event kind and event structure for monitoring
  network connections to Tor exit nodes.
- Added hostname uniqueness constraint for nodes across all customers. Node
  hostnames in both `profile` and `profile_draft` fields must now be unique
  globally, preventing hostname conflicts between different customers.
- Added `confidence` and `kind` field to `tidb::Rule` struct.
- `Filter` has a new field, `period` to limit the search within a certain time
  period.

### Changed

- Changed `classifier` column from `Bytea` to `Nullable<Bytea>` in PostgreSQL to
  support migration to file system storage.
- Renamed `HttpThreatFields::duration` to `HttpThreatFields::end_time`
  to follow the project naming convention for temporal fields. This improves
  consistency and clarity in field semantics.

### Removed

- Migration from version 0.29.0 and earlier is no longer supported.
- `Database::insert_column_statistics` is removed. User is advised to use
  `Table<'d, ColumnStats>::insert_column_statistics`.
- The `Indexed` trait is no longer necessary in the public API.
- `Database::get_columns_for_top_n` and `Database::get_top_multimaps_of_model`
  are removed. User is advised to use `Table<'d, CsvColumnExtra>::get_by_model`
  to retrieve `CsvColumnExtra` for the model, and then use
  `Table<'d, ColumnStats>::get_columns_for_top_n` and
  `Table<'d, ColumnStats>::get_top_multimaps_of_model` for retrieving
  corresponding statistics.
- `Database::count_rounds_by_cluster` and `Database::load_rounds_by_cluster` are
  removed. User is advised to use `Table<'d, ColumnStats>::count_rounds_by_cluster`
  and `Table<'d, ColumnStats>::load_rounds_by_cluster` respectively instead.
- `Database::get_column_types_of_model` is removed. User is advised to use
  `Table<'d, ColumnStats>::get_column_types_of_model`.
- `Database::get_top_ip_addresses_of_cluster` and `Database::get_top_ip_addresses_of_model`
  are removed. User is advised to use `Table<'d, CsvColumnExtra>::get_by_model`
  to retrieve `CsvColumnExtra` for the model, and then use
  `Table<'d, ColumnStats>::get_top_ip_addresses_of_cluster` and
  `Table<'d, ColumnStats>::get_top_ip_addresses_of_model` for retrieving
  corresponding statistics.

### Fixed

- Fixed `kind_matches` method in `HttpThreat` to filter out single-character and
  non-alphanumeric tokens from pattern matching, preventing false positives
  when matching attack kinds containing punctuation like "-" against filter
  kinds with hyphens.
- Updated the implementation of the `Match::confidence` trait for `WindowsThreat`
  to return the value of the existing `confidence` field instead of `None`. This
  ensures that threat confidence is accurately represented and used in scoring logic.
- `Event::count_country` includes those events without destination.

## [0.39.0] - 2025-07-07 [YANKED]

### Added

- Added `confidence` field to all Blocklist detection event structures. The
  confidence value is set to 1.0 since Blocklist events are generated when
  user-specified blocklist IPs match, indicating high confidence in the
  detection.
- Added security-related methods to account management:
  `increment_failed_login`, `clear_failed_logins`, `is_account_locked`,
  `suspend_account`, `unsuspend_account`, and `get_accounts_with_security_status`.
- Added automatic account lockout functionality with configurable thresholds
  and time-based expiration for security protection.

### Changed

- Enhanced `Account` model with user security status fields including
  `failed_login_attempts`, `is_locked_out`, `locked_out_until`, and
  `is_suspended` to support comprehensive user security management.

## [0.38.0] - 2025-06-23

### Added

- Added `update_agent_status_by_hostname` public function to `Node` table. This
  function allows updating an agent’s status using the node’s hostname and the
  agent’s ID.
- Added triage functionality for scoring with attributes of each raw event.
  Previously, all detection events always returned a score of 0.0. It now
  compares the values against the provided attribute correctly and returns a
  score.
- Re-exported `RawEventKind` from attrievent crate to decouple version
  dependencies between review-database and review-web.

### Changed

- Renamed `last_time` to `end_time` in event structs within `src/event/*.rs`.
  This is a breaking API change.
- Renamed `BlockList` to `Blocklist` and `block_list` to `blocklist` in line with
  the Rust API Guidelines for acronyms/compound words. Please note that this is
  a breaking change if you were using identifiers affected by this change.
- Completed comprehensive terminology consolidation for blocklist-related terms:
  - Updated all instances of `BLOCK_LIST` constant to `BLOCKLIST`
  - Updated all instances of "Block List" string literals to "Blocklist"
  - Updated all instances of "block list" string literals to "blocklist"
  - Enhanced search arrays by adding "blocklist" as an additional searchable term
    alongside existing "block" and "list" terms for improved discoverability
- Modify the syslog message generation procedure to use dedicated formatter
  instead of Display trait.
- `Filter::host_name` has been renamed to `Filter::hostname` to align with the
  naming convention used in other parts of the codebase.
- Modified the `ValueKind` enum to support different types of input for packet
  attribute triage.
- Modified the `Node` structure to support managing the configuration of all
  external services that communicate with REview.
  - Introduced `ExternalService`, a new structure that stores configuration
    drafts for external services.
  - Introduced `ExternalServiceConfig`, `ExternalServiceStatus`, and
    `ExternalServiceKind` as types used by the `ExternalService` structure.
    - `ExternalServiceConfig` and `ExternalServiceStatus` are aliases of
      existing types (`node::Config`, `node::Status`).
    - `ExternalServiceKind` is a newly introduced enum with variants such as
      `DataStore` and `TiContainer`.
  - Added an `external_services` field of type `Vec<ExternalService>` to the
    `Node` structure to store all external service configurations.
- Modified `EventCategory` to include all MITRE categories.
  `Collection`, `DefenseEvasion`, `Persistence`, `PrivilegeEscalation`,
  `ResourceDevelopment` are added. And the deprecated member `HttpThreat` is removed.

### Fixed

- Corrected instances of `referrer` to `referer` for the HTTP header field name
  to align with the official HTTP standard's spelling (Issue #427).

## [0.37.0] - 2025-04-13

### Changed

- Added `confidence` field to the `BlockListTlsFields`. This change affects the
  `BlockListTls` and `SuspiciousTlsTraffic` events.

### Fixed

- Fixed the ability to filtering detected events by ip address value to work
  properly. This fix ensures that `ExternalDdos`, `MultiHostPortScan`, and
  `RdpBruteForce` with multiple addresses are filtered correctly.
  - Changed the return types of `src_addr` and `dst_addr` in the `Match` trait
    from `IpAddr` to `&[IpAddr]` to support returning one or more IP addresses.
  - Renamed the methods to `src_addrs` and `dst_addrs` to reflect the
    updated functionality.

## [0.36.0] - 2025-03-18

### Changed

- Added `Account::customer_ids` field to store the customer id that the user
  belongs to.

## Fixed

- Fixed learning method matches for the detected events. The previous
  implementation of learning method match used the `EventCategory`, but now all
  detected events have been modified to return `LearningMethod` (via the new
  `learning_method` method added to `Match` trait), so learning method match is
  performed using this value.

## [0.35.0] - 2025-02-22

### Changed

- Updated the Rust edition to 2024. It requires Rust version 1.85.0 or later.

### Fixed

- Fixed an issue where the `attempt_cluster_upsert` database function was not
  updated to reflect the renaming of the `Cluster::sensors` field. It was
  incorrectly referencing `Cluster::event_sources`, which is no longer
  available. This has been corrected by updating the code to use
  `Cluster::sensors` instead.

## [0.34.0] - 2025-01-20

### Added

- Added `Account::theme` field to represent user's selected screen color theme
  on the user interface.
- Added kind keywords for detailed searching of `RepeatedHttpSessions`,
  `NonBrowser`,`ExternalDdos`, `CryptocurrencyMiningPool`, `BlockListDceRpc`
  detection events.

### Changed

- The APIs taking an ip2location database non longer requires a mutable
  reference to the database. This change improves the ergonomics of the API and
  removes the need for locking the database.
- Modified the type of `cluster_id` from `usize` to `Option<usize>` in the
  detection event structures: `ExtraThreat`, `HttpThreatFields`, `HttpThreat`,
  `NetworkThreat`, and `WindowsThreat`, to account for events that may be
  generated from raw data other than clusters.
- Changed the type of `max_parallel_sessions` of `Account` from `Option<u32>` to
  `Option<u8>`, since the value is expected not to exceed the range of `u8`.

## [0.33.1] - 2024-12-20

### Fixed

- Corrected the migration bug introduced in 0.33.0. If the migration function in
  0.33.0 is called with the database version earlier than 0.30.0, it will fail
  to migrate the database, and the database will be left in an inconsistent
  state. This issue has been fixed in this release. The bug does not affect the
  database version 0.30.0 or later. Users who have already migrated to those
  versions, even though they have seen the migration failure message, can safely
  upgrade to this version.

## [0.33.0] - 2024-12-12 [YANKED]

### Changed

- Modified `Table::get_patterns` to take a reference to a slice of tuples
  instead of taking ownership of a vector, making the function more flexible.
- Replaced the term source with sensor, where it refers to a device or software
  that captures or detects raw events.
  - This update affects not only the fields in the event protocol structs such
    as `DnsEventFields::source` to `DnsEventFields::sensor`, but also in the
    following structs:
    - `Cluster::event_sources` to `Cluster::sensors`
    - `ModelBatchInfo::sources` to `ModelBatchInfo::sensors`
    - `Outlier::event_sources` to `Outlier::sensors`
    - `OutlierInfo::source` to `OutlierInfo::sensor`
    - `TriageResponse::source` to `TriageResponse::sensor`
  - With this update, the `syslog_message` function's return value reflects the
    updated terminology, replacing "source=" with "sensor=".

## [0.32.0] - 2024-11-07

### Changed

- `FromKeyValue` is sealed.
- Added a new variant `TimeSeriesGenerator` to `agent::Kind` and renamed below
  variants:
  - `Reconverge` to `Unsupervised`
  - `Hog` to `SemiSupervised`
  - `Piglet` to `Sensor`

### Removed

- `TrustedDomain` no longer implements `serde::Serialize` and
  `serde::Deserialize`. Its serialized form in the database is internal and
  should not be exposed to other modules.

### Fixed

- Fixed the indexed map name for `SamplingPolicy` in `IndexedTable`
  implementation, changing it from `NETWORKS` to `SAMPLING_POLICY`.

## [0.31.0] - 2024-10-01

### Added

- Introduced a new tool, review-migrate, for managing database migrations. The
  tool can be configured using either environment variables or a TOML file. This
  release introduces greater flexibility for managing REview's database
  migrations, allowing users to leverage both environment variables and TOML
  configuration files.
  - Users can provide a TOML configuration file to define the following settings:
    - `data_dir`: Path for REview's database backup storage. Default is the
      backup directory in the current directory.
    - `backup_dir`: Path for REview's local storage. Default is the data
      directory in the current directory.
    - `database_url`: PostgreSQL connection URI. Default is
      "postgres://review@localhost/review".
    - `ca_certs`: A list of CA certificate files to validate the PostgreSQL
      server's certificate.
  - Seamless Compatibility with REview Configurations. Users can reuse the same
    configuration settings from existing REview deployments to migrate databases
    using review-migrate.

### Changed

- Refactored the `UniqueKey` trait to remove the use of `Cow<[u8]>` as the
  return type for `unique_key`. The return type is now specified by an
  associated type `AsBytes<'a>`, allowing for more flexibliity in the
  implementation of `unique_key`.

### Removed

- `Database::cluster_id`: This method was previously used to convert a cluster
  name to a numerical ID when migrating from a name-based key to a numerical
  key. It is no longer needed as we now use numerical keys for clusters.
- `Database::get_top_clusters_by_score`: This method only returned an empty set
  and did not provide any meaningful functionality. `ClusterScore` and
  `ClusterScoreSet`, which were used by this method, have also been removed.

### Fixed

- Fixed an issue introduced in version 0.7.0 where the values of the `min`,
  `max`, `mean`, and `s_deviation` columns in the `description_int` table were
  not being inserted.

## [0.30.0] - 2024-09-03

### Added

- Added `BlockListBootp`, `BlockListDhcp`, `SuspiciousTlsTraffic` events.

### Changed

- Extended the `Table<'d, Account>::update` method signature to include the
  `language` parameter, enabling language updates alongside existing fields.
- Added `category` field to all the detected event structures.
- Added `category` field to TI db and TI rules.
- Modified all the detected events to use its own category field value
  instead of statically assigned values.
- Added fields to some detected event structures
  - `BlockListConn`: `orig_l2_bytes`, `resp_l2_bytes`
  - `TorConnection`: `orig_filenames`, `orig_mime_types`, `resp_filenames`,
    `resp_mime_types`, `post_body`, `state`
- Added `update` method in `TrustedDomain`.
- Improved platform certificate loading process to skip individual certificates
  that fail to load, allowing the rest of the certificates to be loaded
  successfully. Previously, the entire platform certificate loading process
  would fail if any certificate failed to load.
- Combine the detected event structures that share the same fields.
  - `FtpPlainTextFields`, `BlockListFtpFields` -> `FtpEventFields`
  - `LdapPlainTextFields`, `BlockListLdapFields` -> `LdapEventFields`
  - `TorConnectionFields`, `NonBrowserFields` -> `HttpEventFields`

### Removed

- The outlier table has been removed from the PostgreSQL database.

### Fixed

- Resolved an issue in the `NodeTable::update` method, where changes to
  `NodeUpdate::agents` were not being correctly reflected in the database. This
  fix ensures that any updates to agents are now accurately stored and
  retrieved, maintaining consistency between in-memory data structures and
  persistent storage.

### Security

- Updated `diesel-async` to version 0.5. This change allows the use of newer
  versions of Diesel beyond 2.2.2, addressing a reported security vulnerability
  in the previous version.

## [0.29.1] - 2024-08-05

### Fixed

- Corrected the database migration version number to ensure accurate tracking of
  schema changes and upgrades.

## [0.29.0] - 2024-07-25

### Added

- Introduced `Agent`, `AgentKind`, `AgentConfig` to describe data stored in
  `Table<Agent>`.
  - Each `Agent` is uniquely identified by the node id `Agent::node` and
    node-specific agent key `Agent::key`.
  - `AgentConfig` includes the configuration string of an agent following TOML
    format.
- Added new functions to facilitate insert and remove operations for more
  controlled and secure agent management.
- Introduced `Node::agents` to store `agents` of the `node`.
- Introduced `Giganto` to store giganto status and draft configuration in
  `Node::giganto`.
- Added `Account::password_last_modified_at` field to track the timestamp of the
  last password modification.
- Added `Account::language` field to represent user's selected language on the
  user interface.

### Changed

- Updated fields for events detected from HTTP, SMTP, CONN, NTLM, SSH, and TLS
  protocols.
- Modified to provide crypto libraries directly as `builder_with_provider` when
  generating `rustls::ClientConfig`.
- Changed the display message format of `EventMessage` and `Event` to RFC 5424.
  Modified messages will be sent to syslog.
- Used `FromPrimitive` and `ToPrimitive` for converting `EventCategory` instead
  of manually implementing `TryFrom`.
- `EventCategory` definition is moved to `review-protocol`.

### Removed

- `NodeSettings` is removed. Information stored in `Node::settings` and
  `Node::settings_draft` are split:
  - `NodeProfile` reflects node information in `Node::profile` and
    `Node::profile_draft`.
  - Agent-related information is now stored in `Agent::config` and
    `Agent::draft` as TOML-formatted strings.
  - Giganto-related settings from `Node::settings` are removed; those in
    `Node::settings_draft` are stored in `Node::giganto::draft` as
    TOML-formatted strings.

### Fixed

- Corrected `EventCategory` for events:
  - `RdpBruteForce`: Changed from `Exfiltration` to `Discovery`.
  - `HttpThreat`: Changed from `HttpThreat` to `Reconnaissance`.

### Deprecated

- `EventCategory::HttpThreat` is deprecated and replaced with `Reconnaissance`.
  After the modification of all programs using `EventCategory::HttpThreat`
  are completed, the `HttpThreat` category will be deleted.

## [0.28.0] - 2024-05-16

### Added

- Introduced `OutlierInfoKey`, `OutlierInfoValue` to describe data stored in
  `Table<OutlierInfo>`.
- Added new functions for insert and remove operations in outlier info
  management.
- Added `prefix_iter` to `Iterable` trait for database table prefix iteration.
- Added new functions for initialize, update, and get operations in account
  policy management.
- Added `Table<AccessToken>::tokens` for accessing all access tokens for a given
  username.

### Changed

- Changed return type of `Store::outlier_map` to `Table<OutlierInfo>`.
- Moved `OutlierInfo` from `crate::outlier` to `crate`.
- Included `model_id`, `timestamp`, and `is_saved` fields in `OutlierInfo`.
- Changed return type of `Store::account_policy_map` to `Table<AccountPlicy>`.
- Removed redundant log messages in the backup module.

### Removed

- Removed `PrefixMap` from codebase. Use `prefix_iter` in `Iterable` trait
  instead.
- Hidden `Map`, `IterableMap`, `MapIterator` from users for enhanced security.

## [0.27.1] - 2024-04-15

### Added

- Added new `LockyRansomware` detection event.

## [0.27.0] - 2024-04-02

### Added

- Introduced `SamplingInterval`, `SamplingPeriod`, `SamplingKind`,
  `SamplingPolicy` and `SamplingPolicyUpdate` to describe data stored in
  `IndexedTable<SamplingPolicy>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure sampling policy management.
- Introduced `CustomerUpdate` to describe data for updating
  `IndexedTable<Customer>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure customer management.
- Introduced `DataSourceUpdate` to describe data for updating
  `IndexedTable<DataSource>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure data source management.
- Introduced `TriagePolicyUpdate` to describe data for updating
  `IndexedTable<TriagePolicy>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure triage policy management.
- Introduced `Node`, `NodeSettings` and `NodeUpdate` to describe data stored in
  `IndexedTable<Node>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure node management.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure tidb management.
- Introduced `TrustedDomain` to describe data stored in `Table<TrustedDomain>`.
- Added new functions to facilitate insert, remove operations, ensuring a more
  controlled and secure trusted domain management.
- Introduced `TrustedUserAgent` to describe data stored in
  `IndexedTable<TrustedUserAgent>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure trusted user agent management.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure traffic filter management.

### Changed

- Changed the return type of `Store::sampling_policy_map` to
  `IndexedTable<SamplingPolicy>` to enhance security by preventing direct
  exposure of internal structure.
- Changed the return type of `Store::customer_map` to `IndexedTable<Customer>`
  to enhance security by preventing direct exposure of internal structure.
- Moved `crate::types::Customer` and `crate::types::CustomerNetwork` to
  `crate::Customer` and `crate::CustomerNetwork` respectively to align with other
  type definitions.
- Associated `Customer`, `CustomerNetwork`, with the customer data table in the
  database.
- Moved `crate::types::DataSource` and `crate::types::DataType` to
  `crate::DataSource` and `crate::DataType` respectively to align with other
  type definitions.
- Associated `DataSource`, `DataType`, with the customer data table in the
  database.
- Moved `AttrCmpKind`, `Confidence`, `PacketAttr`, `Response`, `ResponseKind`,
  `Ti`, `TiCmpKind`, `TriagePolicy`, `ValueKind` from `crate::types` to `crate`
  in order to align with other type definitions.
- Associated `TriagePolicy` with the triage policy data table in the database.
- Changed the return type of `Store::node_map` to `IndexedTable<Node>`
  to enhance security by preventing direct exposure of internal structure.
- Moved `Tidb`, `TidbKind` and `TidbRule` from `crate::types` to `crate` in order
  to align with other type definitions.
- Changed the return type of `Store::tidb_map` to `Table<Tidb>` to enhance
  security by preventing direct exposure of internal structure.
- Modified `Tidb::new` method to require input string serialization using
  `bincode::DefaultOptions::new().serialize` instead of `bincode::serialize` for
  consistency across the library.
- Replaced `Store::trusted_dns_servers_map` with `Store::trusted_domain_map` for
  consistency and to enhance security by preventing direct exposure of internal
  structure.
- Changed the return type of `Store::trusted_user_agent_map` to
  `Table<TrustedUserAgent>` to enhance security by preventing direct exposure of
  internal structure.
- Moved `TrafficFilter` and `ProtocolPorts` from `crate::types` to `crate` in
  order to align with other type definitions.
- Changed the return type of `Store::traffic_filter_map` to
  `Table<TrafficFilter>` to enhance security by preventing direct exposure of
  internal structure.

## [0.26.0] - 2024-03-11

### Added

- Added `Indexable::id` and `Indexable::make_indexed_key` for `Indexable` trait.
  This enhancement provides users with greater flexibility in customizing the
  `indexed_key` associated with `Indexable` trait.
- Introduced `Network` and `NetworkUpdate` to describe data stored in
  `Table<Network>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure allow network management.
- Introduced `AllowNetwork` and `AllowNetworkUpdate` to describe data stored in
  `Table<Network>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure network management.
- Introduced `BlockNetwork` and `BlockNetworkUpdate` to describe data stored in
  `Table<Network>`.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure block network management.

### Changed

- Introduced `IndexedMap` as the replacement for `IndexedMultiMap` for database
  table types. This change allows for a more streamlined and efficient approach
  to managing entries in the table.
- The customized indexed key implementation allows for more tailored and efficient
  indexing strategies.
- Changed the return type of `Store::network_map` to `IndexedTable<Network>`
  to enhance security by preventing direct exposure of internal structure.
- Replaced `IndexedMap::get_by_id` function with `Indexed::get_by_id`, providing
  a more structured and type-safe result.
  - Previously, the function returned a binary representation of the key-value
    pair: `Result<(Option<impl AsRef<[u8]>>, Option<impl AsRef<[u8]>>)>`.
  - Now, it returns `Result<Option<T>>`, where T is the entry type.
  - The type T must implement the `Indexable` and `FromKeyValue` traits.
  - This change enhances security by avoiding direct exposure of binary data.
- Modified `Node` to have `name` and `name_draft` field, replacing its previous
  location within `NodeSetting`. Also, renamed `as_is` and `to_be` to `setting`
  and `setting_draft`.
- `Store::network_tag_set` now returns `TagSet` instead of `IndexSet`. This
  change is made to leverage the new `TagSet` structure for a more user-friendly
  approach in accessing tags. The `TagSet` allows users to interact with tags
  through the `Tag` struct, which includes `name` and `id` fields, offering a
  more straightforward and human-readable format compared to the raw binary
  format exposed by `IndexSet`.
- Replaced the `IndexedTable<Category>::get`, `IndexedTable<Qualifier>::get` and
  `IndexedTable<Status>::get` method with the more general function
  `IndexedTable<R>::get_by_id`. This change enhances flexibility by allowing
  retrieval based on any type R rather than being limited to a specific
  category. Existing code using get for categories should be updated to use
  get_by_id with the appropriate type.
- Changed the return type of `Store::allow_network_map` to
  `IndexedTable<AllowNetwork>` to enhance security by preventing direct exposure
  of internal structure.
- Changed the return type of `Store::block_network_map` to
  `IndexedTable<BlockNetwork>` to enhance security by preventing direct exposure
  of internal structure.

### Removed

- `IndexedMultiMap` has been removed from the codebase, for table that currently
  use `IndexedMultiMap` use `IndexedMap` with a customized
  `Indexable::make_indexed_key` for entries stored instead.
- `IndexedSet` has been removed, replaced by `TagSet`.
- `csv_column_extra` table from PostgreSQL database is now permanently removed.
  - To ensure data integrity and avoid potential data loss, users currently
    utilizing review-database versions below 0.25.0 must migrate to version
    0.25.0 before proceeding with any further migrations.

## [0.25.0] - 2024-03-05

### Added

- Introduced the `UniqueKey` trait to provide a standardized way to retrieve a
  unique, opaque key (`Cow<[u8]>`) for instances of structs used as records in
  the database.
- Implemented `iter` method not only for `Table<Account>` but for all `Table<R>`
  and `IndexedTable<R>` where `R` implements `DeserializedOwned`, through the
  newly-introduced `Iterable` trait. This enhancement enables the `iter` method
  to be used universally on any table that contains a record that can be
  deserialized from a key-value entry, extending its functionality beyond just
  the `Table<Account>`.
- Added new functions to facilitate insert, revoke, and containment operations,
  ensuring a more controlled and secure access_token management.
- Added new functions to facilitate insert, remove, get and list operations,
  ensuring a more controlled and secure filter management.
- Introduced a new data structure `TagSet` to facilitate easier access and
  manipulation of tags stored in the database.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure template management.
- Introduced `Structured`, `Unstructured`, `StructuredClusteringAlgorithm` and
  `UnstructuredClusteringAlgorithm` to describe data stored in `Table<Template>`.
- Introduced `TriageResponse` to describe data stored in
  `IndexedTable<TriageResponse>`.
- Introduced `TriageResponseUpdate` to support `TriageResponse` record update.
- Added new functions to facilitate insert, remove, and update operations,
  ensuring a more controlled and secure triage response management.
- Introduced `TorExitNode` to describe data stored in `Table<TorExitNode>`.
- Added new functions to facilitate replace and list operations, ensuring a
  more controlled and secure tor exit node management.

### Changed

- Moved the csv_column_extra table from the PostgreSQL database to RocksDB.
  - The csv_column_extra table data is now stored in RocksDB for improved
    performance and scalability.
  - A migration function has been provided to seamlessly transition data from
    the old PostgreSQL table to RocksDB.
- The `Indexable::key()`, `Indexable::indexed_key()`, `IndexedMapUpdate::key()`,
  method now returns a `Cow<[u8]>` instead of `&[u8]`. This change was
  introduced to provide greater flexibility and avoid potential ownership and
  borrowing issues. `Cow<[u8]>` allows users to efficiently handle both owned
  and borrowed data, depending on their specific use case.
- `backup::restore` and `Database::add_time_series` no longer leave log messages
  regarding the result of their database operations, since the messages don't
  provide any information that the caller doesn't already have. This change aims
  to reduce unnecessary verbosity and improve the overall clarity and
  readability of the log output. The same information, if needed, can be
  obtained by checking the return value of each function, and the caller can
  decide whether to log it or not.
- Changed the return type of `Store::access_token_map` to `Table<AccessToken>`
  to enhance security by preventing direct exposure of `Map`.
- The `get_by_id` method in the `IndexedMap` struct has been updated to return a
  key-value pair (`(Vec<u8>, Vec<u8>)`) instead of just the value (`impl
AsRef<[u8]>`). This change accommodates scenarios where the information stored
  in a key may not be present in the value for some Column Families. Previously,
  if you called `get_by_id` with a specific ID, you would receive the
  corresponding value as `Option<impl AsRef<[u8]>>`. Now, calling `get_by_id`
  with an ID will return an `Option` containing a tuple of `Vec<u8>` for both
  the key and the value, effectively giving you direct access to the stored key
  along with its corresponding value.
- Changed the return type of `Store::filter_map` to `Table<Filter>` to
  enhance security by preventing direct exposure of `Map`.
- Modified `Filter` struct to include the `username` property, representing the
  associated username for the specific `Filter`.
- Changed the return type of `Store::model_indicator_map` to
  `Table<ModelIndicator>` to enhance security by preventing direct exposure of
  `Map`.
- Moved member functions of `ModelIndicator` that are related to database
  operations under `Table<ModelIndicator>` to facilitate insert, remove, update,
  get and list operations, ensuring a more controlled and secure model indicator
  management and improved code organization.
- Modified `ModelIndicator` struct to include the `name` property, representing
  the associated name for the specific `ModelIndicator`.
- `Store::event_tag_set` and `Store::workflow_tag_set` now returns `TagSet`
  instead of `IndexSet`. This change is made to leverage the new `TagSet`
  structure for a more user-friendly approach in accessing tags. The `TagSet`
  allows users to interact with tags through the `Tag` struct, which includes
  `name` and `id` fields, offering a more straightforward and human-readable
  format compared to the raw binary format exposed by `IndexSet`.
- Changed the return type of `Store::template_map` to `Table<Template>` to
  enhance security by preventing direct exposure of `Map`.
- The Template type has been replaced with the enum type. This modification
  reflects the diverse templates supported by the database.
- Changed the return type of `Store::triage_response_map` to
  `IndexedTable<TriageResponse>` to enhance security by preventing direct
  exposure of `IndexedMap`.
- Changed the return type of `Store::tor_exit_node_map` to `Table<TorExitNode>`
  to enhance security by preventing direct exposure of `Map`.
- Modify the kind value of the Blocklist/CryptocurrencyMiningPool/TorConnection
  event that implements the Match trait. This fix allows the kind filter in
  GraphQL queries that retrieve the event to work correctly.
- Modified `Node` struct to include the `as_is` and `to_be` fields,
  with existing field values migrated to the `to_be` field.

### Deprecated

- `csv_column_extra` table from PostgreSQL database is now deprecated.

### Removed

- The `Table::get_range` method has been removed in favor of a more consistent
  and versatile iteration method. Users will now utilize the `Table::iter`
  method for traversing records within a table. This change aims to streamline
  the interface and improve the overall usability of the database access
  patterns.
- The status and qualifier tables have been permanently removed from the
  PostgreSQL database in this release.
  - To ensure data integrity and avoid potential data loss, users currently
    utilizing review-database versions below 0.24.0 must migrate to version
    0.24.0 before proceeding with any further migrations.
- The `backup::schedule_periodic` function has been permanently removed. Users
  are advised to update their codebase accordingly and leverage alternative
  methods for scheduling periodic backups.
- The `backup::recover` and `Store::recover` functions have been removed. These
  functions were designed to attempt recovery from the most recent backup until
  success. We recommend implementing backup recovery strategies at the
  application level to better suit specific needs.
- The `FromKeyValue` implementation for `DeserializeOwned` has been removed. This
  change was made to ensure that the `FromKeyValue` trait is only implemented for
  types that are explicitly intended to be deserialized from key-value entries.

### Fixed

- Corrected key order in the `batch_info` Column Family.
  - The order was adjusted due to Little-Endian Serialization.
  - After the correction, it now uses the Big-Endian format.

## [0.24.0] - 2024-01-29

### Changed

- Updated the `insert` and `update` methods in the `Tidb` class to simplify
  return types and remove unnecessary cloning. These methods no longer return
  redundant tuple values `(String, String)` representing the name and version of
  the TI database, instead returning a `Result<()>`. Additionally, the update
  eliminates the need for cloning `name` and `version`, as these values are now
  directly accessible through the public member variables of the `Tidb`
  instance.
- Moved the qualifier table from the PostgreSQL database to RocksDB.
  - The qualifier table data is now stored in RocksDB for improved performance
    and scalability.
  - A migration function has been provided to seamlessly transition data from
    the old PostgreSQL table to RocksDB.
- Moved the status table from the PostgreSQL database to RocksDB.
  - The status table data is now stored in RocksDB for improved performance
    and scalability.
  - A migration function has been provided to seamlessly transition data from
    the old PostgreSQL table to RocksDB.
- Modified `Node` fields.

### Deprecated

- `qualifier` table from PostgreSQL database is now deprecated.
- `status` table from PostgreSQL database is now deprecated.

### Removed

- `Table<Account>` no longer implements `IterableMap`. Instead, the user should
  use `Table<Account>::iter` to iterate over the accounts in the database. This
  change eliminates the need for callers to deserialize records manually,
  simplifying the interaction with the accounts table.

## [0.23.0] - 2024-01-18

### Added

- Added three detection events:
  - `WindowsThreat`: This is a detection event for windows sysmon events.
  - `NetworkThreat`: This is a detection event for network events.
  - `ExtraThreat`: This is a detection event for misc log events. This event
    replaces the place of `EventKind::Log` because it stores detections from
    unstructured Log data and composite data (network event/sysmon events).
    Also, because `EventKind::Log` is still not in actual use today, there is
    no migration processing for that change.

### Changed

- `IndexedTable<Category>::add` has been replaced with
  `IndexedTable<Category>::insert`, to be consistent with the `HashMap` API.
- `TimeSeriesUpdate::time` has been removed for simplification.
- `batch_ts` argument has been added to `add_time_series`.

### Removed

- The category table has been permanently removed from the PostgreSQL database
  in this release.
  - To ensure data integrity and avoid potential data loss, users currently
    utilizing review-database versions below 0.22.0 must migrate to version
    0.22.1 before proceeding with any further migrations.
- A generic definition of `IndexedTable::insert` has been removed; each table
  implements its own `insert` function.

## [0.22.1] - 2024-01-10

### Fixed

- The default implementation of `Indexed::update` has a code that it assumes the
  implementor is using key + id as the primary key in RocksDB. This is not true
  for `IndexedMap`, which uses only the key as the primary key. This version
  fixes the issue by using `indexed_key`, which behaves differently depending
  on the implementor.
- The default implementation of `Indexed::update` doesn't allow duplicated keys
  which might not be true for `IndexedMultimap`. This version fixes the issue by
  guard it with a check.

## [0.22.0] - 2024-01-09

### Added

- `migrate_backend` function is provided for user to transfer data between
  PostgreSQL and RocksDB for a seamless backend transition.

### Changed

- Ensures that when updating elements in `Map` and `IndexedMap`, the system now
  checks whether the new key already exists in the database. This prevents
  unintentional overwrites or conflicts, providing a more robust and reliable
  update mechanism.
- Moved the category table from the PostgreSQL database to RocksDB.
  - The category table data is now stored in RocksDB for improved performance
    and scalability.
  - A migration function has been provided to seamlessly transition data from
    the old PostgreSQL table to RocksDB.
- `nodes` table's fields are modified. Migration of data is supported by
  function `migrate_0_20_to_0_22`.

### Deprecated

- `category` table from PostgreSQL database is now deprecated.

## [0.21.0] - 2023-12-01

### Added

- Introduced the `batch_ts` attribute to the `Statistics` module, providing users
  with the ability to retrieve the timestamp associated with the batch of column
  statistics. This information is valuable for tracking changes over time and
  aligning statistical insights with specific data batches.

### Changed

- Removed `batch_info` and `scores` arguments from `Model::from_storage`
  function. These arguments were previously used for custom initialization of
  the `batch_info` and `scores` fields within the model. This change means that
  when you create a model using `Model::from_storage`, the `batch_info` and
  `scores` fields will now be initialized with their default values. If you
  previously relied on custom values for these fields, you will need to update
  your code accordingly.

### Removed

- `event_range` Table Removal:
  - The `event_range` table has been removed from the database schema.
  - Information previously stored in `event_range` is now managed using the
    `column_description` and `batch_info` tables.

## [0.20.0] - 2023-10-06

### Added

- Added public accessors for the `model` field in the `BatchInfo` and `Scores` structs.

### Changed

- Modified `Kerberos` event fields.

### Fixed

- Use a Rust struct that matches the Postgres table schema when loading a model
  from the Postgres database.

## [0.19.0] - 2023-09-25

### Added

- Added a 'BlockList' event with `dcerpc`, `dns`, `http`, `kerberos`, `ldap`,
  `mqtt`, `nfs`, `ntlm`, `rdp`, `smb`, `smtp`, `ssh`, `tls` protocol.

### Fixed

- Fixed PostgreSQL Error when query column statistics on Web UI.

## [0.18.0] - 2023-09-07

### Added

- Introduced a new column `version` within the model table of the database. It
  indicates the specific version associated with each model. Existing model
  entry will have default version 0.
- Introduced new database tables `BATCH_INFO` and `SCORES` to facilitate the
  recording of batch information and scores.
- Introduced the `ModelSql` struct, aimed at encapsulating all information
  related to models stored in the PostgreSQL database.
- Introduced the `ModelDigest` struct, designed to encapsulate all the
  information necessary for the web user interface.
- Requires a 16 bytes long header for serializing or deserializing `Model`, encoded
  with version, kind, format version information for `Model`.

### Changed

- Updated the `Model` struct, encompassing all the information pertinent to a
  model.
- Return deleted model id for `delete_model`.
- Enhanced and Modified `add_model`, `update_model` for improved usability and
  clarity. The functions now accept a single parameter of type `SqlModel`
  encapsulating various attributes that are required for adding or updating a
  model.
- Updated `load_model_by_name` to return a `SqlModel` struct, encapsulating
  various attributes that are required by user.

### Removed

- Removed obsoleted PostgresQL function `attempt_outlier_upsert`

## [0.17.1] - 2023-08-22

### Fixed

- Fix wrong initial counting of events.

## [0.17.0] - 2023-08-07

### Added

- Added a 'blockList' event with `conn`, `ftp` protocol.

### Removed

- Removed database migration support for versions prior to 0.12.0. This change
  will allow us to focus on supporting the latest and most stable versions,
  ensuring a more efficient development and maintenance process.

  Please note that if you are currently using a version of the application
  earlier than 0.12.0, database migration support has been deprecated and will
  no longer be available.

  - Users on versions prior to 0.12.0 will need to manually manage their
    database schema updates if they choose to continue using these older
    versions.
  - We highly recommend upgrading to the latest version (0.12.0 or later) to
    benefit from the most recent features, bug fixes, and ongoing support.

## [0.16.0] - 2023-07-25

### Changed

- Modified `FtpBruteForce`, `LdapBruteForce`, `RdpBruteForce` fields to align
  with the event fields provided.

### Fixed

- Fixed a critical issue that caused a PostgreSQL database error when attempting
  to delete a model from the system. The error occurred due to improper handling
  of foreign key constraints during the deletion process.

## [0.15.2] - 2023-07-06

### Added

- Added a `CryptocurrencyMiningPool` event with `dns` protocol.

### Changed

- Renamed `ExternalDDos` to `ExternalDdos` and `ExternalDDosFields` to
  `ExternalDdosFields` in line with the Rust API Guidelines. This change
  improves consistency with the way acronyms are capitalized in UpperCamelCase.
  According to the guidelines, acronyms and contractions of compound words are
  to be treated as one word. For example, use `Uuid` instead of `UUID`, `Usize`
  instead of `USize`, or `Stdin` instead of `StdIn`.

  Please note that this is a breaking change and you will need to update your
  code if you have been using the old naming convention. We apologise for any
  inconvenience this may cause, but we believe this change will bring greater
  consistency and readability to the codebase.

- Removed `src_port` field from `FtpBruteForce` and `LdapBruteForce` events. to
  align with the event fields provided by hog.
- Modified `LdapPlainText` fields to appropriate LDAP event fields from wrong
  fields. This changes require updates in dependent projects due to complete
  change of the fields.
- Modified `FtpBruteForce` by adding an `is_internal` field which is a boolean
  indicating whether it is internal or not.

[0.64.0]: https://github.com/aicers/review-database/compare/0.63.0...0.64.0
[0.63.0]: https://github.com/aicers/review-database/compare/0.62.0...0.63.0
[0.62.0]: https://github.com/aicers/review-database/compare/0.61.0...0.62.0
[0.61.0]: https://github.com/aicers/review-database/compare/0.60.1...0.61.0
[0.60.1]: https://github.com/aicers/review-database/compare/0.60.0...0.60.1
[0.60.0]: https://github.com/aicers/review-database/compare/0.59.0...0.60.0
[0.59.0]: https://github.com/aicers/review-database/compare/0.58.0...0.59.0
[0.58.0]: https://github.com/aicers/review-database/compare/0.57.0...0.58.0
[0.57.0]: https://github.com/aicers/review-database/compare/0.56.0...0.57.0
[0.56.0]: https://github.com/aicers/review-database/compare/0.55.0...0.56.0
[0.55.0]: https://github.com/aicers/review-database/compare/0.54.0...0.55.0
[0.54.0]: https://github.com/aicers/review-database/compare/0.53.0...0.54.0
[0.53.0]: https://github.com/aicers/review-database/compare/0.52.0...0.53.0
[0.52.0]: https://github.com/aicers/review-database/compare/0.51.0...0.52.0
[0.51.0]: https://github.com/aicers/review-database/compare/0.50.0...0.51.0
[0.50.0]: https://github.com/aicers/review-database/compare/0.49.0...0.50.0
[0.49.0]: https://github.com/aicers/review-database/compare/0.48.0...0.49.0
[0.48.0]: https://github.com/aicers/review-database/compare/0.47.0...0.48.0
[0.47.0]: https://github.com/aicers/review-database/compare/0.46.0...0.47.0
[0.46.0]: https://github.com/aicers/review-database/compare/0.45.0...0.46.0
[0.45.0]: https://github.com/aicers/review-database/compare/0.44.1...0.45.0
[0.44.1]: https://github.com/aicers/review-database/compare/0.44.0...0.44.1
[0.44.0]: https://github.com/aicers/review-database/compare/0.43.0...0.44.0
[0.43.0]: https://github.com/aicers/review-database/compare/0.42.0...0.43.0
[0.42.0]: https://github.com/aicers/review-database/compare/0.41.0...0.42.0
[0.41.0]: https://github.com/aicers/review-database/compare/0.40.0...0.41.0
[0.40.0]: https://github.com/aicers/review-database/compare/0.39.0...0.40.0
[0.39.0]: https://github.com/aicers/review-database/compare/0.38.0...0.39.0
[0.38.0]: https://github.com/aicers/review-database/compare/0.37.0...0.38.0
[0.37.0]: https://github.com/aicers/review-database/compare/0.36.0...0.37.0
[0.36.0]: https://github.com/aicers/review-database/compare/0.35.0...0.36.0
[0.35.0]: https://github.com/aicers/review-database/compare/0.34.0...0.35.0
[0.34.0]: https://github.com/aicers/review-database/compare/0.33.1...0.34.0
[0.33.1]: https://github.com/aicers/review-database/compare/0.33.0...0.33.1
[0.33.0]: https://github.com/aicers/review-database/compare/0.32.0...0.33.0
[0.32.0]: https://github.com/aicers/review-database/compare/0.31.0...0.32.0
[0.31.0]: https://github.com/aicers/review-database/compare/0.30.0...0.31.0
[0.30.0]: https://github.com/aicers/review-database/compare/0.29.1...0.30.0
[0.29.1]: https://github.com/aicers/review-database/compare/0.29.0...0.29.1
[0.29.0]: https://github.com/aicers/review-database/compare/0.28.0...0.29.0
[0.28.0]: https://github.com/aicers/review-database/compare/0.27.1...0.28.0
[0.27.1]: https://github.com/aicers/review-database/compare/0.27.0...0.27.1
[0.27.0]: https://github.com/aicers/review-database/compare/0.26.0...0.27.0
[0.26.0]: https://github.com/aicers/review-database/compare/0.25.0...0.26.0
[0.25.0]: https://github.com/aicers/review-database/compare/0.24.0...0.25.0
[0.24.0]: https://github.com/aicers/review-database/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/review-database/compare/0.22.1...0.23.0
[0.22.1]: https://github.com/aicers/review-database/compare/0.22.0...0.22.1
[0.22.0]: https://github.com/aicers/review-database/compare/0.21.0...0.22.0
[0.21.0]: https://github.com/aicers/review-database/compare/0.20.0...0.21.0
[0.20.0]: https://github.com/aicers/review-database/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/review-database/compare/0.18.0...0.19.0
[0.18.0]: https://github.com/aicers/review-database/compare/0.17.1...0.18.0
[0.17.1]: https://github.com/aicers/review-database/compare/0.17.0...0.17.1
[0.17.0]: https://github.com/aicers/review-database/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/review-database/compare/0.15.2...0.16.0
[0.15.2]: https://github.com/aicers/review-database/compare/0.15.1...0.15.2

//! Device identification (DAI): the configuration (the settings, the sites,
//! the relay site table, the sensor site history and the configuration
//! epochs of each customer's sensors), the observations agents send, their
//! read cursors and the restore generation, and the devices, bindings and
//! device attributes slot application derives from the observations.
//!
//! Every write here is one optimistic transaction, retried from the start on
//! a commit conflict, and a refusal commits nothing. Every write of a
//! customer's core DAI configuration first reads and increments the customer's
//! `dai site policy guard` row, as does every time series generation policy
//! save that checks the policy's site, so two of them for one customer conflict
//! and the retried one checks again against the new state.
//!
//! Times are nanoseconds since the UNIX epoch (UTC). A site change takes
//! effect at the first 5-minute boundary (a whole multiple of 300 seconds)
//! strictly after the write: until then the change is scheduled, and the
//! sites in effect are those before it.
//!
//! # Sites and channels
//!
//! A *site* is a part of a customer's network in which an IP address names one
//! host at a time. It lists sensors, and each sensor is in one site: the one
//! that lists it, else the customer's default site.
//!
//! A sensor can see several networks that use the same private range, one per
//! *channel*, the combination of sensor, input port and channel VLAN tag
//! ([`ChannelMember`](crate::ChannelMember)). A site can therefore list
//! channels as well. A channel that no site lists is in the site of its sensor,
//! so that a customer whose sensors each see one network assigns sensors only.
//! Sites apply whether device identification is on or off.
//!
//! - **Identity.** Two channels are the same only if all three parts are equal.
//!   A `channel_vlan` of `None`, no tag, is a value of its own, not a wildcard.
//!   Within a customer a channel is in at most one site, and is listed there
//!   once. It need not have a name in the `channels` table.
//! - **Writes.** [`Store::create_dai_site`] and [`Store::update_dai_site`] take
//!   the sensors and channels they are given from whatever site listed them, in
//!   the same transaction. Moving a sensor moves no channel of it that a site
//!   lists, not even one listed in the site the sensor leaves. The default site
//!   can list channels, and nothing else of it can be changed.
//! - **Policies.** A time series generation policy has one site, and each of its
//!   sensors is in that site or has a listed channel in it. A site write keeps
//!   this so; see "Sites of policies" below.
//! - **History.** `dai sensor site history` holds, per sensor, effective time
//!   and customer, the whole assignment of the sensor: its own site and the site
//!   of each of its listed channels. A write adds a row for each sensor whose
//!   assignment it changes, or replaces the customer's row at the same boundary.
//!   [`Store::dai_sensor_site`] reads the site of a sensor from it, and
//!   [`Store::dai_channel_site`] that of a channel. Stored observations and
//!   detections are not assigned again.
//! - **Site map.** [`Store::dai_site_map`] reads the histories of the last 30
//!   days of all sensors and policies of a customer at once, for those that
//!   decide the site of a record elsewhere. It also lists every time in which a
//!   sensor was not the customer's.
//! - **Sites in use.** They are the sites of the customer's sensors and the site
//!   of every listed channel. A customer is *multi-site* if there are two or
//!   more. [`Store::dai_sites_in_use`] reads them.
//! - **Resolving an address.** [`Store::dai_resolve`] takes at most one of a site
//!   token, sensors and channels to choose the site. A sensor stands for its own
//!   site and those of its listed channels, and gives no answer if they differ,
//!   so an address seen on a sensor of several sites is resolved by its channel.
//!   An internal address of a multi-site customer without a device is
//!   `ip:<site token>/<IP>`, whether device identification is on or off. While
//!   it is off every answer is such an IP subject or `ip:<IP>`, and nothing
//!   stored about devices and addresses is read; turning it on again brings the
//!   answers from the stored data back.
//! - **Sensors of a site.** Where a method asks which sensors belong to a site,
//!   it takes each sensor whose own site it is and each that has a listed
//!   channel in it, so one sensor can belong to several sites. This decides the
//!   evidence gaps of [`Store::dai_resolve`], the sites of
//!   [`Store::dai_collection_status`], the targets of
//!   [`Store::dai_active_query_targets`] and the sites of
//!   [`Store::dai_range_candidates`]. A sensor that no node gives any more counts
//!   in the same way while a site lists it or a channel of it. Once none does, as
//!   none ever did for a sensor of the default site, it counts for the times before
//!   its node was removed or, if that is later, before the removal of its last
//!   channel took effect, and for no later time.
//! - **Whose a sensor is.** A sensor counts as a customer's only in the time in
//!   which it belonged to it, whatever the sites and channels of the customer still
//!   name; see "Moving a sensor to another customer" below.
//! - **Storage sensors.** A storage sensor stores packets and sends no traffic
//!   records, so it takes no part in the evidence gaps of
//!   [`Store::dai_resolve`], the targets of [`Store::dai_active_query_targets`]
//!   and [`Store::dai_collection_status`], even if a site lists it or a channel
//!   of it. What it collected before it became one is left out too, and counts
//!   again once it is none any more. A sensor name is a storage sensor of a
//!   customer if every sensor agent that gives the customer this name has the
//!   role [`SensorRole::Storage`](crate::SensorRole::Storage), as
//!   [`sensor_role`](crate::sensor_role) reads it from the applied configuration
//!   in the same snapshot as the rest of the answer. A name that no node gives
//!   the customer is none. Everywhere else a storage sensor counts as any other:
//!   for the sites in use, the site of a resolve item that names it, the
//!   customer it belongs to, the application of its observations, the policies
//!   and the deletion of the customer's data.
//!
//! An online restore refuses an older backup, whose sites and history have
//! another form and were in other tables, and a database that still has those
//! tables does not open. There is no format-version change and no migration.
//!
//! # Sites of policies
//!
//! A time series generation policy counts records of one site, its own
//! ([`TimeSeriesGenerationPolicy::site`](crate::TimeSeriesGenerationPolicy::site)).
//! *What it counts* are, for each of its sensors, the channels of the sensor that
//! its site lists and, as one more item, all the channels no site lists together,
//! if the sensor itself is in the site.
//!
//! [`Store::create_dai_site`] and [`Store::update_dai_site`] judge every policy of
//! the customer, drafts too, by what it counts before and after the write. Before
//! is the site table just before this write, scheduled changes included, with the
//! policy's latest site, scheduled or not. The first rule that applies decides:
//!
//! 1. **Unchanged.** The policy's site has the same items as before. Nothing
//!    happens to the policy.
//! 2. **Follow.** Another site has now exactly the items the policy counted. The
//!    policy's site becomes that site, even if it could keep the old one.
//! 3. **Block.** A sensor of the policy is no longer in the policy's site and has
//!    no listed channel in it. The whole write is refused, with every such policy.
//! 4. **Count changes.** Otherwise the policy stays as it is and counts more or
//!    fewer channels from then on.
//!
//! A policy that follows gets a row in its site history, effective when the new
//! assignment is, at the next 5-minute boundary, in the transaction of the site
//! write. A row already at that boundary is replaced, so that the site in effect
//! until then stays if the table changes again. A fixed policy follows too, and
//! keeps its state, assignee and Data Store.
//!
//! [`Store::check_dai_site_creation`] and [`Store::check_dai_site_update`] tell what
//! a write would do to the policies without writing.
//!
//! [`Store::remove_dai_site`] refuses a site that is the site of a policy in the row
//! of the policy's site history in effect or in a later one. Earlier rows do not
//! count, so a history can name a site that is no longer stored.
//!
//! # Observations
//!
//! An agent reduces sensor records to observations in 5-minute *slots*
//! (`[slot_start, slot_start + 300 s)`, `slot_start` a multiple of 300 s)
//! per (sensor, observation kind) and sends each slot as one send of one or
//! more parts. The store keeps, per (sensor, kind), the agent's read
//! position: the **cursor**, the slot boundary up to which every slot is
//! confirmed stored, the **read floor**, before which no record is counted,
//! and the slots marked for re-extraction. A **restore generation** tells
//! the agent that a backup was restored and its state is stale.
//!
//! ## Channels of observations
//!
//! An agent can count some channels of a sensor apart. An observation of one of
//! those names its channel in
//! [`DaiObservation::channel`](review_protocol::types::DaiObservation::channel).
//! Those of all other channels are merged and name none.
//!
//! - **Kept apart.** The channel is part of what identifies a row of
//!   `dai observations`, `dai observation summaries` and `dai pending`, with the
//!   sensor, the kind, the identifier and, but for a summary, the slot. No
//!   channel, an untagged channel (a `channel_vlan` of `None`) and a tagged one
//!   are three different things.
//! - **Site.** The site of an observation is looked up at the start of its slot,
//!   in the sensor site history row of the sensor and the customer in effect
//!   then: with a channel, the site of exactly that channel, or that of the
//!   sensor if the row does not list it; without one, the site of the sensor,
//!   also if the sensor has listed channels. Without such a row it is the
//!   default site. When the observation arrives does not matter. Relayed DHCP
//!   goes by the relay site table first; see [`Store::apply_dai_slot`].
//! - **Use.** The site is that of the stored observation, of the address activity
//!   and of everything applying the observation derives. Observations of one
//!   sensor, slot, kind and identifier that differ only in channel are evidence
//!   of their own at each site if their sites differ, and merge into one piece
//!   of evidence if their site is the same, as those of two sensors of one site
//!   do.
//! - **Per sensor.** Cursors, sends of slots, late slots and re-extraction
//!   marks, the catch-up, evidence gaps, configuration epochs, earliest pending
//!   slots, resolver points and range days know no channel. So **a loss of
//!   records on a single channel does not show as an evidence gap**: progress is
//!   kept per sensor, and goes on while other channels of it deliver.
//!
//! A sensor's customer is the customer of the node carrying it, when the
//! node table names the sensor for exactly one customer; a name it gives
//! for no customer, or for two or more, is not a *customer sensor*.
//!
//! ## Observations left out
//!
//! An agent limits how many observations it holds. When it reaches a limit it sends
//! the slot without some of them, and says in each part of the send how many it left
//! out:
//!
//! - [`left_out`](review_protocol::types::DaiObservationBatch::left_out): because of
//!   a limit over many devices or the whole slot. It isn't known which devices they
//!   were about, so what is known of any device in that time can be incomplete.
//! - [`left_out_one_device`][one-device]: only because one device had too many. Those of
//!   all others are complete as far as this number goes.
//!
//! [one-device]: review_protocol::types::DaiObservationBatch::left_out_one_device
//!
//! Both are 0 as a rule. They count how often an observation was left out, so only
//! whether one is 0 is exact. Such a send completes the slot as any other: the cursor
//! moves on, what was sent is used, and the slot is only marked, as a *cut slot*.
//!
//! - **What is stored.** `dai cut slots` has a row for each cut slot of a customer,
//!   sensor and kind, with the two numbers and the `counted_from` of the send they
//!   are from. The customer is the one the send was finished for. The transaction
//!   that finishes the send writes the row. There is none for a kind the customer has
//!   off.
//! - **Several sends of a slot.** A later send adds its observations to what the
//!   earlier ones stored. So the numbers with the earlier `counted_from` are kept, and
//!   of two sends with the same one those with the smaller `left_out`, or if that is
//!   equal, with the smaller `left_out_one_device`. The numbers of one send always stay
//!   together. A send with both numbers 0 deletes the row if its `counted_from` is not
//!   later than the one in it, and leaves no trace otherwise: if one that left
//!   something out comes after it, the row is written.
//! - **Answers.** Only a row with a `left_out` above 0 of a gap kind (see
//!   [`Store::dai_resolve`]) changes an answer, one whose time or window overlaps the
//!   slot, at a site the sensor belonged to then. A device stays the answer, with low
//!   certainty. An ambiguous answer stays as it is. An answer that is only the IP
//!   address becomes an evidence gap with the same subject. The explanation has the cause
//!   [`ObservationsLeftOut`](crate::DaiGapCause::ObservationsLeftOut) in each case. No
//!   other read of devices depends on cut slots, [`Store::dai_device_occupancies`] and
//!   [`Store::dai_resolve_endpoints`] included.
//! - **Collection status.** [`DaiCollectionStatus::cut_slots`] lists those of the last
//!   30 days, of all kinds and with either number.
//! - **Change feed.** When the `left_out` of a slot goes from 0, or from no row, to
//!   above 0, the change
//!   [`ObservationsLeftOut`](crate::DaiFeedChange::ObservationsLeftOut) is written in
//!   the same transaction, unless the customer got one for the same sensor and kind
//!   less than 24 hours from `now`. `dai cut slot notices` keeps when that was.
//! - **Whose they are.** The customer in the key alone decides it, also for a sensor
//!   that moved to another customer or that no site lists. Those of a sensor are left
//!   out, as its catch-up gaps are, as long as it is a storage sensor of the customer.
//! - **Retention.** A cut slot is deleted once it ended before the customer's history
//!   period, and the time of a change once it is older than 24 hours.
//!   [`Store::delete_dai_customer`] deletes both of the customer.
//!
//! An online restore refuses an older backup, which lacks the two tables. The sends
//! that releases up to 0.107.0 stored in `dai slot sends` have no such numbers. They are
//! not converted, and reading one is an error or gives wrong values, so that
//! [`Store::store_dai_observations`] fails for another part of it and the step of
//! [`Store::apply_dai_retention_step`] that comes to the sends can fail each time.
//! Deleting the rows of the `dai slot sends` and `dai send parts` tables once, when
//! updating, resolves this. A send that was not finished is then sent again.
//!
//! ## Moving a sensor to another customer
//!
//! A sensor name *moves* when a write of a node gives it to another customer than
//! the last one it had: when [`SensorCustomerTable`](crate::SensorCustomerTable)
//! gets a new entry for a name with an earlier entry of another customer, or of
//! none. A new name, a removal alone and the same customer again are no move. The
//! records of the time before the move are those of the earlier customer, and are
//! never stored for the new one.
//!
//! The **time of the move** is that of the entry. The **border** is the start of
//! the first slot that begins at or after it, so that no slot holds records of
//! both customers.
//!
//! - **At once,** in the transaction of the write of the node: every cursor row of
//!   the sensor, of whatever kind, is set to the border as if created there; the
//!   first cursor time, if there is one, becomes the time of the move, so that the
//!   range days to collect begin with the day after it; the configuration epoch is
//!   incremented; and the last record time and the last store time are cleared.
//!   The record gaps of the sensor stay: they name no customer, and only a customer that
//!   had the sensor without a break since is told anything by them.
//! - **Receipts.** `dai sensor kind receipts` holds when observations of each
//!   (sensor, kind) were last stored, and the customer they were stored for, and
//!   the move leaves it alone. A row counts for that customer only: for any other,
//!   [`Store::dai_sensor_kind_receipts`] and [`Store::dai_collection_status`]
//!   answer as if nothing of the kind was ever received. The first receipt for the
//!   new customer replaces the row of that kind only. So if the sensor returns, the
//!   earlier customer has no time for the kind until it is received again, and has
//!   its own time back for a kind the other one never received. An online restore
//!   refuses an older backup, which has `dai sensor kind state` without customers
//!   instead, and a database that still has that table does not open.
//! - **Slots.** A part of a slot from before the border is answered with a resync,
//!   and nothing of it is stored. No cursor row is ever created at or moved to a
//!   time before the border.
//! - **Range days.** Nothing is stored or recorded for the day of the move and
//!   those before it. A late subnet names the customer it was reported for, and
//!   widens only the ranges of that one, also after another node takes over the
//!   name.
//! - **Cut slots** name the customer they were stored for, which goes on reading them.
//!   The new customer reads only its own.
//! - **Pending observations and summaries** name the customer they belong to. A
//!   pending one of another customer than the sensor has now is deleted unapplied,
//!   and a summary of another customer is replaced, never merged with.
//!
//! What the earlier customer has learned stays: its devices, their history, its
//! counts per day and its coverage. Slots and days from before the move that were
//! not read by then are collected for nobody.
//!
//! ### Whose the state and the gaps of a sensor are
//!
//! **Now**, a sensor belongs to the customer whose node gives its name by the
//! applied profile. If no node gives it, it belongs to the customer of the latest
//! entry of its name in the history, and to nobody if that entry has no customer. A
//! name with neither belongs to a customer that names it. **At an earlier time** the
//! history decides, and the time before the sensor was registered counts for the
//! customer that had it first.
//!
//! - **State.** What is kept by the name of the sensor alone, its cursors, its last
//!   record time and its pending observations, counts for the customer it belongs to
//!   now, from the time on since which it does. For another customer it decides
//!   nothing, neither in [`Store::dai_resolve`] nor in
//!   [`Store::dai_active_query_targets`], and [`Store::dai_collection_status`]
//!   doesn't list the sensor, although a site or a channel of that customer still
//!   names it. An item that names the sensor is resolved at the same site as before.
//! - **Gaps.** Each stored gap has the customer it was written for, which alone reads
//!   it, also of a sensor it lost. Collecting for one customer changes no gap of
//!   another.
//! - **What was not delivered.** A customer loses a sensor when its name moves, and
//!   when the history closes the name: because one write gave its node another hostname
//!   and another customer, or because a node without a sensor agent that was another
//!   customer's got its hostname. In the transaction of that write, what the sensor
//!   had not delivered becomes a gap of the customer that loses it: one for each gap
//!   kind (see [`Store::dai_resolve`]) whose first send has finished, from right after the
//!   sensor's compared time to the time of the loss, and from no earlier time than the
//!   customer has the sensor. It is joined with the gaps it touches or overlaps, and
//!   those end at the time of the loss too. A gap that ends at the compared time
//!   stays apart, as the answer for that time itself is no evidence gap. They are
//!   reported like those skipped by a catch-up, in
//!   [`DaiCollectionStatus::catchup_gaps`] and as [`DaiGapCause::SkippedByCatchup`],
//!   but no slot of them is counted in [`DaiCollectionStatus::skipped_by_catchup`].
//!   There is none if the customer has device identification off, and none for a
//!   storage sensor, whose earlier gaps, left out of every read, are deleted. Of a
//!   sensor without a record in the 24 hours before, only what it decided becomes
//!   one: nothing at a site while another sensor of the customer there has a more
//!   recent record.
//! - **Other sensors at the site.** The last record time of the sensor at the loss is
//!   kept with the gaps, and whether it was within the 24 hours before. For a time in
//!   which the customer had the sensor, a quiet sensor of the same site with an earlier
//!   one goes on deciding nothing. If it was within the 24 hours, neither does one
//!   whose last record time is after now, by a clock ahead.
//! - **A sensor that returned** is the customer's again from then on. For the time in
//!   between it decides nothing, and for the time before, only the gaps do.
//! - **A removal alone** is no loss. While no node gives the sensor, its state and its
//!   gaps are read as long as a site lists it. If none does, as for a sensor of the
//!   default site, they decide only the answers for the time before the removal, which
//!   so stay as they were: [`Store::dai_collection_status`] shows neither the sensor
//!   nor its gaps, and it holds back no target of
//!   [`Store::dai_active_query_targets`]. If it then moves, what it had not delivered
//!   until the removal becomes a gap, and nothing of the time since. The time of the
//!   removal is not known if the agent was deleted through
//!   [`Store::agents_map`] and not by a write of the node. Such a sensor, like one that
//!   was a storage sensor then, counts for no time and leaves no gap.
//!
//! # Host evidence
//!
//! Evidence also comes from the records endpoints produce, which one agent
//! at a time, the *extractor*, sends for each customer. An endpoint is no DAI
//! sensor: host evidence has no cursor, configuration epoch or resolver
//! point, never causes an evidence gap, and changes nothing that
//! [`Store::dai_collection_status`] answers but the accounts a server that is a
//! domain controller was refused and the number of candidate ranges. Nor does an
//! endpoint have a site; see "The sites of endpoint addresses" below.
//!
//! The *host kinds* are `DcLog` (O13, domain controller logs), `WindowsLogon`
//! (O14), `LinuxLogon` (O15) and `HostState` (O16, host state tables; see
//! below). A customer turns each on or off in
//! [`DaiSettings::host_kinds`]; all are on by default. `EndpointReport` (O23)
//! only names a source of evidence: it has no switch and no observations.
//!
//! [`Store::store_dai_host_observations`] stores the observations of O13 to
//! O15 in `dai host observations`, one row per (customer, kind, slot start,
//! endpoint, body, `send_id`). A row is in one of three states:
//!
//! - *unapplied*: [`Store::apply_dai_host_observations`] applies it next, in
//!   the order of slot start. [`Store::dai_host_backlog`] lists the customers
//!   that have such rows;
//! - *applied*;
//! - *waiting*: it is the end of a logon that closes no session yet, or a record
//!   of the log of an endpoint of which nothing tells yet whether it is a domain
//!   controller. It is not in the backlog, and its row keeps the time it began to
//!   wait. The end of a logon becomes applied once it closes a session or has
//!   waited for too long; the other becomes unapplied again, see "Domain
//!   controllers" below. A change of a group can also wait for the group table of a
//!   domain controller, see "Privileged accounts" below.
//!
//! Applying an observation marks it. A logon that started, or one over the
//! network, also finds or creates the account it names; see "The accounts of
//! endpoints" below. Logons and `sudo` use make and end sessions and are counted,
//! and the end of a logon can wait; see "Logon sessions" below. None of these
//! changes a device or a binding. What the observations of domain controllers (O13)
//! do is under "Domain controllers" below.
//!
//! `dai host status` holds, per customer, the agent that is or last was the
//! extractor and its last status, and `dai host gaps` the time ranges whose
//! records may be missing, with one of two causes
//! ([`DaiHostGapCause`](crate::DaiHostGapCause)): *interrupted*, if no agent
//! was receiving records, and *dropped*, if the extractor discarded them.
//! [`Store::store_dai_host_status`] writes both, and
//! [`Store::dai_host_gaps`] and [`Store::dai_host_collection_status`] read
//! them. A customer with device identification or all four host kinds off has
//! no status row, so that the time spent off never becomes a gap. The time
//! lost when a backup is restored is not recorded as one.
//!
//! An online restore refuses an older backup lacking a table of the host
//! evidence, without a format-version change or migration.
//!
//! # Host state tables
//!
//! Endpoints report their own state as seven tables: operating system,
//! hardware, network interfaces, listening ports, installed software, users
//! and groups. The extractor sends a table as a whole *snapshot*, in one or
//! more parts, and only a *confirmation* when the endpoint says that the table
//! has not changed. `dai host state` holds the latest state of each (customer,
//! endpoint, table), a [`DaiHostState`](crate::DaiHostState):
//!
//! - [`Store::store_dai_host_snapshot`] stores a snapshot once all of its
//!   parts arrived. Until then `dai host snapshots` and
//!   `dai host snapshot parts` hold them, for 10 minutes from the first;
//! - [`Store::confirm_dai_host_snapshots`] compares content hashes and
//!   returns the tables to be sent in full;
//! - [`Store::dai_host_state`] reads one table of an endpoint;
//! - [`Store::dai_device_hosts`], [`Store::dai_device_software`] and
//!   [`Store::dai_device_ports`] read the os and hardware tables, the software
//!   tables and the listening port tables of the endpoints on a device.
//!
//! The software and listening port tables are only read. Installed software
//! makes no product or software string of a device, and open ports make no
//! service and are no input of the role rules. [`Store::dai_device`] adds only
//! the versions they give of the products the device has. What the interface, os
//! and hardware tables make of a device is said under "Endpoints and MACs" and
//! "Classification".
//!
//! A table is *complete* if its `partial` is false: what it does not hold is
//! not on the host, and one without rows is empty, which is not the same as a
//! table never received. In a *partial* table rows or text may be missing. A
//! snapshot sent as complete replaces all rows. One sent as partial replaces
//! the stored rows whose *row key* it contains, adds its other rows, keeps the
//! rest and leaves the table partial:
//!
//! | Table | Row key |
//! | --- | --- |
//! | os, hardware | the single row |
//! | interface | `name`, `address` |
//! | listening port | `protocol`, `address`, `port` |
//! | software | `name`, `publisher` |
//! | user | `sid`, else `uid`, else `name` |
//! | group | `sid`, else `gid`, else `name` |
//!
//! An absent key column equals only an absent one. The key serves nothing
//! else: rows of one snapshot with the same key are all stored.
//!
//! A table holds at most 5,000 rows, and a text, the host name included, at
//! most 512 bytes. Rows beyond the limit are left out, those kept from earlier
//! snapshots first, and a longer text is cut at a character boundary, before
//! row keys are compared. The content hash is never cut. A table that lost
//! rows or text this way is partial, even if its snapshot was sent as
//! complete.
//!
//! A table is *confirmed* as of the latest time its endpoint is known to have
//! had this content, `confirmed_at`: that of the snapshot, or of a later
//! confirmation. A complete table confirmed at a time counts as a complete
//! table received then; a partial one stays partial. A stored table has no age
//! limit and stays when `HostState` or device identification is turned off;
//! only `confirmed_at` then stands still. Whoever reads a table decides from it
//! whether the table is recent enough.
//!
//! # The accounts of endpoints
//!
//! An account has a *scope*: it is a *domain account*, found by its canonical
//! name, or *local* to one endpoint. Every account a sensor's observation names
//! is a domain account, a bare `NAME` included. A logon an endpoint reports
//! names either.
//!
//! A local account is found by its endpoint and NAME, which is the whole
//! reported name, trimmed and with ASCII letters uppercased, and never split. So
//! the `root` of two Linux hosts, or the `Administrator` of two PCs that share a
//! host name, are two accounts.
//!
//! - It belongs to the endpoint and not to its device: a merge, a split or a
//!   detachment changes no account, and a reinstalled machine, whose endpoint
//!   has a new id, has new local accounts.
//! - No O4, O5, O6 or O27 finds it, whatever the observation holds, and it is in
//!   no bare-name index: a local `admin` does not keep an O6 for `admin` from
//!   counting on the only domain account with that name part. To make sure of
//!   this, a text that would name a domain account `\\<endpoint id>\...`, which
//!   is how the local accounts are indexed, names no account.
//! - It is a user account, also if its name ends in `$`, and has no machine
//!   account device.
//! - A `NetBIOS` realm mapping neither renames nor merges it, also one of a
//!   domain that equals the endpoint's host name.
//! - Its forms, seen times, operator edits, expiry and deletion are those of any
//!   account.
//! - Whatever returns its name returns NAME. [`Store::dai_accounts`] and the
//!   other account reads also give its endpoint and the device that one is on
//!   now, as a [`DaiLocalAccount`](crate::DaiLocalAccount).
//!
//! ## Which account a logon names
//!
//! It is decided once, when the observation is applied; a host state table that
//! arrives later does not change it. A table is *usable* for this if its
//! `confirmed_at` is within the last 30 days and later than the time until which
//! the endpoint's key last counted as duplicated.
//!
//! If the account has a SID, of whatever kind the observation is, and the SID without
//! its last part is that of a domain in `dai domains` (see "Domain controllers"
//! below), it is the domain account `NAME@<DNS name>` of that domain. NAME is the name
//! part of the reported name by the rules for an O6. This comes before all that
//! follow, so a logon and a ticket of one user are one account, whichever form of the
//! domain they carry. The names sensors see have no SID and never go by this.
//!
//! For **Windows** otherwise the first of these rules that applies:
//!
//! 1. the domain is `AzureAD` or `MicrosoftAccount`, ignoring case: the domain
//!    account `DOMAIN\NAME`, NAME being the whole name, even with an `@`;
//! 2. the usable os table of the endpoint has the `domain_role`
//!    `domain_controller`: a domain account, as a domain controller has no local
//!    ones;
//! 3. the domain is absent, empty or `-`, and the name holds no `\` or `@`:
//!    local;
//! 4. the domain equals a host name of the endpoint: local. The host names are
//!    the one the endpoint enrolled with and the one sent with its most recently
//!    taken usable table. Of each only the part before the first dot counts, at
//!    most 15 characters, ignoring ASCII case;
//! 5. otherwise a domain account.
//!
//! For **Linux** otherwise the first of these:
//!
//! 1. the observation has a domain, or the name holds a `\` or `@` anywhere: a
//!    domain account;
//! 2. the endpoint has a usable, complete user table without the name, ignoring
//!    ASCII case: the existing account an O6 with this name would count on, else
//!    local;
//! 3. otherwise local. Without a table, or with a partial one, a local user may
//!    be missing from it and must not be taken for a domain account.
//!
//! Where no rule gives the name, a domain account has the canonical name of an
//! O5 with this user and domain. For Windows a domain of `-` counts as empty
//! there; for Linux it is a domain like any other, so `alice` with it names
//! `-\ALICE`. A name without a canonical name, such as an empty one, `@` or
//! `corp\`, names no account. For every domain account the `NetBIOS` realm
//! mapping comes last, as with O5, but here one of the domain `.` applies too.
//! Host observations teach no such mapping.
//!
//! ## Creating accounts
//!
//! A logon whose phase is `Start` or whose way is `Network` creates the account
//! it names if there is none. The account gets the reported name as a form,
//! without the domain, and its first and last seen times widen by those of the
//! observation. The end of another logon and a `Sudo` change no account.
//!
//! The observations of one endpoint create at most 200 accounts per UTC day of
//! the application time, local and domain ones together, or 10,000 while it is a
//! confirmed domain controller. Past that, each that would create one creates none
//! and adds 1 to the endpoint's refused count of the date, which
//! [`Store::dai_host_collection_status`] gives; accounts that exist are still found.
//! As for responding servers, there is no cap and nothing is counted until 7 days
//! after the customer's `first_enabled_time`. The caps of the servers are counted
//! apart.
//!
//! ## Limits
//!
//! - After a PC is renamed, its local accounts can be taken for accounts of a
//!   domain with the new name until the endpoint sends a whole table again, which
//!   takes up to a day.
//! - A Linux user created since the last user table, or left out of it as
//!   disabled, is taken for a domain account if an O6 with that name would count
//!   on one.
//! - A domain user of a Linux host whose name comes without a domain is local as
//!   long as no domain account with that name is known. An account created that
//!   way stays when the domain account is found later.
//!
//! # Logon sessions
//!
//! `dai logon sessions` holds who was logged on to a host, from when to when: one
//! row per session, keyed by (customer, endpoint, start, hash of the session
//! number). `dai account sessions`, keyed by (customer, account, start, endpoint,
//! hash of the session number), finds those of an account. It also has a row for a
//! session whose second start, but not the session, names the account; the reads
//! leave that out.
//! [`Store::dai_device_sessions`] and [`Store::dai_account_sessions`] read them.
//! [`Store::dai_resolve`] and [`Store::dai_resolve_endpoints`] list the accounts of
//! the open ones first, and there one counts as open for 10 hours if its logoff is
//! not known; see "Resolving an endpoint" below.
//!
//! A `Logon` whose phase is `Start` makes a session if it is one of the
//! combinations of system and way that have a protocol number below, other than
//! `Network`. It has the account, the system, the way, the *session number* (the
//! `session` of the observation: a Windows logon ID, or a Linux boot ID with a
//! process ID), the `linked_session` of the observation, the remote IP and its
//! subject, the device it was counted on, and the end with its reason once one is
//! known.
//!
//! - A `start` whose session is stored already changes nothing. One that names no
//!   account, as when the daily cap refuses it, or that lacks its `session` or its
//!   `time`, or whose `session` is of the other system, makes no session and ends
//!   none. An `end` that lacks one of the two has no effect.
//! - A session belongs to the endpoint and not to its device. A merge, a split or a
//!   detachment changes none, and the sessions of a device are those of the
//!   endpoints it has now.
//! - The **remote subject** is decided once, when the `start` is applied. The site
//!   of the remote IP is that of an address in a server's record; see "The sites of
//!   endpoint addresses" below. The subject is `dev:<device id>` of the binding that
//!   covers the start there, else, while device identification is on, the IP subject
//!   id that [`Store::dai_resolve`] gives there. While it is off, the stored id is
//!   `ip:<IP>` and never carries the site. It is that too if the address is not
//!   internal, and also if its site is unknown, which is then recorded.
//!
//! ## How a session ends
//!
//! It ends at the earliest of these times. At the same time, the reason listed
//! first applies ([`DaiLogonEndReason`](crate::DaiLogonEndReason)).
//!
//! | Reason | Time |
//! | --- | --- |
//! | `Logoff` | that of the earliest `end` that belongs to the session |
//! | `Reboot`, Windows | `last_boot` of the endpoint's usable os table, if it is more than 2 minutes after the start |
//! | `Reboot`, Linux | that of the earliest `start` or `end` with another boot ID that the endpoint has after the session's start |
//! | `Reused` | that of the next `start` of the endpoint with the session's number |
//! | `Expired` | 30 days after the start, once that has passed |
//!
//! All but `Logoff` are estimates. A session without any of these is open.
//!
//! - An `end` *belongs* to the latest session of the endpoint that has its number
//!   and started before it, at most 30 days earlier. One at the time of the next
//!   `start` with the number still belongs to the earlier session. Of two sessions
//!   whose later starts are at one time, the one whose start with the number is
//!   later is the latest.
//! - An os table is usable as for "Which account a logon names". For Linux its
//!   `last_boot` is never used.
//! - A reboot that ended a session keeps that effect when the os table later gives
//!   a newer `last_boot` or is no longer usable. A closed session gets an earlier
//!   end if one becomes known, and an `Expired` end, which is not stored but told by
//!   the reads, gives way to one found later.
//! - [`Store::apply_dai_host_observations`] has this hold for the sessions its
//!   starts and ends concern, and [`Store::process_dai_endpoints`] for all sessions
//!   of the endpoint when it finds a new os table.
//!
//! An `end` that closes no session, because it belongs to none or to one that ends
//! earlier, *waits*, and counts like any other meanwhile. One that closed a session
//! and is displaced by an earlier end waits again, if its observation is still
//! stored. An `end` that has waited for more than 24 hours since the application or
//! the displacement is dropped: it is marked as applied and counts no longer. What
//! it ended before stays ended.
//!
//! So the sessions and their ends do not depend on the order in which the records
//! arrive, unless an `end` waits for longer than that.
//!
//! ## Two sessions of one logon
//!
//! When an administrator logs on, Windows makes two sessions, one with normal and
//! one with elevated rights. Two starts of an endpoint are one logon if they are at
//! most 1 minute apart and the `linked_session` of each is the `session` of the
//! other.
//!
//! - The session applied first stays, with its own start, and gets the number and
//!   the time of the other as its second, with what else a session of the other
//!   would hold. The other makes no session, is not counted and records no use of a
//!   device. A session takes one second number at most.
//! - If a start could be one logon with several others, as when both numbers are
//!   used again within minutes, all starts concerned are taken in the order of their
//!   times, and each joins the latest one before it that it can and that has no
//!   other. This is decided again when another start arrives, so the sessions do not
//!   depend on the order of arrival. It can change the second start of a session,
//!   make a second start a session of its own, or make two sessions one, whose row
//!   then has the start of either.
//! - The counts follow: each session is counted once, by the start it has in its
//!   key. A start that is counted in place of another counts on the same device, and
//!   the logon of the other is taken back. The first and last seen time of the logon
//!   row are then those of the sessions still counted in it.
//! - The use of the device by the other start is taken back too. The row in `dai
//!   account devices` keeps what other sessions, authenticated logons sensors saw or
//!   RADIUS sessions show, and is deleted if nothing does, so that the next use is a
//!   first one again. The change of a first use that the other start wrote is
//!   deleted from the change feed, or gets the time of what is the first use now, if
//!   that is outside the learning periods. If the start was in one and the first use
//!   now is not, that use is reported then.
//! - The session then has both numbers in all rules above, and an `end` with either
//!   closes it. Only what is later than both starts ends it, and the 2 minutes and
//!   the 30 days count from the later one. An end it had before is decided again.
//!
//! ## Logon counts
//!
//! The logons of endpoints are counted in `dai logons` per account, UTC date,
//! source, target and protocol, all as successes. The protocols are, after
//! Kerberos 0, NTLM 1, RDP 2, LDAP 3, HTTP 4 and FTP 5 of the sensors:
//!
//! | Number | Protocol | Counted from |
//! | --- | --- | --- |
//! | 6 | `WindowsConsole` | Windows sessions of the way `Console` |
//! | 7 | `WindowsRemote` | Windows sessions of the way `Remote` |
//! | 8 | `WindowsNetwork` | Windows logons of the way `Network` |
//! | 9 | `Ssh` | Linux sessions of the way `Ssh` |
//! | 10 | `LinuxConsole` | Linux sessions of the way `Console` |
//! | 11 | `Sudo` | `Sudo` |
//! | 12 | `KerberosDc` | tickets in the log of a domain controller |
//!
//! Sensors count under Kerberos (0) the same authentications that a domain
//! controller logs, so the numbers of 0 and 12 must not be added up.
//!
//! - A new session counts one, on the date of its start. A `Network` logon and a
//!   `Sudo` count as many as the `count` of the observation, on the date of its
//!   first seen time. Any other combination of system and way counts nothing.
//! - The target is the device the endpoint is on when the observation is applied.
//!   The source is the remote subject, or empty without a remote IP. For a `Network`
//!   logon the binding must cover the whole range from its first to its last seen
//!   time.
//! - A `Sudo` counts on the account it names by the rules of "The accounts of
//!   endpoints", if there is one, and changes neither the times nor the forms of it.
//! - The logons of an endpoint **without a device** are not counted, also not once
//!   it has one. [`Store::dai_host_collection_status`] gives their number per UTC
//!   date of the application. Its sessions are kept like any others.
//! - [`Store::dai_device_network_logons`] reads the `Network` logons to a device.
//!
//! A new session of a domain account on an endpoint with a device also records the
//! use of the device in `dai account devices`, at the start of the session, and
//! writes the change of a first use to the change feed, by the rules for the logons
//! sensors see. Local accounts, `Network` logons and `Sudo` record none.
//!
//! ## Limits of the sessions
//!
//! - A Windows reboot is known only once the endpoint sends its whole os table
//!   again, up to a day later. Of several reboots in between only the last is known,
//!   so the estimated end of a logon that arrives late can depend on the order.
//! - A session that started in the 2 minutes before a Windows reboot is not closed
//!   by it.
//! - When host records of a customer arrive for the first time, the first session
//!   of an account on a device that no earlier logon recorded is reported as a first
//!   use.
//! - No session is made from observations applied before there were sessions.
//!
//! An online restore refuses an older backup lacking either table, without a
//! format-version change or migration.
//!
//! # The sites of endpoint addresses
//!
//! One private address can exist at several sites of a customer. A sensor
//! belongs to a site, so what it observes has one. An endpoint does not: a
//! laptop moves between sites, and a server's log names clients of other
//! sites. For a customer with several sites an operator therefore keeps the
//! *network-to-site table*, `dai network sites`, with rows of a CIDR network,
//! an optional `server`, which is an endpoint id, and a site token.
//! [`Store::dai_network_sites`] reads it and
//! [`Store::replace_dai_network_sites`] replaces it as a whole. It has no
//! history: what an endpoint reported long ago is decided by the table as it
//! is now. It has no age limit, stays when device identification is turned
//! off, and changes no sensor's configuration epoch, because sensors do not
//! use it.
//!
//! The *lookup* of an address for an endpoint takes, among the rows whose
//! `server` is the endpoint, the one with the longest matching prefix, and
//! only if none matches, the same among the rows without a `server`. A row of
//! one endpoint never decides an address of another.
//!
//! Only an address in one of the customer's internal networks is evidence of a
//! device or an account. Two rules decide its site. *The one site in use* is
//! that of a customer who is not multi-site; see "Sites and channels" above.
//!
//! - **An address in a server's record**, such as the client of a logon, given
//!   the endpoint that produced the record: the one site in use, else the
//!   lookup.
//! - **An endpoint's own address**, given its MAC addresses and the time `t`
//!   of the report, by the first of these that gives a site:
//!   1. the site where a sensor just saw it: sensor evidence at the address
//!      that carries one of the MACs, first seen at or before `t` and last seen
//!      at or after `t` minus 1 hour, if all of it is at one site. Evidence
//!      that led to no binding, such as an INFORM ACK or an excluded or capped
//!      ARP pair or neighbor discovery, counts too;
//!   2. the one site in use;
//!   3. the site of the bindings of the address that are in effect at `t` and
//!      that one of the MACs started, if all of them are at one site. An O1
//!      or O31 binding counts up to its lease end, and not at all without one,
//!      an O27 (`RadiusSession`) binding always, and any other never, nor an O31
//!      one found by neighbor discovery (see "`DHCPv6` leases" below);
//!   4. the lookup.
//!
//! An address no step gives a site is *unknown*: it is not used as evidence
//! but recorded, in `dai unknown site addresses`, and
//! [`Store::dai_host_collection_status`] shows the networks with the most such
//! addresses of the last 24 hours, so that the operator can add them to the
//! table. Adding them removes no recorded address; each leaves the counts 24
//! hours after it was last recorded.
//!
//! The rule for an endpoint's own address decides the site of the reports of
//! endpoints, which records the addresses without one; see "Addresses endpoints
//! report" below. The rule for an address in a server's record decides that of
//! the remote subject of a logon and of the client of a ticket. For the addresses in
//! no registered network, of which none is internal, it also decides the site shown
//! for a candidate range; see "Unregistered ranges" below. An address without a site
//! there is not recorded as unknown. The lookup also
//! serves [`Store::dai_resolve`], when an item's sensors name an endpoint id.
//!
//! An online restore refuses an older backup lacking either table, without a
//! format-version change or migration.
//!
//! # Domain controllers
//!
//! A domain controller (DC) logs every Kerberos ticket it issues, with the account
//! and the address of the client. Enrolled DCs send these records as observations of
//! the kind `DcLog` (O13). What a DC says about names and SIDs concerns every account
//! of the customer, so an endpoint is believed only if its own host state says that it
//! is a DC, and an operator can overrule that.
//!
//! Two tables hold what DCs tell, `dai domains` and `dai account sids`. An online
//! restore refuses an older backup lacking either, without a format-version change or
//! migration.
//!
//! ## Which endpoints are believed
//!
//! An os or group table is *usable* as for "Which account a logon names". A group table
//! is *recent* if it is usable, complete, and its `confirmed_at` is at most 3 hours
//! before "now". An endpoint is a **confirmed DC** if `HostState` is on for the
//! customer, its usable os table has the `domain_role` `domain_controller`, and no
//! operator denied it.
//!
//! When a `DcLog` observation is applied, the first line that matches decides:
//!
//! | Endpoint | Effect |
//! | --- | --- |
//! | denied by an operator | none |
//! | its usable os table has another `domain_role`, or none | none |
//! | confirmed DC | everything below |
//! | `HostState` is off | everything below except the SIDs and the higher cap |
//! | otherwise: no usable os table yet | the observation waits |
//!
//! - "None" means that the observation is marked as applied and never looked at again.
//!   The decision is made once: no later table and no later denial undoes anything.
//! - An observation that waits becomes unapplied again when its endpoint is processed
//!   ([`Store::process_dai_endpoints`]) and has a usable os table, or `HostState` is
//!   off, whether device identification is on or off. Unlike the end of a logon it has
//!   no limit of 24 hours, and like any observation it is deleted 7 days after its
//!   receipt.
//! - [`Store::set_dai_domain_controller_denied`] denies an endpoint, or takes that
//!   back. A denial releases no observation: it counts when one is applied. What the
//!   endpoint led to before stays, but for the members of the privileged groups of a
//!   domain without another DC.
//! - A change of the members of a privileged group (`DcGroupMember`) goes by the same
//!   rules, but has an effect only at a confirmed DC, and may wait for its group table
//!   too; see "Privileged accounts" below. One of any other group has none and does not
//!   wait.
//!
//! ## The domains
//!
//! A confirmed DC *states* a domain. The SID is that of the group in its usable group
//! table, complete or partial, whose SID starts with `S-1-5-21-` and ends in `-512`
//! (Domain Admins), without that ending. The name is the `domain` of its os table in
//! upper case. It states nothing if the table has such groups of two domains, or none,
//! or if the `domain` has no dot, as a `NetBIOS` name, or holds a `\`, `@` or `=`.
//!
//! `dai domains`, keyed by (customer, domain SID), holds the DNS name and when a
//! confirmed DC last stated it, which moves at most once a day. It is updated when one
//! of the two tables is stored or confirmed:
//!
//! - a domain SID that is not stored is added;
//! - another name replaces the stored one only if no other confirmed DC with a recent
//!   group table states the stored one. Otherwise that stays, and
//!   [`Store::dai_host_collection_status`] shows the difference. So one endpoint that
//!   poses as a DC does not rename all accounts of a company;
//! - a replaced name renames no account that exists.
//!
//! ## What a ticket does
//!
//! A ticket is a successful authentication: `Tgt` (event 4768) or `Service` (event
//! 4769). The site of the client's address is that of an address in a server's record,
//! the DC being the server. An unknown site is recorded, and gets no other one.
//!
//! - **Account.** It is the domain account of a known domain by the SID, see "Which
//!   account a logon names". Any other is a domain account too, never a local one: the
//!   domain of a `Service` ticket, and any with a dot, is a realm, and the name is that
//!   of an O4; otherwise it is that of an O5. The `NetBIOS` realm mapping comes last. The
//!   account is found or created, with its form and seen times, as from a logon.
//! - **Logon count.** The observation counts as many successes as its `count`, under the
//!   protocol 12, on the UTC date of its first seen time. The source is the subject of
//!   the client's address, as for a `Network` logon, and the target the device of the
//!   DC. Without a device it is left out and counted as such. It is no use of a device
//!   in `dai account devices`.
//! - **Account evidence.** If the site is known and the account is no machine account,
//!   a row of the source
//!   [`DcKerberos`](crate::DaiAccountEvidenceSource::DcKerberos) is written at the last
//!   seen time, which [`Store::dai_resolve`] reads.
//! - **Machine account.** A `Tgt` whose `preauth_type` is present and not 0, at a known
//!   site, of an account of the form `NAME$@REALM`, does to the device and the bindings
//!   of the address what a verified O4 there does: it attaches the machine account,
//!   extends the binding, records a conflict if another device holds it, and confirms
//!   only at a shared address. The confirmed Kerberos realms of the customer play no
//!   part. Where no binding covers it, it makes neither a binding nor a device. It is
//!   stored in `dai host evidence`, also then, and a recomputation replays it like a
//!   verified O4. At the same time it comes after the evidence of the sensors and before
//!   the reports of endpoints. It does so also if the daily cap refuses the account.
//! - **Any other ticket** at a known site moves the last seen time of the device whose
//!   binding covers it, as an O4 that is not verified does. It never opens or extends a
//!   binding.
//!
//! ## The daily cap
//!
//! A confirmed DC creates at most 10,000 accounts per UTC day instead of 200, with its
//! observations of every kind together. So does a server that sensors see respond to an
//! O4 or O5, if a binding of its address at that site covers the observation and the
//! device of that has an endpoint that is a confirmed DC now. The two are counted apart,
//! and neither cap applies in the first 7 days.
//!
//! ## The SIDs
//!
//! `dai account sids`, keyed by (customer, SID), holds the account and the time its name
//! was seen. Only a `Tgt` of a confirmed DC with a SID writes it, for users and
//! machines: an administrator of any other host could forge records and claim the SID of
//! someone else.
//!
//! - An observation last seen before the stored time changes nothing, so a DC that was
//!   cut off does not bring back an old name.
//! - For the same account the time moves at most once a day. Another account replaces the
//!   stored one at once: the account was renamed in the directory. The two accounts are
//!   not merged.
//! - A SID follows its account when a `NetBIOS` mapping merges it, and goes with it when
//!   it expires.
//! - It is not deleted for its age while it is a current member of a privileged group.
//!
//! ## Limits of the records
//!
//! - With `HostState` off, the ticket records of any endpoint that is not denied are
//!   believed, unless a usable os table shows another role.
//! - Until an operator confirms the `NetBIOS` mapping of a domain, a user seen by NTLM can
//!   be a second account `DOMAIN\NAME`: a sensor creates it once a realm is proposed for
//!   the domain, a host observation at any time.
//! - A DC whose audit policy is off may write no ticket records. The status shows the
//!   policy it last reported.
//! - A host logon with a SID of a known domain is named by that also for a customer
//!   whose DCs send no `DcLog` observations, as long as they send their host state.
//! - Observations applied by a release before this one are not applied again.
//!
//! # Privileged accounts
//!
//! A domain controller (DC) knows who is privileged: its group table lists the members
//! of the privileged groups, and its log has each change of one. An account is
//! **privileged** by two parts in its row:
//!
//! - the *operator value* ([`DaiOperatorPrivilege`](crate::DaiOperatorPrivilege)), which
//!   [`Store::update_dai_account`] sets: privileged, not privileged, or not set;
//! - its *groups*: the privileged groups in which a SID that `dai account sids` leads to
//!   the account is a current member.
//!
//! The operator value decides if it is set, and otherwise whether there is any group.
//! This *effective* privilege is what the account list with its filter, the accounts of
//! [`Store::dai_resolve`] and [`Store::dai_resolve_endpoints`], and the first use of a
//! device in the change feed go by.
//!
//! Three tables hold what is known. An online restore refuses an older backup lacking one
//! of them, without a format-version change or migration:
//!
//! - `dai privileged members`, keyed by (customer, domain SID, group SID, member SID):
//!   when a member was first seen, when and by whom it was added, when it was removed and
//!   whether by an event or a table, and which of the two brought it in. A member without
//!   a removal is *current*. No account is created for a member or for who added it, and
//!   an empty SID is skipped;
//! - `dai privileged baselines`, keyed by (customer, domain SID): the time of the first
//!   recent table of the domain;
//! - `dai account changes`; see "The changes of an account" below.
//!
//! ## The groups and the domains
//!
//! The privileged groups of a domain are its Domain Admins (`<domain SID>-512`), Schema
//! Admins (`-518`) and Enterprise Admins (`-519`), and the Administrators (`S-1-5-32-544`)
//! and Backup Operators (`S-1-5-32-551`) of its DCs.
//!
//! The domain of a DC here is the SID that its usable group table, complete or partial,
//! gives as under "The domains" above. Unlike there, the `domain` of the os table plays no
//! part. A table with such groups of two domains, or with none, is not used.
//!
//! The row of an endpoint keeps each domain for which a table or an event of it was used
//! here. Without a usable group table that gives a domain, the endpoint is a DC of the one
//! used last.
//!
//! ## What the tables do
//!
//! A domain is *evaluated* when an os or group table of one of its confirmed DCs is stored
//! or confirmed, and when the denial of one is taken back, but never while device
//! identification or `HostState` is off. Only the group tables of confirmed DCs count that
//! are usable, were confirmed at most 3 hours before "now", and not before device
//! identification and `HostState` were last turned on. A complete one of these is
//! *recent* here. A group whose `members` are absent was not reported: for it the table
//! counts as neither having nor lacking anybody. A group without a row in a complete table
//! has no members. Tables confirmed by one call are looked at together, once all of them are
//! confirmed. In this order:
//!
//! 1. **Baseline.** If the domain has none and there is a recent table, this evaluation
//!    sets it.
//! 2. **Add.** A member in a recent table that has no row becomes current. Its time of
//!    addition is the `confirmed_at` of the table, the earliest one of several, or absent
//!    if this evaluation sets the baseline: such a member was there before.
//! 3. **Bring back.** A removed member becomes current again only if a recent table
//!    confirmed more than 3 hours after the removal has it. After a removal by an event its
//!    time of addition stays as it was; after one by a table it is that of this table, or
//!    absent if this evaluation sets the baseline.
//! 4. **Add from partial tables.** A member in a partial table that still has no row
//!    becomes current. Its time of addition is the `confirmed_at` of the table, also before
//!    the domain has a baseline. A partial table does nothing else.
//! 5. **Remove.** A current member is removed, at the latest `confirmed_at` of the recent
//!    tables that report the group, if there are any, none of them has it, and it was added,
//!    or else first seen, before the `confirmed_at` of each. Without such a table nobody is
//!    removed, however long that lasts. This holds for a member that a partial table just
//!    brought in too, so it does not matter whether a partial table and a later complete one
//!    are looked at together or one after the other.
//!
//! So a DC that lags behind another one neither removes a new member nor brings back a
//! removed one, and a domain whose DCs are cut off keeps its members. An evaluation that
//! finds no difference writes nothing.
//!
//! ## What the events do
//!
//! A `DcGroupMember` has an effect only for a privileged group and at a confirmed DC. One of
//! any other group never waits. One of a `-512`, `-518` or `-519` group of another domain
//! than the DC's has none; if no domain is known of the DC, that of the group is taken. One
//! of `S-1-5-32-544` or `S-1-5-32-551` names no domain: without a usable group table that
//! gives one it *waits*, also when the endpoint is processed, until that table is there, the
//! os table gives another role, or `HostState` is off. Like any observation it is deleted 7
//! days after its receipt.
//!
//! The time of an event is its `time`, or the last seen time of the observation.
//!
//! - An event earlier than the stored time of addition or removal changes nothing. Of an
//!   addition and a removal at one time the addition counts, whichever is applied first,
//!   and of two additions at one time the actor stored first stays.
//! - An addition makes the member current, with the time and the actor of the event, also if
//!   it is current already.
//! - A removal counts only if the domain has no recent table that reports the members of the
//!   group. Then it takes effect at once, and is stored also of a member without a row, so
//!   that an earlier addition applied later does not bring it in. Otherwise the tables
//!   decide, and the event has no effect: forged removals must not hide a privileged
//!   account.
//!
//! ## Switching off and denying
//!
//! - When device identification or `HostState` is turned off, the baselines are deleted and
//!   the members stay. The first recent table after both are on again sets a new baseline.
//! - When `DcLog` and `HostState` are both off, the members are deleted too, and no account
//!   has groups. The operator values stay.
//! - When an endpoint is denied as a DC, its tables and events no longer count. If every
//!   endpoint for which the domain is recorded is denied then, the members and the baseline
//!   of the domain are deleted. Otherwise the remaining DCs decide at the next evaluation.
//!
//! Each happens in the transaction of the settings save or the denial.
//!
//! ## The groups of an account
//!
//! They are right after every commit, whether the member, the SID or the account came first.
//! When a SID moves to another account because the account was renamed in the directory,
//! the groups that rest on it move along, those that another SID gives stay, and so do the
//! operator values of both. When a `NetBIOS` mapping merges an account, the survivor has the
//! groups of both, and keeps its operator value or, without one, takes that of the merged
//! account. A change of the groups or the operator value increments the revision of the
//! account.
//!
//! [`Store::dai_privileged_domains`] gives the domains with the numbers of their members.
//!
//! ## The changes of an account
//!
//! `dai account changes`, keyed by (customer, account, time, sequence number), holds:
//!
//! | Change | Content | Origin |
//! | --- | --- | --- |
//! | privilege | effective privilege, operator value and groups, before and after | `Observation` for tables, events and SIDs; `Operator` for an edit, a denial and a settings save; `Mapping` for a merge |
//! | kind | kind before and after | `Operator` |
//! | renamed in the directory | on both accounts: the other one, and which has the new name | `Observation` |
//! | renamed by a mapping | canonical name before and after | `Mapping` |
//! | merged | on the survivor: id and name of the merged account, and its operator value if it was discarded | `Mapping` |
//!
//! - One transaction writes at most one privilege change per account, from the state before
//!   it to the state after it, and none if the two are equal.
//! - The time is when the change was made here. If the "now" of its writer is not later than
//!   the last change of the account, the change gets the time of that one and the next
//!   sequence number, so each "before" is the previous "after". A change of the origin
//!   `Observation` also has the time of its event, table or record, the latest of several.
//! - [`Store::dai_account_changes`] reads them, those of the accounts merged into the account
//!   included. They are kept for the history period.
//!
//! ## The administrators of a host
//!
//! An administrator of a single host is no privileged account, and nothing is stored of one.
//! [`Store::dai_device_administrators`] reads them from the usable user and group tables of
//! the endpoints of a device, and the logon sessions tell whether their account is one:
//!
//! - the users with `privileged` and the members of the groups with `privileged`. The account
//!   of one is that of its SID in `dai account sids`, else that of its name by the rules of
//!   "Which account a logon names", if it exists. On Windows a name without a domain whose
//!   SID is of neither a known domain nor that of the users of the host names no account;
//! - the accounts in one of the three privileged groups that a domain has of its own, if that
//!   group is a member of such a local group, as Domain Admins usually are. Each is
//!   returned with the SID by which it is a member of that group.
//!
//! ## Limits of the privileged accounts
//!
//! - Members that are groups are not expanded: an account that is privileged only through a
//!   group within a group is not marked. A member SID that is known neither as an account
//!   nor as a group cannot be told apart. The same goes for the administrators of a host,
//!   but for the groups named above.
//! - If the first table of a domain is partial, its members count as added at that time,
//!   although they may have been members long before.
//! - A partial table is stored with the rows it lacks kept from the table before. Until a
//!   complete table arrives, a member of such a row counts although it may be gone, if it has
//!   no row here.
//! - If a table shows an addition before its event is applied, the time is that of the table
//!   and the actor is not known.
//! - Whether the account of a session is an administrator is judged by the present tables,
//!   not by those of the time of the session.
//! - Observations applied by a release before this one are not applied again.
//!
//! # Endpoints
//!
//! An enrolled endpoint is on the device that holds its id. A machine that is
//! reinstalled, whose endpoint gets a new id, is recognized by the hardware it
//! reports, and one the sensors have seen by the MAC addresses in its interface
//! table; see "Endpoints and MACs" below for these. Four tables hold what this
//! needs:
//!
//! - `dai endpoint reports`: the latest status report of each endpoint,
//!   without its addresses;
//! - `dai endpoint addresses`: the periods in which an endpoint reported each
//!   address, formed as in the endpoint IP history
//!   ([`SentaEndpointIpHistoryTable`](crate::SentaEndpointIpHistoryTable)): a
//!   gap of more than 15 minutes starts a new one. That history is read by
//!   address, this table by endpoint;
//! - `dai endpoints`: per endpoint, the time of its first report and of the one
//!   processed last, the hardware last taken over, whether it is a virtual
//!   desktop (VDI), its audit policy and OS family, until when its key counts
//!   as duplicated, whether an operator placed it on its device, whether it
//!   was found alive at the same time as another while it had no device, when
//!   its first usable interface table was received, when devices were merged
//!   because of it, the host name it gave its device last, and as a domain
//!   controller whether an operator denied it, when it was first confirmed, when
//!   the latest record of its log was last seen, and whether any was used while
//!   `HostState` was off;
//! - `dai endpoint hardware`: the endpoints that have each hardware identifier
//!   now.
//!
//! ## What the caller does
//!
//! 1. It passes whether the endpoint is a VDI to
//!    [`Store::approve_senta_endpoint_enrollment`] and
//!    [`Store::reapprove_senta_endpoint_enrollment`].
//! 2. It passes every status report to [`Store::store_dai_endpoint_report`],
//!    which only stores it.
//! 3. It passes every `DuplicateKey` event to
//!    [`Store::record_dai_duplicate_key`].
//! 4. About once a minute, for each customer with device identification on, it
//!    lists the endpoints with [`Store::dai_reported_endpoints`] and passes
//!    those whose report it has not processed yet to
//!    [`Store::process_dai_endpoints`], at most
//!    [`DAI_PROCESS_MAX_ENDPOINTS`](crate::DAI_PROCESS_MAX_ENDPOINTS) at a
//!    time. It remembers in memory which reports it has processed, by their
//!    times, and so passes every endpoint once after a restart, in any order.
//!    That processes what was left and writes nothing for the others. It keeps
//!    one [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) for all of
//!    these calls.
//! 5. It passes an endpoint there also after a re-approval that changed whether
//!    it is a VDI, if that is to count before the next report of the endpoint.
//! 6. It passes an endpoint there also when it stored or confirmed the
//!    endpoint's interface, os or hardware table, of which the os table's last
//!    boot also ends logon sessions and its role releases the records of a domain
//!    controller log, and every endpoint at least once an hour,
//!    reported meanwhile or not, so that a wait for the first device ends in
//!    time and the last reports of an address are applied. Passing one for
//!    which there is nothing to do costs a few reads.
//! 7. About once a minute, for each customer with device identification on, it
//!    calls [`Store::merge_dai_queued_devices`] with
//!    [`DAI_MERGE_DEFAULT_MAX_COUNT`](crate::DAI_MERGE_DEFAULT_MAX_COUNT).
//! 8. Once a day, for each customer with device identification on, it lists the
//!    devices of [`Store::dai_expired_self_reports`] and passes them to
//!    [`Store::recompute_dai_self_reports`], at most
//!    [`DAI_SELF_REPORT_MAX_DEVICES`](crate::DAI_SELF_REPORT_MAX_DEVICES) at a
//!    time; see "Classification".
//!
//! Step 6 goes on for a customer that turned device identification off. It then only
//! releases the records of domain controller logs that wait, which are deleted 7 days
//! after their receipt all the same.
//!
//! With device identification off nothing but the VDI state, the denial of a domain
//! controller, the release of such records and, when `HostState` is turned on, the
//! first confirmation of a domain controller is written.
//!
//! ## Identifiers
//!
//! An endpoint gives a device up to three strong identifiers
//! ([`DaiIdentifierKind`](crate::DaiIdentifierKind)): `EndpointId`, its id, and
//! the *hardware identifiers* `MachineIdHash`, the hash of the machine id in
//! hex, and `Smbios`, the SMBIOS UUID in lowercase, followed by `/` and the
//! serial number, without surrounding whitespace, if that is usable.
//!
//! - Values that firmware leaves unset count as absent. A UUID is unusable if
//!   it is no UUID, all `0`, all `f`, `03000200-0400-0500-0006-000700080009`
//!   or `12345678-1234-5678-90ab-cddeefaabbcc`; there is no `Smbios` then. A
//!   serial number is unusable if, ignoring case and surrounding whitespace,
//!   it is shorter than 4 characters, one repeated character, or one of `To be
//!   filled by O.E.M.`, `Default string`, `System Serial Number`, `Not
//!   Specified`, `Not Applicable`, `None`, `Unknown`, `0123456789` and
//!   `123456789`.
//! - Only an endpoint known not to be a VDI has hardware identifiers. One
//!   approved before the state was stored is unknown, and has none until it is
//!   approved again.
//! - Evidence does not age out for any of the three. A device with one keeps
//!   its other identifiers when their evidence ages, and becomes "not seen"
//!   after 90 days, as one with a MAC or an operator asset id.
//! - [`Store::dai_search`] does not match them.
//!
//! Two endpoints of a customer have the **same hardware** if both have an
//! `Smbios` and it is equal, or if at least one has none and their
//! `MachineIdHash` is equal. The identifier compared is the one they *share*.
//!
//! ## Rules
//!
//! [`Store::process_dai_endpoints`] applies them to the latest report of each
//! endpoint. "Report time" is when that was received, and tells it from the
//! other reports of the endpoint.
//!
//! Those of this section are applied to a report **once**; when those of
//! "Endpoints and MACs" are, is said there. Processing it again writes nothing,
//! with the same [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) or an
//! empty one, whatever happened meanwhile to other endpoints, to devices and to
//! conflicts: an endpoint left without a device stays so when another one with
//! its hardware gets a device, or when the conflict that kept it off one is
//! dismissed or deleted, and no conflict is widened or recorded again. The next
//! report of the endpoint has all rules applied anew, also with the same
//! hardware. The one exception is the endpoint's own VDI state: after a
//! re-approval that changed it, the rules are applied once more to the report
//! processed before.
//!
//! - **Changed hardware.** The device follows the endpoint id, so the endpoint
//!   stays on its device. A hardware identifier it no longer has leaves the
//!   device at the report time, unless another endpoint of the device has it.
//!   A new one is added if no device holds it. If another device holds it, it
//!   stays there, and if an endpoint of that device has the same hardware, a
//!   conflict over the identifier the two share is recorded. A VDI state
//!   changed by a re-approval counts as changed hardware when the endpoint is
//!   processed next, with or without a newer report.
//! - **Reinstallation.** An endpoint without a device is put on the device of
//!   another endpoint with the same hardware, that of the one that reported
//!   last if there are several. It is not if it is alive at the same time as
//!   any endpoint with the same hardware, if the identifier the two share has
//!   an open or acknowledged conflict, or if an operator placed it. The device
//!   gets the endpoint id and those hardware identifiers of the endpoint that
//!   no device holds; one another device holds stays there without a conflict.
//! - **Alive at the same time.** Two endpoints with the same hardware are if
//!   their reports of the last 30 minutes came in the order A, B, A, B, with
//!   others possibly in between. A, B, A is not enough: that is a machine with
//!   two operating systems, restarted twice. The hardware was cloned then: if
//!   both are on one device, the one enrolled later is *detached*, unless an
//!   operator placed it, and a conflict over the identifier they share names
//!   the devices the two are on afterwards, which is one device if an operator
//!   placed the endpoint there. While one of the two has no device there is no
//!   conflict. That one is only marked, so that a lost
//!   [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) does not link it:
//!   its reports up to then never do, and later ones not before the 30 minutes
//!   are over. The mark ends when the hardware of the endpoint changes.
//! - **Detaching** creates a device that holds the endpoint id from "now" on,
//!   and with it every MAC of the old device that this endpoint and no other
//!   ever reported, by `dai host macs`. An open binding of the old device whose
//!   evidence identifier moves ends at "now", as if its end had been observed,
//!   and so does one started by evidence for which the endpoint was chosen (see
//!   "MACs several devices share"), whether or not its MAC moves,
//!   and the next evidence opens one of the new device. A later recomputation of
//!   the address keeps that end. Everything else stays with the old device: the
//!   ownership before "now", ended bindings, open bindings started by other
//!   identifiers, hardware identifiers, machine accounts and everything an
//!   operator set.
//! - **Last seen.** The report time becomes the last seen time of the
//!   endpoint's device if that is at least a day earlier. A device that is "not
//!   seen" becomes active, as with an observation.
//! - **Duplicated key.** For 24 hours after a `DuplicateKey` event two machines
//!   may report under one endpoint id. A report received until then, whenever
//!   it is processed, leaves the hardware of the endpoint as it is and does not
//!   put it on a device.
//! - **Operators.** An endpoint an operator placed on its device, by a merge of
//!   devices of which at least two have an endpoint or by a split that moves
//!   it, is never moved by these rules. Only conflicts are recorded for it.
//!
//! An endpoint none of these rules finds a device for has none until its
//! interface table gives it one. The changes of a device have the source
//! `EndpointReport`
//! ([`DaiChangeSource::Observation`](crate::DaiChangeSource::Observation)) at
//! the report time, and those of a detachment the source
//! [`DaiChangeSource::Automatic`](crate::DaiChangeSource::Automatic) at "now".
//! They are not in the change feed, except `ConflictOpened`.
//!
//! [`Store::dai_device_endpoints`] and [`Store::dai_endpoint_device`] read
//! which endpoints are on which device.
//!
//! An online restore refuses an older backup lacking the four tables, without
//! a format-version change or migration. They start empty and are not filled
//! from the status reports stored before.
//!
//! # Endpoints and MACs
//!
//! The network sensors see MAC addresses, and a device is created for each: a
//! laptop with a wired and a wireless adapter is two devices. An endpoint knows
//! its adapters, and so tells that both are one machine. By its interface and os
//! tables (see "Host state tables" above) an endpoint gets its first device, the
//! device gets the MACs, the machine account and the host name of the endpoint,
//! and other devices with its MACs are merged into it or it into them. The os and
//! hardware tables also decide the classification of the device; see
//! "Classification".
//!
//! A docking station that is passed around, or an endpoint that reports MACs of
//! others, must not make one device of many. So two devices are merged without
//! an operator only under the conditions below. If they are not met, the pair
//! becomes a duplicate candidate or is left alone.
//!
//! Three tables hold what this needs:
//!
//! - `dai host macs`: the first and the last time each endpoint reported a MAC,
//!   and the type of the adapter. It is written when an interface table is
//!   stored or confirmed. The last time moves only if it does by more than 1
//!   hour;
//! - `dai merge queue`: the pairs of devices to be merged, each once, with the
//!   endpoint and the MAC that led to it;
//! - `dai merge blocks`: the pairs of devices never to be merged without an
//!   operator, because one split them.
//!
//! An online restore refuses an older backup lacking the three tables, without
//! a format-version change or migration.
//!
//! ## The tables and MACs that count
//!
//! A table is *usable* if its `confirmed_at` is within the last 30 days, and
//! later than the time until which the key of the endpoint last counted as
//! duplicated. `dai host macs` takes nothing from one that is not later than
//! that.
//!
//! The MACs of an endpoint are those of the rows of its usable interface table
//! whose `type` is `ethernet` or `wifi`, except values that are no MAC of one
//! host (all `00`, all `ff` or a group address), virtual router MACs (VRRP,
//! HSRP), and the locally administered MACs of `wifi` rows, which are random.
//! Those of `ethernet` rows count, as the wired adapters of many virtual
//! machines have one.
//!
//! "Lately reported" is by an endpoint whose last time in `dai host macs` is
//! within the last 30 days.
//!
//! ## When the rules run
//!
//! [`Store::process_dai_endpoints`] applies them to an endpoint with a stored
//! status report if its interface, os or hardware table was stored or confirmed
//! since it last did, if the endpoint is on another device since, as after a
//! detachment, a split or a merge, if a wait of it is over, and once after a
//! restart.
//! [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) keeps track of this
//! in memory. A confirmation that is not recorded, as it is at most 1 hour later
//! than the last, is none here. Applying the rules again to the same tables
//! changes nothing.
//!
//! The changes have the source `HostState`
//! ([`DaiChangeSource::Observation`](crate::DaiChangeSource::Observation)) at the
//! `confirmed_at` of the tables. In the change feed are `ConflictOpened` and the
//! changes of the type, the OS family and the roles, by the rules in "The change
//! feed"; a new device is not reported there, as an operator approved its
//! endpoint.
//!
//! ## The first device
//!
//! For an endpoint that is on no device, also not as a reinstalled one, the
//! first of these that matches decides:
//!
//! 1. **A VDI that came back.** The endpoint is a VDI, and a device holds one of
//!    its `ethernet` MACs and has endpoints, all of them VDIs whose latest report
//!    was received before the first one of this endpoint: that device. A VDI that
//!    is reset at each start gets a new endpoint id every time.
//! 2. **A device that holds one of its MACs** and meets all conditions below.
//!    The device of the endpoint, which it does not have, counts as one without
//!    any values. The device may be ignored or hidden.
//! 3. **Wait**, if such a device lacks only the evidence for condition 8, until
//!    24 hours after the first usable interface table of the endpoint was
//!    received. The time of receipt is stored, so that neither a table taken long
//!    before nor a restart changes the wait. For a table that became usable by a
//!    confirmation, it is when that was received. For one stored by a release
//!    that did not keep the time, it is when the next recorded confirmation is
//!    received or the endpoint is first processed with it, whichever is first.
//! 4. **A new device**, if there is a usable interface table, also one without
//!    MACs.
//! 5. **None** without a usable interface table. One that arrives has the rules
//!    applied again.
//!
//! Of several devices in step 1 or 2 the one created first is taken. The others
//! of step 2 are then other devices with a MAC of the endpoint. The device gets
//! the endpoint id and, only if the endpoint is known not to be a VDI, those of
//! its hardware identifiers that no device holds.
//!
//! ## What the device gets
//!
//! - **MACs** of the endpoint that no device holds. They stay there, even if
//!   other endpoints report them later.
//! - **The machine account** `<HOST>$@<DOMAIN>`, if the endpoint runs Windows
//!   and its usable os table has the `domain_role` `member_workstation`,
//!   `member_server` or `domain_controller` and a `domain` with a dot; one
//!   without is a `NetBIOS` name. `<HOST>` is the host name sent with the os
//!   table up to its first dot, at most 15 characters. Both parts are uppercase.
//!   Accounts the device already has stay. If another device holds the account,
//!   it stays there, and a conflict is recorded as for a sensor's observation,
//!   but not while the two devices are queued for merging.
//! - **The host name** sent with the interface or os table, whichever usable one
//!   was taken later, as a name of the source
//!   [`Host`](crate::DaiNameSource::Host). It counts more than a DHCP name and
//!   less than the operator's, expires like the former, and makes no duplicate
//!   candidate. It is last seen when the usable tables were last confirmed, but
//!   always after the name the endpoint gave the device before.
//!
//! ## Merging without an operator
//!
//! Another device D holds a MAC of an endpoint whose device is E. The two are
//! merged only if all of these hold:
//!
//! 1. No other endpoint lately reported the MAC. Other endpoints of E do not
//!    count, nor do those whose latest status report is older than the first one
//!    of this endpoint.
//! 2. D has no endpoint.
//! 3. This endpoint has reported every MAC of D.
//! 4. Of the machine accounts, of each kind of hardware identifier and of the
//!    operator asset id, only one of the two has any, or both have the same.
//! 5. No open or acknowledged conflict names D or E.
//! 6. Of the owner, the criticality, the memo, the operator's name and each
//!    field of the operator's classification, only one of the two has a value, or
//!    both have the same, and together they have at most 20 tags.
//! 7. The two are neither a blocked pair nor a dismissed duplicate candidate,
//!    and no operator placed this endpoint on its device.
//! 8. The times fit, see below.
//! 9. D has no type, or the type `workstation` or `server`.
//! 10. Fewer than 4 such merges of the last 30 days are recorded for the
//!     endpoints of E. Each is recorded for the endpoint that led to it.
//!
//! If D holds several MACs of the endpoint, condition 1 has to hold for one of
//! them, and condition 8 looks only at those for which it does.
//!
//! **Condition 8** compares the sensor evidence of the last 7 days that carries
//! the MAC, whether or not it led to a binding, with the periods in which the
//! endpoint reported its addresses. Evidence first seen before the end of the
//! time the endpoint's key last counted as duplicated is left out. The endpoint
//! reported an address *at the time of* some evidence if a period of the
//! address, widened by 10 minutes on both sides, overlaps the time from the
//! first to the last sighting of the evidence.
//!
//! - A *match* is evidence at an address the endpoint reported at that time.
//! - A *contradiction* is evidence at the address of a binding of D that the MAC
//!   started, where the endpoint did not report that address at that time but a
//!   period of another address of it, not widened, overlaps the evidence.
//!
//! The condition holds with a match and no contradiction, and is *undecided*
//! with neither. How long a binding lasted does not matter: it stays open long
//! after a cable is unplugged.
//!
//! What follows is decided by the first line that applies:
//!
//! | Result | Effect |
//! | --- | --- |
//! | D or E is ignored or hidden | nothing |
//! | condition 1 or 7 fails | nothing |
//! | condition 8 is undecided | nothing, until the rules run for the endpoint again |
//! | any other condition fails | the pair becomes an open duplicate candidate with the evidence [`SameEndpoint`](crate::DaiDuplicateEvidence::SameEndpoint), or gets it as further evidence |
//! | all conditions hold | the pair is queued, and an open duplicate candidate of it is deleted |
//!
//! [`Store::merge_dai_queued_devices`] merges the queued pairs, a few at a time,
//! each in a transaction that checks all conditions again.
//!
//! A merge by an operator or without one has queued and blocked pairs name the
//! survivor instead of an absorbed device, and deletes a pair that becomes one
//! device. A split makes the two devices a blocked pair, which stays as long as
//! both exist. The detachment of an endpoint blocks nothing.
//!
//! [`Store::dai_shared_macs`] lists the MACs a device shares with others, for
//! which condition 1 fails.
//!
//! # Addresses endpoints report
//!
//! A server with a static address has at best an ARP binding, and an address no
//! sensor covers has none. An enrolled endpoint reports its own addresses about
//! every five minutes. Such a *report* says for sure that the device uses the
//! address, but not in which network: a PC at home can have the private address
//! of a server in the office. So the evidence of the *sensors*, O1, O20, O27, O31 and
//! O37, wins over reports, and a report alone makes an answer certain only if it
//! is *confirmed*, see below. [`Store::process_dai_endpoints`] applies them.
//!
//! One table holds them, `dai host evidence`, for binding evidence that does not
//! come from sensors, keyed by (customer, site, IP, first time, kind, identifier
//! hash). A row is a continuous stretch of the reports of one endpoint, with its
//! last time, the endpoint, whether the reports are confirmed, once it is not to
//! be continued, why, and, if it was extended to the end of a period that had
//! ended, the time after which its reports only extend what is open. The table also
//! holds the machine accounts in the logs of domain controllers (see "Domain
//! controllers" above), which none of the rules of this section concerns. An online
//! restore refuses an older backup lacking the table, without a format-version
//! change or migration. It starts empty, and no binding is made from earlier
//! reports.
//!
//! ## Which addresses count
//!
//! Those of the periods in `dai endpoint addresses` of an endpoint that is on a
//! device and whose key did not count as duplicated at the time of the report.
//! An endpoint's *MACs at a time* `t` are those `dai host macs` holds for it with
//! a first time no later than 1 hour after `t` and a last time no earlier than 30
//! days before `t`.
//!
//! The interface table of the endpoint is *fresh* if its `confirmed_at` is at
//! most 3 hours before the report and later than the time until which the key
//! last counted as duplicated.
//!
//! - **In a fresh table**, an address counts if a row with it has the `type`
//!   `ethernet`, `wifi`, `ppp` or `tunnel`, or is `virtual` with `default_route`
//!   true. That takes the address of a bond or a bridge, and not that of a
//!   container bridge.
//! - **An `IPv6` address missing from it** counts if it shares its /64 with an
//!   address that counts: the table leaves out temporary addresses.
//! - **An `IPv4` address missing from it** does not count, and is looked at again
//!   the next time. Only a report from before the `taken_at` of the table is
//!   decided by the next rule.
//! - **Without a fresh table**, an address counts if no endpoint that is on
//!   another device or on none reported it at that time.
//!
//! The site is that of an endpoint's own address (see "The sites of endpoint
//! addresses" above) 15 minutes before "now", with the endpoint's MACs then. It
//! is decided anew each time a report is applied, and what is stored keeps the
//! one it had. An address that is not internal is left out. One whose site is
//! unknown is left out and recorded as such, at most every 15 minutes.
//!
//! ## When a report is applied
//!
//! Sensor evidence arrives up to about 13 minutes late, so reports are applied
//! late too. The *apply time* is 15 minutes before "now", or the time of the
//! latest evidence applied at the address and site if that is later.
//!
//! - If a period of the address covers the apply time, the address counts as
//!   reported then.
//! - If the period ended before, the row of the endpoint is extended to its end,
//!   and so is the binding of its device in effect then, if a report extends it.
//!   Nothing is opened or closed, also not by a later recomputation. If the
//!   reports became confirmed or no longer are by that end, it is a row of its
//!   own, and extends all the same.
//! - Nothing starts before the first apply time: neither at the start of the
//!   period, nor before the device or the site was known.
//! - After a late call the times in between are applied too, as long as the row
//!   continues. So are those up to the end of a period, if the endpoint reports
//!   the address again and continues the row.
//!
//! The last time of a row is written only if the apply time is more than 15
//! minutes later. A new row starts if the site changes, if the reports become
//! confirmed or no longer are, if two periods are more than 60 minutes apart, or
//! if the address was left out in between, so times with an unknown site are never
//! filled in later. If the site changes, also with a time in between at which it
//! was unknown, the binding that reports of the device opened at the old site
//! closes at that time, unless another endpoint of the device still reports the
//! address there.
//!
//! A report orders after all sensor evidence of its time, and reports of several
//! endpoints at one time have a fixed order, by the hash of the endpoint id. One
//! that turns out to be earlier than what was applied before has the address
//! recomputed, also if it is the end of a period, which can change what later
//! reports and ARP or neighbor discovery sightings of other devices did.
//!
//! ## Confirmed reports
//!
//! A report is *confirmed* if at least one of these holds:
//!
//! 1. **A sensor just saw it.** Sensor evidence at the same site and address
//!    carries one of the endpoint's MACs, and was first seen at or before the
//!    report and last seen no earlier than 1 hour before it. Evidence that led to
//!    no binding counts, and an "ARP exclusion end" row does not.
//! 2. **A server with a static address.** The endpoint is a server, its interface
//!    table is fresh, and the row of the address has `dhcp` false, not absent, and
//!    `default_route` true. A server is a Windows endpoint whose os table has the
//!    `domain_role` `server`, `member_server` or `domain_controller`, or a Linux
//!    endpoint whose interface table has no `wifi` row.
//!
//! Sensor evidence that is stored, or whose times widen, after a report confirms
//! it all the same: the reports at its site and address, from its first seen time
//! to 1 hour after its last, of endpoints that had its MAC then. A row of which
//! only some are is split, and the address is recomputed. A confirmed report
//! never becomes unconfirmed.
//!
//! ## The bindings
//!
//! A *self-report binding* is one a report started. It has the evidence kind
//! `EndpointReport`, the endpoint id as its evidence identifier, and an inactivity
//! time of 60 minutes, and it ends like any other. A verified O4 attaches its
//! machine account to it and extends it, as for O1, O27 and O31, but for an O31 one
//! found by neighbor discovery (see "`DHCPv6` leases" below). At an address
//! declared shared none is made.
//!
//! A device *reports* an address at a time if a row of an endpoint that is on it
//! then covers any of the 60 minutes up to it, and reports it confirmed if the
//! latest such row is. A device with several endpoints counts once.
//!
//! | Open at the site and address | New | Effect |
//! | --- | --- | --- |
//! | nothing | report | a self-report binding opens. If another device reports the address too, only if this one is the only one to report it confirmed |
//! | same device, O1, O20, O31 or O37 | confirmed report | stays, and its last confirmation moves to the report, but not past the lease end |
//! | same device, O27 | confirmed report | stays and is not extended |
//! | same device, any sensor | unconfirmed report | stays and is not extended |
//! | other device, any sensor | report | the report is stored but not used, and counted ([`Store::dai_host_collection_status`]) |
//! | same device, self-report, also of another endpoint | report | extended |
//! | other device, self-report | report | see below |
//! | self-report, any device | O1, O27 or O31 with a device | closes, and the new evidence opens a binding |
//! | self-report, same device | O20 or `Claimed` O37 | closes, and the O20 or O37 opens a binding |
//! | self-report, other device | O20 or `Claimed` O37 | stays until one switches it, see below, whether or not the reports are confirmed |
//! | self-report, any device | `Confirmed` or `Tentative` O37 | stays |
//!
//! When the binding of a sensor ends, the next report opens a self-report
//! binding. An O27 binding is not extended because its session closes it 24 hours
//! after its last record, and a Stop days later would then leave those days empty.
//! Bindings of an address never overlap: one that is extended ends at the latest
//! where the next one starts.
//!
//! **Two devices, one address.** Device A has the open self-report binding, and a
//! report of device B arrives:
//!
//! - A no longer reports the address: A's binding closes and one of B opens.
//! - Both report it, and only one of them confirmed: that one has the binding.
//!   A's stays, or closes and one of B opens.
//! - Both report it confirmed, and A's binding started more than 24 hours ago: it
//!   stays.
//! - Otherwise A's binding closes at that time, and neither is used as long as
//!   both report the address.
//!
//! If B stops reporting while A's binding is open, A keeps it.
//!
//! **O20 switching a binding.** If a report of the site and address starts at or
//! before the first seen time of an O20, or evidence there with a MAC that several
//! devices shared then (see "MACs several devices share") is at or before it, the
//! O20 itself included, the stored evidence decides whether the
//! O20 switches the open O20 or self-report binding of another device, and not the
//! switch candidate. It does if another O20 row of the same MAC and device, from a
//! different slot, was first seen within the hour before it, and no O20 of the open
//! binding's device between the two. Only rows decided as evidence count, not
//! excluded or capped ones. This applies when the O20 is first applied and in
//! every recomputation, and its row records the result, which counts once
//! retention has deleted the reports and that evidence.
//!
//! The same holds for O37 and its rows. Only a `Claimed` switches a binding and
//! counts as the earlier sighting that takes, while an O37 of the open binding's
//! device counts whatever its claim. The rows then also decide in every recomputation
//! whether an earlier `Confirmed` lets another one open a binding. "Neighbor
//! discovery" below has the rules of O37.
//!
//! An O20 is of the device that held its MAC at its time, or of that of the endpoint
//! chosen for it. So where the stored evidence decides and a MAC changes its holder
//! between two of its O20s, by a detachment or by evidence aging, that of the earlier
//! holder does not count for the new one, also for a customer without a shared MAC.
//! The new holder gets the address with its next O20 from another slot. Where the
//! switch candidate decides, that goes by the MAC alone: the O20 of the earlier holder
//! counts, and the first one of the new holder, if from another slot, can switch the
//! binding.
//!
//! ## Recomputation
//!
//! A recomputation replays the reports with the evidence of the sensors, in the
//! order of their times. A row stands for a report at its first time, every 15
//! minutes after it, and at its last time, with the site and whether it is
//! confirmed as stored, and is of the device that held the endpoint id at that
//! time. Where it was extended to the end of a period that had ended, it stands
//! only for the last report applied before and for that end, which extends what is
//! open and neither opens nor closes a binding. So a merge or a split takes the
//! reports along, and after a detachment those before it belong to the old device
//! and those after it to the new one. The end a detachment or another site gave a
//! binding stays.
//!
//! Late evidence leads to the same bindings and certainty as in time, but for two
//! accepted differences:
//!
//! - Boundaries can move by up to 15 minutes: the start and end of a row or of a
//!   self-report binding, and a change between confirmed and not. If other
//!   evidence lies within 15 minutes of a boundary, the device can differ too.
//! - A late O20 or O37 from before the first report of the address keeps whether it
//!   switched a binding, or a `Confirmed` opened one, as recorded.
//!
//! ## Certainty
//!
//! Confirmed reports make an answer of [`Store::dai_resolve`] certain, whatever
//! kind of evidence started its bindings, if all of these hold:
//!
//! - bindings of one device cover the whole time or window, and neither a conflict,
//!   an evidence gap nor a slot with observations left out makes the answer uncertain;
//! - confirmed rows of that device's endpoints cover the address from 1 hour
//!   before the start to 1 hour after the end, without a gap of more than 1 hour.
//!   Only if the time 1 hour after the end is later than "now", it is enough that
//!   they reach a last stored report within the hour before "now";
//! - in that period there is no evidence of another device: no sensor evidence
//!   that carries a MAC the device did not hold then, bound or not, and no
//!   confirmed report of another device. Unconfirmed reports of others do not
//!   count, so that a PC at home makes no server uncertain. Evidence with a MAC
//!   several devices shared is of the device whose endpoint was chosen for it, and
//!   if none could be, it is of another device for every device (see "MACs several
//!   devices share"). An O31 Reply whose device was decided through its DUID or by
//!   neighbor discovery (see "`DHCPv6` leases") is of that device, whatever MAC its
//!   DUID holds, if any, and of none if an exclusion ended the decision before it. An
//!   empty Reply is of no device, and shows none, also if its DUID holds a MAC.
//!
//! Any other answer from a self-report binding is of low certainty.
//!
//! ## Limits
//!
//! - Reports are stored up to 30 minutes late, so an answer for a time 1 to 1.5
//!   hours ago can be of low certainty for a while although earlier and later
//!   ones are of high.
//! - An ordinary device can take a server's address by ARP in two slots if the
//!   sensors do not see the server's ARP or exclude it. The answer is then of low
//!   certainty.
//! - An address at home that equals an office address can count as the office's
//!   where no sensor saw its owner's MAC. The answer is of low certainty, except
//!   within an hour after leaving the office or for a server with a static
//!   address.
//!
//! # Neighbor discovery
//!
//! DHCP and ARP say nothing of a host that makes its own `IPv6` addresses and changes
//! temporary ones regularly. O37 (`NeighborDiscovery`) ties such an address to the MAC
//! that used it in an `ICMPv6` neighbor solicitation or advertisement, so that all
//! addresses of the host become those of one device. It is weak evidence like O20
//! (ARP), as neither is authenticated, and what this section does not say is as for
//! O20: its time is its first seen time, and its last seen time is what it extends a
//! binding to; O1, O27 and O31 replace its bindings and it leaves theirs alone, but for
//! the leases it showed the device of (see "`DHCPv6` leases" below); a
//! binding ends after the no-lease inactivity time; and the same O37 applied again,
//! late evidence, addresses declared shared, MACs several devices share and the
//! touching of the device are handled alike. [`Store::apply_dai_slot`] has these rules.
//! "Same device" below means the device of the evidence, which for a shared MAC is
//! that of the endpoint chosen for it.
//!
//! How strongly an O37 ties the address to the MAC is its *claim*:
//!
//! - `Claimed`: the host says it uses the address, or sends from it.
//! - `Confirmed`: the host answers a peer that already knows the address. A device
//!   that answers for another host can send it too, mostly a router, which sets
//!   `router`.
//! - `Tentative`: the host checks whether the address is free before using it, and may
//!   never get it.
//!
//! An O37 of any claim creates the device of a MAC nobody holds, unless it is excluded
//! or the creation cap, 200 devices per site and hour for O20 and O37 together, is
//! reached.
//!
//! ## What each claim does
//!
//! A binding is *tentative* as long as only `Tentative` O37s of its device were seen
//! since it started. No read shows that.
//!
//! | Open at the site and address | `Claimed` | `Confirmed` | `Tentative` |
//! | --- | --- | --- | --- |
//! | nothing | opens a binding | opens one only as below | opens a tentative binding |
//! | O37, same device | extends it; it is no longer tentative | extends it; it is no longer tentative | extends it, tentative or not |
//! | O37, other device, tentative | closes it and opens a binding | closes it, and goes on as with nothing open | nothing |
//! | O37, other device | switches it as an O20 does, with the MAC seen as `Claimed` in two slots | nothing | nothing |
//! | self-report, same device | closes it and opens a binding | nothing | nothing |
//! | self-report, other device | switches it as an O20 does | nothing | nothing |
//! | O31 found by neighbor discovery, other device | switches it, by the stored rows only | nothing | nothing |
//! | any other O1, O27 or O31 | nothing | nothing | nothing |
//!
//! With nothing open, a `Confirmed` opens a binding
//!
//! - if the last binding of the address was an O37 binding of the same device that
//!   ended by inactivity: a server that only answers is bound again after a silence.
//!   Bindings that ended while tentative are passed over, and one that an exclusion or
//!   other evidence ended is not reopened; or
//! - if `router` is false and another `Confirmed` of the same MAC and device with
//!   `router` false, from a different slot, was first seen within the hour before: a
//!   server that ran before device identification was turned on may send nothing else.
//!
//! An O37 of the device of the open binding, whatever its claim, between the two
//! sightings of another device prevents a switch; for a binding of a lease, which has
//! more rules of its own, a `Tentative` does not. Where an O37 would extend a binding
//! that is marked as resting on a shared MAC and the O37 is not, or the reverse, it
//! closes that one and opens its own, which is tentative only if the O37 is `Tentative`
//! and the closed one was.
//!
//! At an address with a `DHCPv6` Reply at or before the O37, the stored rows decide whether
//! a `Claimed` switches a binding, as where endpoints report the address, and not the
//! switch candidate.
//!
//! The first application of an O37 records in its evidence row whether it was excluded
//! or capped, whether it switched a binding, and whether an earlier `Confirmed` let it
//! open one. A recomputation acts by that record, but for what the stored rows decide
//! (see "Addresses endpoints report" above and "`DHCPv6` leases" below).
//!
//! ## MACs with many addresses
//!
//! Temporary addresses must not make a host look like a router, so the addresses of O37
//! are counted apart from those of O20. The O37s of a MAC are excluded while 64 or more
//! distinct addresses of its (site, MAC, VLAN) were last seen within 24 hours, whatever
//! the claims. The one that reaches 64 closes the open O37 bindings of the MAC at the
//! site, on any VLAN, and those of the `DHCPv6` leases whose device an O37 of the MAC
//! showed, and no other binding. An exclusion by the addresses of
//! O20 does not affect O37, and the reverse. The MACs of virtual routers are excluded
//! for both.
//!
//! ## Settings and tables
//!
//! `NeighborDiscovery` is a settable observation kind, on by default; settings stored
//! before it was added have it off. It decides no evidence gap: an answer is the same
//! however late O37 is collected. The 64 addresses, 200 devices, two slots and 1 hour
//! are fixed, not settings. O37 shares the switch candidates and the creation counts of
//! O20, and has two tables of its own:
//!
//! - `dai ndp macs`, by (customer, site, MAC, VLAN): the `IPv6` addresses last seen in
//!   the last 24 hours, at most 128, past which the oldest is replaced;
//! - `dai ndp exclusions`, by (customer, site, MAC, slot start): the first seen times of
//!   the earliest and the latest O37 of the slot that reached 64 addresses, whether or
//!   not a binding was closed. They end what neighbor discovery showed of `DHCPv6`
//!   leases, for which every time between the two of a slot counts. A row is deleted when
//!   the latest is older than the customer's history period. A recomputation then has a
//!   decision from before that period bind only what it did.
//!
//! Backups and online restores preserve both, and an online restore refuses an older
//! backup lacking one of them, without a format-version change or migration.
//!
//! # `DHCPv6` leases
//!
//! A `DHCPv6` server gives an address to a client id (DUID), and a DUID is no
//! identifier of a device. This section says which device the address of a lease is
//! bound to. A *Reply* here is an O31 Reply for an address, not a prefix, with a
//! positive valid lifetime, and its *client* is its DUID with its IAID: the same DUID
//! with another IAID is another client.
//!
//! A *lease* is the run of Replies of one client at one site and address. It ends at
//! the first of:
//!
//! - the inactivity time passing without a Reply. That is the one of its binding, by
//!   default twice the valid lifetime, or, while it has none, the one a binding would
//!   have. A binding has that of the Reply it starts with, see "The binding" below. The
//!   stored evidence tells that one starts by the decision naming another endpoint or
//!   MAC, but not that both are of one device, nor that something else than a Reply
//!   closed the one before. There, and in a lease that goes on with the binding of the one
//!   before it, the lease can end before or after its binding does;
//! - a Release, a Decline or a Reply with a zero lifetime of the same client;
//! - a Reply of another client. One with a zero lifetime does nothing.
//!
//! These bounds come from the stored evidence alone. A lease does not end because its
//! binding was closed, as by a switch, an exclusion or a declaration of the address as
//! shared.
//!
//! ## The device of a lease
//!
//! It is decided once per lease and not at each Reply, by the first of these *steps*
//! that gives a device:
//!
//! 1. the device that holds the MAC in the DUID;
//! 2. the device of the endpoint the DUID is linked to, unless the DUID overlaps (see
//!    "DUIDs of endpoints" below);
//! 3. the device neighbor discovery shows. The O37s seen during the lease (see
//!    "Neighbor discovery" above) are looked at in the order they are applied in, and
//!    the first that is one of these decides:
//!    - an O37 with any claim of the device whose O37 binding was already open when the
//!      lease started;
//!    - a `Claimed` or `Tentative` of any device;
//!    - the `Confirmed` that opens an O37 binding as the second of two in different
//!      slots.
//!
//! A Reply decided by none of them is *empty*: it binds nothing, and neither extends nor
//! closes the binding of its own lease. For a MAC several devices share, steps 1 and 3
//! go by the endpoint chosen for the evidence (see "MACs several devices share").
//!
//! An O37 is seen during the lease if its last seen time is at or after the start of the
//! lease and its first seen time before its end. If the lease has a decided Reply before
//! the one being decided, only O37s after the latest such Reply count: an O37 from long
//! ago does not decide who has the address now. O37s that were excluded or capped are
//! skipped, and so are those from before an exclusion of their MAC (see "MACs with many
//! addresses" above) that was before the Reply.
//!
//! ## What is recorded
//!
//! The evidence row of a Reply records the step its device was decided by, or that it is
//! empty. For step 1 it has the result for the MAC in the DUID, for step 2 the endpoint,
//! and for step 3 the MAC, the result for that and the slot and first seen time of the
//! O37 that decided. It also records the inactivity time of a binding the Reply opens, by
//! the settings of then. Whatever asks whose the lease is goes by these alone: the
//! bindings, a recomputation, and the certainty an answer has by confirmed reports. A
//! recomputation decides nothing again: an empty Reply stays empty in it, also if a device
//! got the MAC in the DUID since, and the Reply keeps its step if it is applied again.
//!
//! Not every use of a Reply asks that. Some ask whether a MAC was seen, and go by the one
//! in the DUID, whatever step is recorded and also if the Reply is empty: among them the
//! confirmation of endpoint reports, the check whether an endpoint's MAC was just seen at
//! an address, and the sightings for automatic merges. Whether an endpoint can link the
//! DUID (see "DUIDs of endpoints" below) depends on both: a Reply by step 2 or 3 counts as
//! one without a device by MAC, and for any other, an empty one included, it matters
//! whether a device held the MAC in the DUID at its time or an endpoint was chosen for it.
//!
//! ## Taking a decision over
//!
//! A new Reply takes over the step of the Reply right before it in its lease or, if there
//! is none, of the one right after it. If the device was switched since the one before, see
//! below, it takes over the new device, by step 3. For a MAC in the DUID that several
//! devices share, the latest Reply takes over the step only, and goes by the result for its
//! own time, as all evidence does. With a later decided Reply it takes over the result too,
//! which only choosing again changes.
//!
//! If no later Reply of the lease is decided, the steps decide it instead, and leave it
//! empty if they give nothing, when
//!
//! - it would take over step 3, and the MAC was excluded since the O37 that decided. That
//!   decision does not come back when the exclusion ends;
//! - it would take over step 2, and the DUID overlaps or is linked to another endpoint
//!   now;
//! - it would take over step 3, and step 1 or 2 gives a device now;
//! - there is no other Reply, or the one to take over from is empty.
//!
//! If a later one is decided, the time has passed, and the Reply is not decided again, which
//! would change the device of that time. There are two exceptions: it is empty where the MAC
//! was excluded as above, and right after an empty Reply step 1 or 2 decides it if one gives
//! a device now. A decision that gives no device at the time of the Reply, as after a
//! detachment of the endpoint, is never taken over: the steps decide, but only 1 and 2 if a
//! later Reply is decided.
//!
//! None of this changes a stored Reply. Only a lease that turns out to end earlier does, see
//! "An end that arrives late" below.
//!
//! ## Replies and O37s in any order
//!
//! A Reply that the steps decide by step 3 is treated as if the O37s stored before had
//! come after it: the first that qualifies decides, and later ones can only switch the
//! device. At any other Reply stored O37s do not decide.
//!
//! If no Reply is stored after the one that is applied, all is as if the O37s after it came
//! only now: they switch the device it has, also if it took that over, and one that decides
//! it decides the empty Replies right before it too. If one is stored, stored O37s switch
//! nothing unless step 3 decides the Reply.
//!
//! An O37 that is applied where Replies are empty can decide them by step 3, also in a
//! lease that has ended. It decides a whole run of empty Replies with no decided one
//! between them, by the O37s between the decided Replies next to it, and every run that it
//! can. If its MAC was excluded after it, only Replies from before that are filled. Once a
//! device is decided an O37 changes it only by a switch.
//!
//! ## An end that arrives late
//!
//! An O31 that is applied late can end a lease, or move its end to an earlier time: a
//! Release, a Decline or a Reply with a zero lifetime of the same client, a Reply of another
//! client, or one of the same client that shortens the inactivity time. O37s from after the
//! new end may have been used for the lease by then. So the Replies before the new end whose
//! recorded O37 was first seen at or after it are decided anew, whether that O37 decided
//! them, they took the decision over or the lease was switched to its device. They count as
//! empty, and the O37s seen during the lease as it is now fill them by the rules above. If
//! none does, they stay empty. Replies decided by step 1 or 2 do not change.
//!
//! If such a Reply was found, the bindings are derived again from the first one on, and the
//! stored rows decide again what the O37s from it up to the new end switch, and which
//! `Confirmed` opens a binding. If no Reply is stored at or after the new end but the one
//! that was applied, they decide that again for the O37s from the new end on too, as those
//! may have met the binding of the lease before. This does not need a Reply that was found.
//!
//! A late Reply of another client can split a lease. The part after it is then a lease of its
//! own, with an end by the inactivity time that its own Replies recorded. If that end is no
//! earlier than before, these Replies keep their decisions, and the O37s after them what they
//! recorded. If it is earlier, all of the above holds for that part and its end as well. For
//! example, a client got an address for a day at 10:00 and for ten minutes at 10:30, and an
//! O37 of 11:00 decided both. If another client got the address at 10:20, neither is decided
//! by that O37 any longer.
//!
//! ## The binding
//!
//! It is an O31 binding, and follows the lease from its start, also if an O37 decided that
//! later. Where the decision changes during the lease, a new binding starts with the first
//! Reply that has the new one. A Reply of another client closes it, also if that is empty,
//! unless both are of one device by step 1 or 2: that extends it, and keeps its inactivity
//! time, although another lease starts. An O37 binding stays open at an empty Reply.
//!
//! One by step 3 is *found by neighbor discovery*
//! ([`DaiDeviceBinding::device_by_ndp`](crate::DaiDeviceBinding::device_by_ndp),
//! [`DaiDecidingBinding::device_by_ndp`](crate::DaiDecidingBinding::device_by_ndp)), and has
//! the MAC of the O37 as its evidence identifier. As O37 is not authenticated, its device is
//! weaker knowledge than the lease itself. Only a Reply of the same client by step 3 with the
//! same MAC extends it. Any other one with a device closes it and opens its own binding, also
//! for the same device, so that the certainty of the time before stays; and a Reply by step 3
//! does so with any other binding. Of such a binding:
//!
//! - It is of low certainty, unless confirmed reports of endpoints make an answer certain.
//! - A verified O4 neither attaches its machine account to it nor extends it. It does not
//!   tell the site of an endpoint's address either.
//! - O37s of another device switch it: a `Claimed` of a MAC that was seen as `Claimed` in
//!   another slot within the hour before, both during the lease, without a `Claimed` or
//!   `Confirmed` of the bound device between the two. The stored rows always decide that.
//!   It closes and an O37 binding opens. The Replies of the lease after the switch and
//!   before the next change of device that are by step 3 or empty record the new device as
//!   step 3, also those stored already. A switch stays, whatever O37 arrives later.
//! - One `Claimed` of another device does not replace it, nor does a `Confirmed` close it,
//!   also if a `Tentative` decided the lease. It is never tentative.
//! - It ends when its MAC is excluded for its many `IPv6` addresses. A decision by step 3
//!   holds until the first exclusion of its MAC at the site after the O37 that decided, on
//!   whatever VLAN, as `dai ndp exclusions` has them: a binding that a late Reply or O37
//!   makes only then ends there too, and a Reply after it binds nothing by that decision,
//!   whatever its row says.
//!
//! O37s do not change a binding by step 1 or 2.
//!
//! ## When neighbor discovery disagrees
//!
//! An answer that rests on a lease bound by step 1 or 2 is of low certainty at a time `t`
//! if one other device was seen with `Claimed` at the address in two different slots within
//! the hour up to `t`, and over a window if that holds at any time in it. One slot changes
//! nothing, and O37s that were excluded or capped do not count. The binding stays.
//!
//! # MACs several devices share
//!
//! A docking station or a USB network adapter is passed around between PCs, so its
//! MAC does not say which of them is using it. If endpoints of several devices
//! reported a MAC, its evidence goes to the PC that reported the address at that
//! time. If that cannot be decided, the answer is of low certainty. A MAC that the
//! endpoints of only one device reported keeps following its holder, whatever
//! address they report: an endpoint that claims the MAC and the address of a
//! printer does not take over the printer's evidence.
//!
//! *Evidence* here is a stored observation that carries a MAC: O1, O20, O27 other
//! than of a VPN, O31 of an address whose DUID holds a MAC, or O37 of any claim. Its
//! time is that in its body, and for O20 and O37 the first seen time.
//!
//! An endpoint *has* a MAC at a time `t` if `dai host macs` has it with a first
//! time no later than 1 hour after `t`, as an interface table arrives after the
//! DHCP exchange of a newly plugged adapter, and a last time no earlier than 30 days
//! before `t`. It counts for the device it was on at `t`; its first device counts
//! for the time before it was put on it too. A MAC is *shared* at `t` if the
//! endpoints that have it then are on at least two devices. So a reinstalled PC does
//! not make its MAC shared.
//!
//! ## Choosing the endpoint
//!
//! When evidence is first applied, its *result* is stored with it: *not shared*, the
//! *chosen endpoint*, or *undecided*. For a MAC that is shared at the time `t` of
//! the evidence, the candidates are the endpoints that have the MAC at `t` and
//! reported the address of the evidence in a period of `dai endpoint addresses`
//! that, widened by 10 minutes on both sides, contains `t`. The site plays no part,
//! since a report has none. An endpoint whose key counted as duplicated at `t` is no
//! candidate, and candidates on one device count as one. Then, looking at these
//! periods only:
//!
//! 1. One candidate is chosen.
//! 2. Of several, the only one with a period that itself contains `t` is chosen, or,
//!    if no period contains `t`, the one whose period started first after `t`: a DHCP
//!    server usually gives the next PC on a docking station the same address.
//! 3. Without a candidate, without a single one by step 2, and if the one is on no
//!    device, the result is undecided.
//!
//! Of several endpoints of the chosen device, the one step 2 gives among them is
//! stored, else the one with the smallest id.
//!
//! The result is kept, also when the same observation is applied again, and a
//! recomputation goes by it and never chooses anew, because the reported addresses
//! are deleted after 30 days. Only choosing again, below, changes it.
//!
//! The result of an O27 is that for its own `framed_ip`, and is stored in every copy
//! of the record. A record without an address has none of its own. It follows the
//! latest earlier record of its session, that is of its row in `dai radius
//! sessions`, with the same MAC and an address, else the first later one, else it is
//! of the holder of the MAC.
//!
//! ## What the result changes
//!
//! The *device of the evidence* is the device the chosen endpoint was on at the time
//! of the evidence. If the result is *not shared* or *undecided*, it is the holder of
//! the MAC then. The binding, the RADIUS accounts, the last seen time and the DHCP
//! host name go to it when the evidence is first applied and when it is applied again.
//! A recomputation passes on only the bindings, the RADIUS accounts and the last seen
//! times of RADIUS records. An O31 Reply goes by the result only if its device was decided
//! by the MAC in its DUID. One decided by an endpoint its DUID was linked to goes by that,
//! and one decided by an O37 by the result of that, which is stored with it; see "`DHCPv6`
//! leases" above.
//!
//! What evidence does to the MAC itself does not depend on the result: it creates a
//! device for a MAC nobody holds, confirms the MAC, and moves it by evidence aging.
//! The MAC stays with its holder, which the DHCP fingerprints follow.
//!
//! **Undecided evidence** marks the binding it opens, and an answer that rests on a
//! marked binding is of low certainty, whatever else holds. Evidence extends a
//! binding of its device only if both are marked or neither is. Otherwise it closes
//! the binding and opens one of its own, so that one undecided renewal does not make
//! the days before and after it uncertain. Where evidence neither extends nor closes
//! a binding of its device anyway, as an O20 or O37 at one of O1, O27 or O31 or an O27
//! at one of O1 or O31, that stays so. Reports and a verified O4 extend a marked binding
//! as any other, and it stays marked.
//!
//! **The endpoint carries the binding.** A binding started by evidence with a chosen
//! endpoint goes with that endpoint and not with its MAC, and so do RADIUS accounts:
//! a split moves it if the `EndpointId` moves, and not if only the MAC does; a
//! detachment of the endpoint ends it if it is open; and retention keeps the earlier
//! owner of the `EndpointId` as long as the binding is stored. A DHCP RELEASE or
//! DECLINE, an INFORM ACK and an O20 or O37 exclusion still find it by its MAC, which
//! stays its evidence identifier.
//!
//! ## What the reads show
//!
//! An activity at an address with a marked binding is shown under the name of the
//! holder of the MAC, which may have had nothing to do with it. The reads tell so by
//! `shared_adapter`:
//!
//! - [`DaiDeviceBinding`](crate::DaiDeviceBinding), in the addresses of a device, and
//!   [`DaiDecidingBinding`](crate::DaiDecidingBinding), in an explanation, have it if the
//!   binding is marked: it was started by undecided evidence. A binding whose computer
//!   was found has no mark although the MAC is shared. A marked binding keeps its mark
//!   while reports of the holder's own endpoint extend it, and after the devices that
//!   shared the MAC were merged. If choosing again finds the endpoint, the mark is gone
//!   from every read.
//! - [`DaiResolveAnswer`](crate::DaiResolveAnswer) has it if the answer names a device
//!   and at least one of the bindings that decided it is marked.
//! - [`DaiDeviceIdentifier`](crate::DaiDeviceIdentifier) has it for a MAC that is shared
//!   now, whatever the bindings are: endpoints of two or more devices reported it in the
//!   30 days before "now", as [`Store::dai_shared_macs`] counts them, each for the
//!   device it is on now. The holder of the MAC need not have an endpoint.
//!
//! ## Choosing again
//!
//! A report and an interface table can arrive after the evidence of their time. So
//! [`Store::process_dai_endpoints`] chooses again if, since it last ran for the
//! endpoint,
//!
//! - a MAC of the endpoint became shared, because the endpoint reported it for the
//!   first time;
//! - the endpoint got its device or moved to another one, and has a shared MAC; or
//! - a new period of an address started, and the endpoint has a shared MAC.
//!
//! It does so for the evidence of the hour before "now" with a MAC of the endpoint
//! at every address the endpoint reported in that hour, at each site of the customer.
//! An O27 is evidence at every address of its session: it is looked at if the
//! endpoint reported any of them, and is still decided by its own `framed_ip`.
//! [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) keeps in memory what it
//! last ran with; with an empty one, a MAC or a period first seen in that hour counts
//! as new. If a result changes, the bindings of the address are recomputed from that
//! evidence on, and whether the O20s and O37s there switch a binding is decided anew.
//! For an O27, so are those of every address of its session, and the RADIUS accounts. An
//! address where no result changed is not recomputed, and choosing again with the same
//! rows changes nothing. An O31 Reply decided by the endpoint its DUID was linked to is
//! left alone. One decided by an O37 goes by the result of that O37 and not by the MAC in
//! its DUID: where that changes, the Replies of the last hour that rest on it change too.
//!
//! ## Limits
//!
//! - Evidence more than 1 hour older than the report or the table that would decide it
//!   is not corrected.
//! - The names, attributes, services and machine accounts that the earlier device got
//!   by the evidence stay with it when another endpoint is chosen, and so does an
//!   account's first use of it.
//! - If another PC that had the MAC reports the same private address elsewhere at that
//!   time, the evidence is undecided.
//!
//! # DUIDs of endpoints
//!
//! The address of a `DHCPv6` lease is bound to the device that holds the MAC inside the
//! client's DUID. Many clients send a DUID without a MAC, or with that of an adapter they
//! no longer have. If an enrolled endpoint reports the address of such a lease soon after
//! the lease was given, the DUID is its own, and later leases of the DUID are bound to
//! the device of the endpoint. The DUID is no identifier of a device all the same: it
//! is not among those of the device, makes no conflict and is shown nowhere. Two devices
//! that its leases show can become a duplicate candidate, see "Leases of one DUID" below,
//! but are never merged because of it without an operator.
//!
//! A *Reply* here is an O31 Reply for an address, not a prefix, with a positive valid
//! lifetime. It is *without a device by MAC* if its DUID holds no MAC, or if no device
//! held the MAC at the time of the Reply and no endpoint was chosen for it (see "MACs
//! several devices share"). The first device to get a MAC counts for the time before
//! too. A Reply that has a stored endpoint, see below, or whose device neighbor discovery
//! showed always is one, whatever became of the MAC.
//!
//! Two tables hold what this needs:
//!
//! - `dai duid devices`, by (customer, DUID): the endpoint that supports the DUID,
//!   whether the DUID *overlaps*, and the time of last use;
//! - `dai late dhcpv6 replies`, by (customer, IP): a sign that a Reply without a device
//!   by MAC arrived late, or became one late, with when the latest one did.
//!
//! An online restore refuses an older backup lacking the two tables, without a
//! format-version change or migration. They start empty.
//!
//! ## Linking a DUID
//!
//! An endpoint *supports* the DUID of a Reply without a device by MAC if it reported
//! the address at a time `p`, that is if one of its periods in `dai endpoint addresses`
//! contains `p`, for which all of these hold:
//!
//! - `p` is not before the Reply and at most 2 hours after it. A renewal is a Reply
//!   like any other.
//! - No other O31 record of an address at that site and address, such as a Release or
//!   the Reply of another client, is between the Reply and `p`, in the order in which
//!   evidence is applied. One at `p` itself is.
//! - The address counts as the endpoint's own at `p`, by the rules of "Which addresses
//!   count" under "Addresses endpoints report", with one addition: an interface table
//!   taken after `p` that has neither the address nor, for an `IPv6` address, one that
//!   counts in its /64 decides nothing, as the endpoint may have changed networks since,
//!   and the rule without a fresh table applies. There, each endpoint counts for the
//!   device it was on at `p`. If several times qualify, the latest one decides. The site
//!   plays no part: it can be unknown, and the address need not be internal.
//! - `p` is later than the time until which the key of the endpoint last counted as
//!   duplicated.
//!
//! If Replies at different sites would make an endpoint support different DUIDs by the
//! report of one time, that supports none of them. An empty DUID is never supported.
//!
//! [`Store::process_dai_endpoints`] decides this for the endpoints that have a device,
//! by their reports up to 15 minutes before "now", since the evidence of the sensors
//! comes late. Later ones are left to the next call. Reports from before the endpoint
//! had a device count too. A Reply that is applied when the reports of its time may have
//! been handled, 15 minutes or more after it, leaves another sign for its address, and
//! so does an empty one whose MAC a device got and that neighbor discovery decides that
//! late. By the sign, the next call with each endpoint that reported the address looks
//! at all of its reports again.
//! [`DaiEndpointReportTimes`](crate::DaiEndpointReportTimes) keeps in memory which
//! reports were handled and with which sign. So it does not matter for the DUIDs an
//! endpoint supports when it is processed, when a Reply arrives, or whether that record
//! is lost, as long as the periods and the evidence are stored, the interface table
//! says the same of the address, and no device got the MAC in the DUID.
//! For exceptions, see "When the time of processing matters" below.
//!
//! Support is never taken back, also if a Release or the Reply of another client that
//! was before `p` arrives after `p` was handled. A DUID *overlaps* once a second
//! endpoint supported it, also one of the same device, and does so as long as its row
//! exists. The time of last use is the latest time at which an endpoint supported the
//! DUID or a Reply was bound through it. It is written only if it moves by at least a
//! day, while a second endpoint is recorded at once.
//!
//! ## Using the link
//!
//! The link is step 2 of deciding the device of a lease (see "`DHCPv6` leases" above),
//! and only fills in where the MAC gives no device: a Reply that the steps decide and whose
//! MAC a device held goes by the MAC, whatever the row of its DUID says, and so does one of
//! a shared MAC, whether an endpoint was chosen or not.
//!
//! If the DUID of such a Reply without a device by MAC has a row and does not overlap, the
//! Reply belongs to the device the endpoint of the row was on at the time of the Reply. If
//! that was on none, neighbor discovery can decide. Otherwise it is applied like
//! one whose MAC the device holds, and touches the device. A binding it opens has the
//! `EndpointId` as its evidence identifier and is not one of a shared MAC, and so goes
//! with the endpoint in a split and a detachment. It extends an open O31 binding of the
//! device whichever identifier started that, but for one found by neighbor discovery.
//!
//! The endpoint is *stored* with the evidence, and goes before the result for a shared
//! MAC wherever the evidence is used: when the same observation is applied again and in
//! every recomputation, also if the DUID overlaps by then, its row is gone or a device
//! got the MAC. The device is each time the one the endpoint was on at the time of the
//! Reply. The later Replies of the lease take it over, as long as the DUID does not overlap
//! and is linked to no other endpoint, and each counts as a use of the link. A Reply stored
//! without an endpoint never gets one. So the Reply that led to a link is not bound by it
//! afterwards; until the next one, only the reports of the endpoint and neighbor discovery
//! can bind the address.
//!
//! ## Limits of the links
//!
//! - An overlap is noticed only between enrolled endpoints. The leases of a machine
//!   without one that has the same DUID, as after an installation from one image, go to
//!   the linked device.
//! - If the sensors miss the Reply of the next user of an address, or if it arrives more
//!   than 15 minutes late, that user can support the DUID of the one before.
//! - A PC that keeps its DUID over a reinstallation, or uses one DUID in two operating
//!   systems, has two endpoints, so that its DUID overlaps.
//! - Bindings made before an overlap was noticed are not corrected.
//!
//! ## When the time of processing matters
//!
//! Which DUIDs an endpoint supports can depend on when its reports are processed, above
//! all in these cases:
//!
//! - **Another device starts to report the address.** This concerns only an endpoint
//!   without a fresh interface table that tells whether the address is its own. Only the
//!   latest report that qualifies is asked for that. If an endpoint of another device
//!   starts to report the address while the first still does, within the 2 hours and
//!   before another O31 record there, the DUID is linked if the earlier reports were
//!   processed before that, and not if all are first processed after it.
//! - **An interface table is taken between two reports of the address.** This concerns
//!   two reports that both qualify for the same Reply. If the table has neither the
//!   address nor one that counts in its /64, it tells that the address is not the
//!   endpoint's own at the later report, but nothing of the earlier one, to which the
//!   rule without a fresh table applies. If the earlier report is processed first and
//!   counts by that rule, the DUID is linked, and stays so. If both are first processed
//!   together, only the later one is asked, and the DUID is not linked.
//! - **The key is marked as duplicated after the reports.** The mark counts as it is
//!   stored when the reports are processed. The DUID is linked if they were processed
//!   before the mark was stored, and stays so, and is not if they are first processed
//!   after it.
//! - **The devices of endpoints that reported the address at the same time change
//!   later.** This too concerns only an endpoint without a fresh interface table that
//!   tells whether the address is its own. Whether they were on one device then goes by
//!   the rows stored when the reports are processed, and a merge changes those for the
//!   time before too. If the reports were processed before the merge, the DUID is not
//!   linked, and stays so while the record in memory is kept. If they are first
//!   processed after it, or once more with an empty record, it is linked. The same holds
//!   if the other endpoint had no device and its first one is that of this endpoint. A
//!   split does the reverse: the DUID is linked if the reports were processed before it,
//!   and stays so, and is not if they are first processed after it.
//!
//! # Resolving an endpoint
//!
//! A detection made on an enrolled endpoint knows the endpoint id, and its addresses
//! can be private ones of any network. [`Store::dai_resolve_endpoints`] therefore
//! answers which device an endpoint was on, and who was logged on to it, by its id and
//! a time or a closed window. An *asked time* is the time, or any time in the window.
//!
//! **The device** is the one that held the `EndpointId` at the time or at the end of
//! the window, by the stored ownership history, followed to the current device:
//!
//! - a time before the endpoint first got a device gives that first device, also one at
//!   which it still waited for it;
//! - after a merge every time gives the survivor. A split moves past ownership, so past
//!   times give the new device. A detachment does not: times before it give the old one;
//! - once retention took a VDI off its device, times before that give the device as long
//!   as the earlier owner is stored, and later ones none;
//! - a window in which the device changed gives the one at its end and is never
//!   ambiguous.
//!
//! If there is none, the endpoint is **unknown**. It does not exist, is another
//! customer's or has no device, which the answer does not tell apart.
//!
//! **The site** is that of the *endpoint's bindings*, if there are any and all are at
//! one site. The default site is never put in its place. They are the bindings of the
//! answered device in effect at an asked time at which one of these holds:
//!
//! - the binding goes with the endpoint: its evidence identifier is the `EndpointId`, or
//!   the endpoint was chosen for a shared MAC;
//! - its evidence identifier is a MAC the endpoint *has* then, as "MACs several devices
//!   share" defines it. This does not hold if another endpoint was chosen for the MAC or
//!   none could be;
//! - the endpoint reported the address at that site: a row of its reports in `dai host
//!   evidence` covers any of the 60 minutes up to then. So a reinstalled PC has the
//!   binding that its former endpoint id started.
//!
//! **The certainty** is high, whatever the sensors and that of the endpoint's bindings
//! are, unless
//!
//! - the endpoint's key counts as duplicated at "now", or an asked time lies in the last
//!   24 hours before the stored end of that mark; or
//! - an open or acknowledged conflict exists on a hardware identifier the endpoint has
//!   now, or on the machine account its usable os table gives, whichever device holds it.
//!   A VDI has none of the former, and only a Windows endpoint has the latter.
//!
//! ## Who was logged on
//!
//! The accounts of open logon sessions come first in the account lists of both
//! [`Store::dai_resolve`], if its subject is a device, and
//! [`Store::dai_resolve_endpoints`]. For this purpose a session is open from its start,
//! the one in its key, until, itself excluded,
//!
//! - its end, if that is by `Logoff`;
//! - 10 hours after its start, or its estimated end if that is earlier, in every other
//!   case, also without an end. A missed logoff would otherwise name somebody who left
//!   days ago. An estimated end that becomes known later never adds an account.
//!
//! A session *counts* if it is open at an asked time. The sessions are those of the
//! endpoints the device has now. In the answer for an endpoint that is no longer among
//! them, its own are added.
//!
//! - The accounts of sessions are ordered by the start of their latest session that
//!   counts, newest first, then by id. The others follow in the order of their latest
//!   evidence. At most 16 are listed in all.
//! - An account is listed once with all its sources, among the first if it has a
//!   session. It is the current one of the account the session itself names, not that of
//!   its second start.
//! - The others in the answer for an endpoint are those of the RADIUS sessions of the
//!   device. Evidence that only names an address is not used, because the answer rests on
//!   none.
//! - Each account tells whether it is local to an endpoint, and which device that has
//!   now. Local accounts of one name on two endpoints are two. The privilege is the
//!   effective one; whether the account is an administrator of the host is not told.
//!
//! ## Limits
//!
//! - Once the mark of a duplicated key is over, only its last 24 hours still give low
//!   certainty, because its start is not stored.
//! - An endpoint that was detached from a device is no longer among the endpoints of that
//!   device, so its earlier sessions are missing from the answers of
//!   [`Store::dai_resolve`] for the old device.
//!
//! # Which device used an IP when
//!
//! An engine judges a window of a time series split by IP by comparing it with earlier
//! windows of the same IP. When a device gets another IP, its history is lost or is another
//! device's. [`Store::dai_device_occupancies`] therefore tells, for the IPs of one window
//! of a time series generation policy, which device used which IP when. An *occupancy*
//! is a time range in which one device used one IP. All ranges exclude their end.
//!
//! It differs from [`Store::dai_resolve`], which tells who has an IP at a time:
//!
//! - `dai_resolve` leaves the time between bindings open. Here fixed rules divide it, so
//!   that every caller gets the same division.
//! - `dai_resolve` answers for one IP. Here every device that used an asked IP inside the
//!   window comes with all IPs it used in the asked range.
//! - `dai_resolve` answers at one site. Here the site is at each time the one the policy
//!   had then, by its whole site history. What a device used in another site is left out.
//!
//! A *day* is 24 hours, cut at the start of the asked window and at multiples of 24 hours
//! before and after it. An end that falls exactly on a day boundary belongs to the day
//! before it, but never to a day before the start of the binding. The *effective end* of a
//! binding is its end, or its last strong evidence plus its inactivity time if that is
//! earlier or the end is an estimate of retention. The device of a binding is always the
//! current one, followed through aliases.
//!
//! ## The rules of occupancies
//!
//! They divide the time of one IP among devices, so that it has at most one at a time.
//!
//! 1. **Shared IP.** An IP that is declared shared now has no occupancy in that site. Time
//!    in which it was declared shared earlier has none either, and is taken out of the
//!    result of rules 2 to 7.
//! 2. **Fixed IP.** If an operator fixed the IP to a device, the time of a binding, from
//!    its start to its effective end, is that of its device, and all other time is that
//!    of the fixed device. Rules 3 to 8 do not divide it.
//! 3. **Certain time** of a binding runs from its start, never past its effective end or
//!    the start of the next binding, to its effective end if that is an *observed* end,
//!    which is one stored and not an estimate, and no next binding starts at or before
//!    it. Otherwise it runs to the later of its lease end and its last strong evidence.
//! 4. **The next binding is of another device.** If it starts on the day on which the
//!    certain time ended, it gets all the time between. Otherwise the rest of that day is
//!    the earlier device's, and the days after it are the next one's. Exception: if the
//!    lease end ended the certain time, the next binding starts on that same day, and the
//!    midpoint of the last strong evidence and the lease end is before that day, the next
//!    device gets the whole day, from its start.
//! 5. **The next binding is of the same device.** The time between is that device's.
//! 6. **No earlier binding.** All time before the first binding is that of its device.
//! 7. **No later binding.** The time up to the end of the day of the effective end is that
//!    of the device. After it there is no occupancy.
//! 8. **Only one inherited past.** The time rules 4 and 6 gave a binding before its start
//!    is *inherited*. If the device had given up another IP of the same family, the time
//!    it occupied that IP is taken out of the inherited time, but for the day the binding
//!    starts on, and has no occupancy. It had given up the other IP if the last of its
//!    bindings there that started before this one started on another day and its certain
//!    time ended before this one starts. The bindings of a device are handled in the order
//!    of their starts, and of the other IP only the time counts that bindings started
//!    earlier still have after this rule.
//!
//! Bindings that start after the window count too: as next bindings, in rule 6 and in rule
//! 8. A window can be asked about long after it ended.
//!
//! If the policy's site changed, an IP still has one time line. For each period of a site,
//! the bindings, shared times and fixed IP of that site are cut to the period, and the
//! rules are applied to the joined line, so that time is filled across the change too. An
//! end that the cut moved is not observed, and a lease end that it moved did not end the
//! certain time. Each piece that rule 2 gives in a period in which the IP is fixed counts
//! as a binding that is certain for its whole length, for the periods next to it and in
//! rule 8. A site that has been removed since is used like any other.
//!
//! ## The answer about occupancies
//!
//! - **`enabled`** is whether device identification is on. If not, there is no device.
//! - **`settled`** is false if, for a site the policy had at any time in the window, the
//!   last nanosecond of the window is after the compared time of the site
//!   ([`DaiGapCause::AfterComparedTime`](crate::DaiGapCause::AfterComparedTime)). A part
//!   skipped by the catch-up limit does not make it false.
//! - **`devices`** has an entry for exactly each device with an occupancy of an asked IP
//!   inside the window, in the order of their ids. `ipv6_since` is the start of its
//!   earliest stored `IPv6` binding in any site. `fixed_ipv6` are the `IPv6` addresses
//!   fixed to it in the policy's site at the end of the window.
//! - **`occupancies`** are all of the device in the asked range, ordered by IP and then
//!   start. Of more than 1,000 those with the latest ends are kept, and `truncated` is
//!   true. Adjoining time of a device on an IP is one occupancy, split only where one of
//!   the next two changes.
//! - **`bound`** is, inside the window, whether the subject [`Store::dai_resolve`] gives
//!   for the IP and time is the device, asked in the policy's site at the end of the
//!   window. An evidence gap does not matter if its subject is the device, nor do
//!   observations left out. Outside the window it is false.
//! - **`shared_adapter`** is that of the binding that gave the time; see "MACs several
//!   devices share". The time between two bindings goes with the binding whose device gets
//!   it, by rule 5 with the earlier one. The time of a fixed device without a binding has
//!   it false.
//! - **`mixed`** are the starts of the days that overlap the occupancy and in which another
//!   device also has the IP. That device counts even without an entry, and its time counts
//!   in the whole day, also where the asked range begins or ends within it.
//!
//! # Unregistered ranges
//!
//! Per sensor and per UTC date, an agent also sends counts of two evidences,
//! each as a *range day* of its own collected under a lease, and reports the late
//! records that mark a stored day for recollection:
//!
//! - **`Sensor`:** the private and CGNAT addresses the sensor saw outside the
//!   customer's registered networks, in blocks of an `IPv4` /24 or `IPv6` /64, with
//!   the DHCP subnets it saw.
//! - **`RouterAdvertisement`:** the `IPv6` prefixes of 48 to 64 bits that routers
//!   advertised on the links the sensor sees, public ones included, with the number
//!   of routers.
//!
//! The store folds the counts into candidate unregistered ranges, which an operator
//! registers or ignores. These methods, from
//! [`Store::begin_dai_range_day`] to [`Store::dai_ignored_ranges`], apply to
//! customers with device identification off as well.
//!
//! Endpoints show ranges that no sensor covers. The addresses they report that are
//! in no registered network are counted per UTC date in `dai host ranges`: the
//! clients of the tickets of domain controllers (`DcLog`), the remote addresses of
//! logons (`Logon`) and the addresses in the interface tables of servers
//! (`HostState`). [`Store::dai_range_candidates`] says which ones, on which date and
//! in which range. They are counted when they arrive, and what was counted before a
//! change of the registered networks or of the network-to-site table stays as it is.
//!
//! - **Threshold.** A range is a candidate if one evidence by itself, `Sensor`,
//!   `RouterAdvertisement` or one of these three, has it on at least 3 of the last 14
//!   complete dates.
//! - **Public ranges.** A range outside the private and CGNAT prefixes can be one by
//!   `RouterAdvertisement`, `DcLog` or `HostState`, never by the addresses sensors saw
//!   or by logons.
//! - **Widening.** A DHCP subnet widens the blocks of `Sensor` within it. An
//!   advertised prefix is a range as it is, and widens nothing.
//! - **Routers.** [`DaiRangeCandidate::router_count`](crate::DaiRangeCandidate::router_count)
//!   is the largest number of routers one sensor saw advertise the range on one date.
//!   They are not among the addresses seen.
//! - **Sites.** A range day counts at the sites of its sensor. An endpoint has no
//!   site, so that of an address is the one site in use, else that of the
//!   network-to-site table, else unknown, which
//!   [`DaiRangeCandidate::site_unknown`](crate::DaiRangeCandidate::site_unknown)
//!   tells. After an operator completes the table it can stay true until the earlier
//!   dates have left the window.
//! - **While device identification is off,** only the counts of the sensors, those of
//!   router advertisements included, are used.
//!
//! An online restore refuses an older backup lacking the table, without a
//! format-version change or migration.
//!
//! Every method here that writes observations, cursors or devices is one
//! optimistic transaction, retried from the start on a commit conflict,
//! except [`Store::apply_dai_retention_step`] and [`Store::delete_dai_customer`],
//! which commit in several. "Now" is passed in by the caller.
//!
//! Retention is a *run* of many steps, a [`DaiRetentionRun`], each step one call
//! of [`Store::apply_dai_retention_step`]. A caller that shares the store under a
//! lock releases it between two steps: only then do other callers get their turn.
//! The method describes what may happen there.
//!
//! # Devices
//!
//! [`Store::apply_dai_slot`] turns a sensor's pending observations into
//! *devices*, each identified by a random UUID v4 and holding strong
//! identifiers (a MAC, an operator asset id, a machine account, and those of
//! an endpoint, see above), into *bindings*, a device holding an IP address
//! at a site from a start to an end, and into device attributes. A (site, IP)
//! with no binding at a time is an *IP device*: a placeholder, never a row.
//! O1 means `DhcpLease`, O3 `DhcpServer`, O4 `Kerberos`, O5 `Ntlm`, O7
//! `Service`, O8 `SoftwareString` and O22 `DnsName`.
//!
//! An operator changes them with [`Store::import_dai_devices`],
//! [`Store::merge_dai_devices`], [`Store::split_dai_device`],
//! [`Store::set_dai_device_states`], [`Store::remove_dai_service`],
//! [`Store::set_dai_device_classification`],
//! [`Store::set_dai_device_context`] and
//! [`Store::edit_dai_device_contexts`]. Each is scoped to one customer,
//! accepts an old device id (one a merge made an alias) wherever it takes one
//! and acts on the current device, and is one optimistic transaction per unit
//! (a whole call, or one import row), retried from the start on a commit
//! conflict, so one racing slot application, retention or another operation
//! is never refused for that and never loses the other's change. A device's
//! version and change history follow its row: only a change to an identifier,
//! a name, the operator asset id, a value of the operator context, the
//! origin, the verdict, the activity, the operator's classification or a
//! value of the device's classification, or a merge or a split, increments
//! the version and writes one change entry, and only when a value actually
//! changes. Their refusals are a [`DaiDeviceError`](crate::DaiDeviceError)
//! inside the error. [`Store::dai_device_changes`] pages through that
//! history, the entries of the devices merged into the device included.
//!
//! # The operator context
//!
//! What a device is to the organization is up to its operators, and no
//! observation changes it. The *operator context* of a device is four
//! values:
//!
//! - **tags**: a set of up to [`DAI_DEVICE_MAX_TAGS`](crate::DAI_DEVICE_MAX_TAGS)
//!   texts of up to [`DAI_TAG_MAX_CHARS`](crate::DAI_TAG_MAX_CHARS)
//!   characters. Tags that differ only in case are one tag, which keeps the
//!   spelling it was set in. Wherever tags are compared, this is by Unicode
//!   case folding: `Σ` and `ς` are the same, and so are `ß` and `SS`;
//! - **owner**: the person in charge, of up to
//!   [`DAI_OWNER_MAX_CHARS`](crate::DAI_OWNER_MAX_CHARS) characters, or none;
//! - **criticality**: a [`DaiCriticality`](crate::DaiCriticality), or not
//!   set, which is stored as such and which only the filter of
//!   [`Store::dai_devices`] treats as normal;
//! - **memo**: any text, or none.
//!
//! Characters are Unicode characters. Whitespace around a tag and an owner
//! is removed before anything else; a tag that is then empty is ignored, and
//! such an owner is none.
//!
//! [`Store::set_dai_device_context`] edits all four on one device and
//! [`Store::edit_dai_device_contexts`] the first three on many. An import
//! row leaves each value it does not have, the memo included, as it is, and
//! clears one it has empty. A merge asks, by refusing, for a choice where
//! the devices have different owners, criticalities or memos, or too many
//! tags together, so that none is lost silently; the entry of each absorbed
//! device records the context it had. A split leaves the context on the
//! device split. [`Store::dai_device_tags`] lists the tags in use.
//!
//! In the change history the paths are `tags`, `owner`, `criticality` and
//! `memo`, each with the whole value before and after as JSON: the tags as
//! an array, the criticality as `critical`, `normal` or `low`, and `null`
//! for none. The texts may name people: no error and no log line holds a
//! tag, an owner or a memo.
//!
//! # Identifier conflicts
//!
//! When an observation shows a device claiming a machine account another
//! device holds, the account stays where it is and the two devices are
//! recorded as a *conflict*, one per account. The reports of endpoints that
//! are not one machine but share a hardware identifier make a conflict over
//! that (see "Endpoints" above), which follows the same rules. It names the
//! devices the endpoints are on, which can be a single one.
//!
//! A conflict has a random id, a *version*, raised by each change of its
//! devices or its state and only then, its first and last times, and a *state*
//! ([`DaiConflictState`](crate::DaiConflictState)):
//!
//! - *open*: nobody has looked at it;
//! - *acknowledged*: an operator considers it a real conflict;
//! - *dismissed*: an operator considers its cause normal.
//!
//! An open or acknowledged conflict makes the certainty of the holder's
//! [`Store::dai_resolve`] answers low; a dismissed one has no influence.
//!
//! [`Store::apply_dai_slot`] creates a conflict as open. A further device
//! that claims the account joins it and opens it again, whatever its state
//! was. Both write a `ConflictOpened` change to the feed. The devices it has
//! already, clashing again, only widen its times.
//!
//! [`Store::dai_conflicts`] lists the conflicts, and
//! [`Store::set_dai_conflict_state`] sets the state of one, given the version
//! the caller read, so that a device that joined meanwhile is not dismissed
//! unseen. [`Store::process_dai_endpoints`] likewise creates, joins and widens
//! a conflict over a hardware identifier. While that is open or acknowledged,
//! it puts no endpoint on a device by the identifier.
//!
//! Other operator operations change conflicts too:
//!
//! - a merge makes a conflict name the survivor instead of the absorbed
//!   devices, and deletes it if that leaves one device, unless it named only
//!   one before;
//! - a split deletes the conflicts over the machine accounts and hardware
//!   identifiers it moves;
//! - [`Store::set_dai_device_machine_account`] and
//!   [`Store::remove_dai_device_machine_account`] delete those over every
//!   account the device held and over the account set;
//! - an import with a machine account deletes only those over the accounts
//!   whose holder it changes.
//!
//! None of these writes to the change feed, and a refused one deletes
//! nothing. A later clash over the account of a deleted conflict creates a
//! new one with a new id. Retention deletes a conflict in any state the
//! customer's history period after its last time.
//!
//! ## Conflicts stored in the earlier form
//!
//! Releases from 0.69.0 on stored conflicts without an id and a state. Those
//! rows are not converted, and reading one is an error. While one is left:
//!
//! - for its customer, [`Store::merge_dai_devices`], [`Store::dai_conflicts`],
//!   [`Store::set_dai_conflict_state`] and [`Store::dai_devices`] with the
//!   filter `open_conflict` fail, and so do [`Store::apply_dai_slot`] when an
//!   observation it applies clashes over the account of the row and
//!   [`Store::dai_resolve`] when the holder of that account is an answer;
//! - a run of retention fails whichever customer the row is of: the step of
//!   [`Store::apply_dai_retention_step`] that comes to the conflicts returns the
//!   error each time, and nothing that follows them is done for any customer.
//!
//! Deleting the earlier rows of the `dai conflicts` table once, when updating,
//! resolves this. Devices that clash again afterwards create a new conflict.
//!
//! # The history period
//!
//! The history of a customer's devices and accounts is kept for its *history
//! period*, [`DaiSettings::history_retention_days`]: 90 to 365 days, 180 by
//! default. It is one period for all of the customer's tables, because their
//! rows refer to each other. [`Store::apply_dai_retention_step`] lists what a
//! run deletes by it, and which rows have periods of their own instead.
//!
//! - A row follows the customer in its key. A customer without stored settings
//!   has 180 days, and turning device identification off changes nothing.
//! - Observation summaries are kept by sensor, and follow the sensor's current
//!   customer. Those of a sensor without one, or whose name two customers have,
//!   are kept for 180 days. A catch-up gap and a slot with observations left out
//!   follow the customer they belong to, also if the sensor is another customer's now.
//! - A [`DaiRetentionRun`] reads the periods once, in its first step, and keeps
//!   them for all others; a save during the run, also between two steps, counts
//!   from the next run. Only if a backup is restored during the run does it start
//!   again and read the periods of the restored store. A save itself deletes
//!   nothing: a shorter period deletes the rows beyond it in the next run,
//!   which cannot be undone, and a longer one keeps what is still stored for
//!   longer.
//!
//! Settings stored before the period, or the host kinds, were among them are
//! not converted, and reading them is an error. While a customer has such a
//! row, whatever reads its settings fails, and so does the first step of
//! [`Store::apply_dai_retention_step`], for every customer. Deleting those rows
//! of the `dai customer settings` table once, when updating, and saving the
//! settings again resolves this.
//!
//! # The change feed
//!
//! [`Store::dai_change_feed`] lists what changed across a customer, in the
//! order it was written, where a device's change history is per device and
//! timed by observation. Each change has a *sequence number*, the larger of
//! the customer's last number plus 1 and "now" in microseconds, assigned in
//! the transaction that makes the change. A reader that saw number *n*
//! therefore never finds a smaller one appear later, and a store restored
//! from a backup continues above the numbers it gave before.
//!
//! The changes of [`DaiFeedChange`](crate::DaiFeedChange) are of thirteen kinds. Nine are
//! written by [`Store::apply_dai_slot`]: a new device, a change of a device's
//! type, OS family or roles, a new service, a new version of SSH server
//! software, the first use of a device by an account, one kind for
//! privileged accounts and one for the others, which
//! [`Store::apply_dai_host_observations`] writes too, and `ConflictOpened`, a
//! conflict created or joined by another device.
//! [`Store::process_dai_endpoints`] writes `ConflictOpened` and the changes of
//! the type, the OS family and the roles too. One, `ObservationsLeftOut`, is written
//! by [`Store::store_dai_observations`]; see "Observations left out". Two,
//! `CoverageLow` and `CoverageRecovered`, are written by
//! [`Store::evaluate_dai_coverage`], and
//! the last one, `CheckMatched`, by [`Store::evaluate_dai_checks`]. The
//! functions say when. A change of the last kind is about a device, or, as
//! `AccountCheckMatched`, about an account: a member that was added to a privileged
//! group. The latter names no device, holds the SID of the group and no other, and
//! says so if the account of the member is not known. A change made by an operator, an import, a merge, a
//! split, retention, the recompute after a pack change or that of expired
//! self-reports is not in the feed, although a check a device matches because of
//! one is. Nothing is in it of the customer's first 7 days after device
//! identification was last turned on, except `ConflictOpened` and
//! `ObservationsLeftOut`, which are written then too. The feed starts
//! empty and is not filled from the change histories. It keeps a change for
//! the customer's history period after it was recorded, and the last number
//! for as long as the customer exists. Only the first use of a device by a logon
//! session can be corrected before: see "Two sessions of one logon" above.
//!
//! A device whose classification an endpoint starts or ceases to report did not
//! change. So, whatever caused the computation, a change of the type or the OS
//! family is not in the feed if exactly one of the values before and after has
//! the origin `SelfReport`. The roles are judged one by one: a role is left out
//! if the self-report adds it and no self-report was used before, or if the
//! self-report gave it and none is used after. A server that becomes a domain
//! controller is reported, and an endpoint installed on an existing domain
//! controller is not. The change history of the device has all of these changes.
//! A change a stored table causes has as its observed time when the later one of
//! the os and hardware tables used was confirmed.
//!
//! A port that an endpoint newly opened can be in the feed as a new service and be
//! reported by a detection of the endpoint as well. So
//! [`Store::put_endpoint_detection_event`] records each stored `HostStateChange` that
//! adds a listening port, and each read of the feed says of a new service whether it is
//! *covered by a detection*: one of the same protocol and port is at most 24 hours
//! before or after the time it was observed, for an endpoint that was on the device
//! then or is on it now. This is decided at the read and not stored, because the
//! detection often comes later: endpoints send their ports only once an hour. Which
//! endpoints were on the device is what their ownership histories say at the read, so
//! the detections of an endpoint an operator splits off go with it, while a detached
//! one leaves those of before. The addresses of the detection and the service are not
//! compared. Detections are recorded only while device identification is on, and kept
//! for the customer's history period.
//!
//! The first use of a device by an account is known from a table of its own,
//! `dai account devices`, which holds the first and last time each account
//! used each device, by the logons sensors and endpoints report. It starts empty
//! too and is not filled from the logons and RADIUS sessions stored before, so
//! the next use of a device an account already used is reported once.
//!
//! # Checks
//!
//! Six fixed *checks* tell an operator which devices need attention, and who was
//! added to a privileged group. A customer turns each on or off and sets its thresholds with
//! [`Store::set_dai_check_settings`]:
//!
//! | [`DaiDeviceCheck`](crate::DaiDeviceCheck) | Matches when | Thresholds (default) | Default |
//! | --- | --- | --- | --- |
//! | `EolOs` | the end-of-support date of the device's OS is today (UTC) or earlier | grade floor (medium) | on |
//! | `EndpointMissing` | the network sees the device, but no endpoint was seen on it for N days | N (7; 1 to 30), grade floor (medium) | off |
//! | `CriticalWithoutOwner` | the device's criticality is `critical` and it has no owner | none | on |
//! | `MobileInServerRange` | the device's type is `mobile` and one of its current IPs is in a chosen range of the same site | up to 100 ranges (none), grade floor (medium) | off |
//! | `PrivilegedGroupAdded` | a member was added to a privileged group within the last N days | N (7; 1 to 30) | on |
//! | `DeviceSilent` | the device's criticality is `critical` and it was not heard while the sensors that heard it watched for N hours | N (24; 1 to 720), include servers (no), grade floor of those (medium) | on |
//!
//! All but `PrivilegedGroupAdded`, which is described further below, are matched by
//! devices. Only devices that are active and not ignored are judged; any other
//! matches nothing. A value of the classification below the grade floor, or
//! in conflict, counts as absent; one an operator set has no grade and always
//! counts. A device a check cannot judge does not match, and is counted by
//! [`DaiNotJudgedReason`](crate::DaiNotJudgedReason).
//!
//! `EolOs` looks up the stored OS name and version in the end-of-support
//! rows of the applied pack, a row of the version before one of the name
//! alone ([`ClassificationTables::os_eol`](crate::ClassificationTables::os_eol)).
//! A device with neither an OS family nor an OS name is counted as
//! `OsUnknown`, and one no row is found for as `VersionUnknown`. So that a
//! device that was upgraded, or runs an app sending an old user agent, does
//! not match, the value the row was found by must also be backed by what was
//! observed, unless an operator set it on the device or on a fingerprint or an
//! endpoint reported it:
//!
//! - For a new match, or one by another row than before, software, an
//!   attribute or a DHCP fingerprint last seen within 30 days must give the
//!   value. If only user agents of those 30 days give the OS name, none of
//!   that time may be one of Windows 10. Otherwise the device is counted as
//!   `VersionUnknown`.
//! - A match by the same OS name and version stays however old the evidence
//!   is, unless only user agents, of any age, give the name and one of the
//!   last 30 days is of Windows 10.
//! - A value of the origin `SelfReport` needs no such evidence, recent user
//!   agents included. For a new match, or one by another row, the os table it
//!   came from must still be usable; otherwise the device is counted as
//!   `VersionUnknown` until it is computed again. A match by the same OS name and
//!   version stays until then.
//!
//! `EndpointMissing` judges Windows, Linux and macOS devices of no known
//! type, workstations and servers, that were created at least N days ago and
//! seen within the last N days. An endpoint is tied to its device by identifiers, so
//! for each device the first of these steps that applies decides:
//!
//! 1. An endpoint of the device sent its latest status report within the last N days:
//!    the device has an endpoint.
//! 2. The device is in a pair that waits to be merged, or in an open duplicate
//!    candidate with the evidence `SameEndpoint`: it is counted as
//!    `EndpointUndecided`.
//! 3. An endpoint without a device reported one of the device's addresses at the same
//!    time: the device has an endpoint if at least one such address was active at no
//!    more than one site in the last 30 days, and is counted as `SiteAmbiguous`
//!    otherwise. Such an endpoint may only lack the interface table that would link
//!    it.
//! 4. An endpoint of another device did, and the site of its report is undecided: the
//!    device is counted as `SiteAmbiguous`.
//! 5. Otherwise the device matches.
//!
//! *At the same time* compares the addresses the device held in those N days, those
//! fixed to it included, with the periods in which endpoints reported them, with a
//! margin of 5 minutes, whatever evidence started a binding. Which device an endpoint
//! has is what holds at the evaluation. **An endpoint's report has no site** of its
//! own. That of a report in the fourth step is *decided* if the customer has one site
//! in use, if a stored report of the endpoint for the address, at whatever site,
//! overlaps the time the two share, with the same margin, or if the network-to-site table
//! gives a site for the address and the endpoint now, so completing the table decides past
//! reports too. A PC at home with the private address of an office device then no longer
//! hides that device.
//!
//! One limit is left: an endpoint whose interface table never arrived has no device.
//! If it reported the private address of a device elsewhere, such as at home, and the
//! address was active at no more than one of the customer's sites, the third step takes
//! it for the endpoint of the device, and the check misses the device.
//!
//! `PrivilegedGroupAdded` is matched by the current members of the privileged groups
//! (see "Privileged groups") whose time of addition is at most N days ago. One that the
//! first complete group table of a domain brought in has no such time and never
//! matches; one that an event or a partial table brought in matches, also before
//! there is a complete one. A member that is itself a group matches too, and the
//! privilege an operator set makes no difference. A member of two groups has two
//! matches, which begin, end and are reported apart, and counts once. If it is removed
//! and added again, the match starts anew and is reported again. The matches name no
//! device: no read of a device gives this check, no device filter selects by it, and
//! [`Store::dai_check_matches`] is empty for it.
//! [`Store::dai_account_check_matches`] lists them.
//!
//! ## Silent devices
//!
//! `DeviceSilent` finds the devices that were heard before and fell silent. The hard
//! part is telling such a device from a sensor that wasn't looking: if a sensor stops,
//! moves to another customer or comes back after an outage, all devices behind it look
//! silent at once. So the check counts only the time in which the sensors watched.
//!
//! **Which devices:** those whose criticality is `critical`. With `include_servers`, also
//! those whose type is `server` at or above the grade floor, or set by an operator.
//!
//! **When a sensor last heard an address** is kept in `dai ip sent`, for each site and
//! sensor. Only what the address sent itself counts: an `IpActivity` (O34) with the side
//! `Client`, a connection it opened, and a `Service` (O7), which an agent only reports
//! when the server answered. [`Store::store_dai_observations`] writes it as a send
//! finishes. The address activity would not do: it also moves when somebody else tries to
//! reach the address, so a server that is down but still asked for would look alive.
//!
//! **When a device was last heard** is the latest such time over the addresses of its
//! bindings and those an operator fixed for it, at any sensor:
//!
//! - A time before the start of a binding does not count for it.
//! - A time after the end of a binding counts as it is, unless since that end another
//!   device has had the address, by a binding or as a fixed address, or the device itself
//!   got a binding of another address of the same IP version. Then it counts as the end. A
//!   binding also ends when its evidence is no longer renewed, while the device goes on
//!   sending, so the end alone does not tell that the device is gone. One address at two
//!   sites is two addresses.
//! - A fixed address counts for the whole time. Until when an address was fixed for a
//!   device that an import took it from is kept in `dai fixed ip ends`, as long as the
//!   history period, so another device has had it also after that.
//!
//! **How long a sensor has watched** since a time is the time from then to its *watched
//! end*, the earliest of its last record time and its cursors of O34 and O7, without the
//! parts in which something is missing. Those are the customer's catch-up gaps of the two
//! kinds, its slots of them with a `left_out` above 0 (see "Observations left out") and
//! the *record gaps* of the sensor in `dai record gaps`: each time by which its last
//! record time moved forward at once if that is more than an hour, and the time that
//! turning device identification on passed over. A time that several of them cover counts
//! once. A sensor without a last record time or one of the two cursors has watched for no
//! time.
//!
//! For each device the first of these steps that applies decides:
//!
//! 1. An endpoint of the device sent its latest status report within the last N hours:
//!    the device does not match.
//! 2. No sensor has heard the device: it is counted as `NeverHeard`.
//! 3. An endpoint of the device sent a status report more than N hours after the device
//!    was last heard. It was alive then and no sensor heard it, so their silence tells
//!    nothing: it is counted as `SensorDataMissing`.
//! 4. The device matches if each sensor that heard it, at most 30 days before it was last
//!    heard at all,
//!    - belongs to the customer now and has without a break since it heard the device,
//!    - has not left the site it heard the device at since, neither itself nor with one of
//!      its channels. A channel that is listed for another site for the first time leaves
//!      the sensor's own site by that. If the sensor heard the device at several sites,
//!      this goes for each;
//!    - has watched for N hours or more since the device was last heard at any sensor.
//! 5. Otherwise the device does not match if it was last heard less than N hours ago, and
//!    is counted as `SensorDataMissing` if it was longer ago.
//!
//! The reason of a match is when the device was last heard. If that moves although the
//! device matches still, as after a backlog, the match gets the new time and keeps its
//! first one. **A device that matches and can't be judged any more keeps its match**, and
//! counts as one, as long as it was not heard after the time of the match. Otherwise the
//! loss of a sensor would end the match, and report the device a second time later.
//!
//! What the check can't tell:
//!
//! - It reports a device that keeps one connection open for longer than N hours and does
//!   nothing else: a connection is only recorded when it ends.
//! - A device that sends nothing but ARP or neighbor discovery counts as silent.
//! - A device known only by its address is no device and can't be watched. An operator can
//!   import it with a fixed address.
//! - A device whose address is bound at a site without a sensor, as a lease through a
//!   relay can be, is counted as `NeverHeard`.
//! - A device that falls silent within 30 days after a sensor that heard it stopped for
//!   good, moved to another customer or left the site is not reported, but counted as
//!   `SensorDataMissing`. A sensor that is replaced by one of another name counts as
//!   stopped.
//! - Nor is a device whose endpoint still reported more than N hours after a sensor last
//!   heard it.
//! - If nothing but the device sends anything behind the sensor, the last record time
//!   stops with the device, and it can't be told from a sensor that stopped.
//! - If only the agent stood still, that time does not count as watched either, although
//!   the records were there. This delays a match and never causes one.
//! - If observations are left out of nearly every slot, the watched time hardly grows.
//! - If a record of a sensor has a time ahead of now, by a wrong clock, nothing up to that
//!   time counts as watched.
//! - If a host without a binding takes over the last address of the device, the device
//!   counts as heard.
//! - If one input port of a sensor goes dark and the others don't, the devices behind it
//!   look silent, since the last record time is that of the whole sensor.
//! - After an outage the watched time starts to count again where it stopped. So a device
//!   that fell silent with the sensor is reported only after N hours of watching.
//! - A match ends when the device turns to "not seen" after 90 days, as for every check.
//!
//! ## Sources and evaluation
//!
//! `EolOs` has no *source* while no pack with end-of-support rows is
//! applied, `EndpointMissing` while no endpoint of the customer reported
//! an address in the last 30 days, and `PrivilegedGroupAdded` while no confirmed domain
//! controller has a usable group table or a `DcLog` observation last seen in the last
//! 30 days, and so while `HostState` is off. A check without a source cannot be turned
//! on; one that is on stays on and matches nothing.
//!
//! [`Store::evaluate_dai_checks`] judges the devices and the members of one customer and
//! appends each new match to its change feed. The store starts no thread and
//! no timer: the caller decides when to evaluate, for instance hourly for
//! each of [`Store::dai_identification_customers`]. Everything read is as of
//! the last evaluation. [`Store::dai_checks`] gives the settings and the
//! counts, [`Store::dai_check_matches`] the devices of a check, and
//! [`Store::dai_devices`], [`Store::dai_devices_by_id`],
//! [`Store::dai_device`] and [`Store::dai_resolve`] the checks of a device. A
//! check that is off is in none of them.
//!
//! Check settings that releases up to 0.108.0 saved lack those of `DeviceSilent`. They are
//! not converted, and reading them is an error: while a customer has such a row, whatever
//! reads its check settings fails, as [`Store::dai_checks`],
//! [`Store::set_dai_check_settings`], [`Store::evaluate_dai_checks`] and the reads that
//! show the checks of a device do. Deleting those rows of the `dai check settings` table
//! once, when updating, and saving the settings again resolves this. A customer that never
//! saved any has no such row. An online restore refuses an older backup, which lacks the
//! three tables of `DeviceSilent`.
//!
//! # Coverage
//!
//! The *coverage* of a site is the share of its active IP addresses that
//! resolve to a device. It shows how much of a network neither DHCP,
//! `DHCPv6`, ARP, neighbor discovery nor RADIUS evidence nor the reports of
//! endpoints reach, where addresses stay plain IPs.
//!
//! The active IPs of a site at a time are those last seen within the 24
//! hours up to it. Each is in exactly one group, by the first line that
//! applies:
//!
//! - *shared*: declared as a shared IP now;
//! - *resolved* by DHCP, `DHCPv6`, ARP, neighbor discovery, RADIUS or a report of an
//!   endpoint: with a device binding in effect at its last seen time, by the kind of evidence that
//!   opened the binding;
//! - *resolved* by a fixed IP: fixed to a device by an operator now;
//! - *account only*: with an account binding in effect at its last seen time,
//!   such as an address of a VPN pool;
//! - *unresolved*: any other.
//!
//! Shared and account-only IPs are not expected to resolve to a device, so
//! they are left out of the coverage, but still counted. So are the `IPv6`
//! addresses of networks where no evidence is visible, as told below. The *base* is the
//! resolved and unresolved IPs, and the coverage is the resolved divided by
//! the base, a whole percent rounded down; with a base of 0 there is none.
//!
//! ## Networks where no evidence is visible
//!
//! Sensors see neither the `DHCPv6` leases nor the neighbor discovery of a network
//! behind a router. Its `IPv6` addresses stay unresolved, and there can be hundreds,
//! as hosts change them often. An operator can do nothing about it at the addresses,
//! so they do not count in the coverage.
//!
//! Whether evidence is visible is decided per site and `IPv6` /64, from the active
//! IPs of the network, by their groups above:
//!
//! - its *active count* are those that are not shared, not account only, not resolved
//!   by a report of an endpoint and not resolved only by a fixed IP. Reports and fixed
//!   IPs say nothing of what sensors see;
//! - its *bound count* are those of them resolved by `DHCPv6` or by neighbor
//!   discovery. As for the groups, the binding in effect at the last seen time of the
//!   IP decides, also if it has ended since or another one has followed it.
//!
//! | [`DaiIpv6Visibility`](crate::DaiIpv6Visibility) | condition |
//! | --- | --- |
//! | `Visible` | the bound count is at least 1 and at least half of the active count |
//! | `Partial` | the bound count is at least 1 and less than half of the active count |
//! | `None` | the bound count is 0, also if the active count is 0 |
//!
//! Only the `IPv6` addresses of `Visible` networks are resolved or unresolved. Those
//! of any other count as `ipv6_not_visible` instead, also those that a report or a
//! fixed IP resolves, and so are in neither the resolved IPs nor the base. Shared and
//! account-only IPs stay in their own groups in every network, so each active IP is
//! in exactly one field of [`DaiCoverageCounts`](crate::DaiCoverageCounts). `IPv4`
//! addresses count as ever. The visibility changes only what the coverage counts, not
//! what an address resolves to. It is computed when it is needed, and not stored.
//!
//! [`Store::dai_ipv6_networks`] lists the networks of a site that are not `Visible`.
//! [`Store::dai_ip_only_networks`] gives the visibility of each network with addresses
//! without a device, and [`Store::dai_sensor_kind_receipts`] tells when each sensor
//! last delivered `DHCPv6` leases or neighbor discovery. When a missing receipt is a
//! problem is for the caller to decide.
//!
//! ## Evaluations and reads
//!
//! A caller runs [`Store::evaluate_dai_coverage`] about once an hour. It
//! keeps the counts of each site per UTC date, for 30 dates, and writes to
//! the change feed when the coverage of a site falls below the customer's
//! threshold, [`DaiSettings::coverage_alert_percent`], and when it recovers.
//! Counts stored by release 0.106.0 or earlier are not converted, and are read
//! with no `IPv6` address in a network that is not visible, those of release 0.104.0
//! or earlier with none resolved by neighbor discovery either, and those of release
//! 0.99.1 or earlier with none resolved by a report either.
//! [`Store::dai_coverage`] reads the counts now, the stored dates and the
//! alerts, and [`Store::dai_coverage_subnets`] the subnets of a site, without the
//! `IPv6` ones that are not `Visible`. Dates
//! before the first evaluation are not filled in. Backups and online restores
//! preserve the stored counts and alerts; an online restore refuses an older
//! backup lacking their tables, without a format-version change or migration.
//!
//! # Duplicate candidates
//!
//! A device that changes its network card, or uses a wired and a wireless
//! one, becomes two devices. A *duplicate candidate* is a stored pair of
//! devices that may be such a device. An operator merges the two, or dismisses
//! the pair. Only an endpoint on one of them can tell that they are one machine
//! for sure; see "Endpoints and MACs" above for when they are merged without an
//! operator, and when the endpoint only makes them a candidate, which
//! [`Store::process_dai_endpoints`] stores.
//!
//! A caller runs [`Store::find_dai_duplicate_candidates`], which has the rules
//! of a candidate, about once a day for each of
//! [`Store::dai_identification_customers`]; the store starts no thread and no
//! timer. A run raises new pairs and deletes the open ones that no longer are
//! candidates, leaving at most 1,000 open ones per customer.
//! [`Store::dai_duplicate_candidates`] lists the pairs with what the two
//! devices share and how they differ as of the read.
//!
//! [`Store::dismiss_dai_duplicate_candidate`] dismisses a pair, which no run
//! raises again until [`Store::apply_dai_retention_step`] deletes it, more than
//! 365 days after its dismissal. Open pairs do not expire by age. A merge
//! moves the pairs of the devices it absorbs to the survivor and loses no
//! dismissal but that of the devices it makes one. A split makes no candidate
//! and changes none.
//!
//! The pairs change no device: none of this is in the change feed or a change
//! history or increments a version. Customer deletion removes them, and
//! backups and online restores preserve them; an online restore refuses an
//! older backup lacking their column family.
//!
//! ## Leases of one DUID
//!
//! A `DHCPv6` client often keeps its client id (DUID) across its adapters, so that a
//! DUID whose leases show two devices may tell of one machine. A run raises such pairs
//! with the evidence
//! [`SameDhcpv6Lease`](crate::DaiDuplicateEvidence::SameDhcpv6Lease). A *lease*, its
//! Replies and the steps that decide its device are those of "`DHCPv6` leases" above, and
//! an O37 is one of "Neighbor discovery". A DUID pairs two devices if one of these holds
//! in the 30 days before the run:
//!
//! 1. *Disagreement*: during one lease of the DUID, while step 1 or 2 had decided it for
//!    one of them, the other one was seen at its address by O37s with the claim `Claimed`
//!    in two different 5-minute slots, by one MAC of it or several.
//! 2. *Two devices by neighbor discovery*: step 3 decided two different leases of the
//!    DUID, one for each. A slot each is enough, and the claim of the O37 that decided
//!    does not matter.
//!
//! A lease that was switched from one device to another makes no pair by itself, as a
//! forged O37 may have decided it first. After the switch it counts for the new device
//! only, from the O37 that completed the switch on. What other leases showed of the
//! earlier device stays.
//!
//! These are left out, in this order:
//!
//! 1. O37s whose MAC was excluded for its many `IPv6` addresses at the site of the lease
//!    when they were first seen or later, and the decisions of step 3 that rest on them.
//!    O37s seen once the exclusion is over count again.
//! 2. A DUID that is connected to four or more devices in the 30 days pairs none, as
//!    machines installed from one image share a DUID. A device is connected if a Reply
//!    was decided for it by any step, or if it is the other device of a disagreement; one
//!    seen in a single slot is not yet, as anyone on the link can forge an O37.
//! 3. Evidence with a MAC several devices shared makes no pair, whether or not an
//!    endpoint was chosen for it, and neither does a disagreement with a lease that such a
//!    MAC in the DUID gave its device. Both still connect a device. This goes by the
//!    result stored with the evidence, chosen again or not (see "MACs several devices
//!    share").
//! 4. If two or more DUIDs still pair a device, all its pairs by this evidence are
//!    dropped, also if the DUIDs pair it with the same device or the pair was dismissed:
//!    it may be a docking station, through which different laptops could be merged.
//!
//! An empty DUID tells no client from another and pairs nothing.
//!
//! `dai duid sightings`, by (customer, DUID, device, reason, MAC, lease), records what
//! this needs whenever a Reply or an O37 is applied, an endpoint is chosen again or a MAC
//! is excluded, so that a run reads neither evidence nor bindings. The reason is that step
//! 1 or 2 decided the lease for the device, that step 3 did, or that the device was seen
//! while the lease was another one's, which the key then names too. It also tells whether
//! the MAC was shared. A row holds the last two different slots. A lease that late evidence
//! changes, as by an earlier first Reply, a split or a join, is written again from the
//! evidence stored for its address. The order in which evidence is applied therefore does
//! not matter beyond what it does for the device of a lease, but for two things: if only
//! the end of a lease moves to an earlier time and no later lease results, as by a late
//! Release after the last Reply, what was recorded stays, until an endpoint is chosen again
//! for an O37 it rests on; and what the size limits deleted may be missing.
//!
//! A DUID keeps at most 16 devices, and at most 8 leases for each device, reason, device
//! of the lease, MAC and whether that was shared. Beyond that the devices and leases with
//! nothing but a single slot of a disagreement go first, then those last seen longest ago,
//! but never what was just recorded. This can cost the following:
//!
//! - A pair can be missed if the rows that were kept go or shrink later, by a switch, an
//!   exclusion or a merge, or if a disagreement was deleted before its second slot came.
//! - A pair too many can arise only if a device was deleted that would have counted
//!   towards the four.
//!
//! A merge has the rows name the survivor, joins those that become one, and deletes the
//! disagreements of devices that became one. A split or a detachment moves no row, so it
//! raises no pair by itself. [`Store::apply_dai_retention_step`] deletes rows whose last
//! slot is more than 30 days old, and a customer deletion all of the customer. Backups and
//! online restores preserve them; an online restore refuses an older backup lacking the
//! column family, without a format-version change or migration. It starts empty: evidence
//! stored before is read only to write a lease again.
//!
//! # Unknown fingerprints and labels
//!
//! [`Store::dai_unknown_fingerprints`] lists DHCP and SYN fingerprints the
//! applied pack does not cover, and labelled ones even when it covers them.
//! Each device computation rebuilds its distinct fingerprint memberships in the
//! same transaction; index changes alone change no device version or history. A
//! merged-away device keeps no memberships. There is no backfill: previously
//! computed devices gain memberships at their next computation. Unlabelled rows
//! disappear with their last member; labelled rows survive without members.
//! Source rows expire the customer's history period after last seen, without a
//! separate fingerprint age limit. Seen dates are the earliest and latest
//! surviving source rows of indexed devices, as UTC dates; sightings from a MAC
//! no device holds do not contribute. A label without sources retains its
//! previous dates. A sighting that only widens dates computes no device.
//!
//! [`Store::set_dai_fingerprint_label`] documents operator precedence and
//! validation. Recompute and preview use these labels, including for inputs
//! the pack covers; preview writes no index rows and counts no index changes.
//! Applying a pack never rewrites or revalidates labels. Customer deletion
//! removes fingerprints, memberships and labels. Backups and online restores
//! preserve all three families; an online restore refuses an older backup
//! lacking them, without a format-version change or migration.
//!
//! # Classification
//!
//! A change of an input of a device's [`DaiDeviceClassification`], which
//! holds the rules, computes it again in the same transaction, with the
//! tables of the applied classification pack. A change of one of its values
//! is a change of the device like the others.
//!
//! The values come from three layers, field by field: what an operator sets with
//! [`Store::set_dai_device_classification`] or on a fingerprint always wins, then
//! comes the *self-report*, what an endpoint on the device reports of its host in
//! its os and hardware tables, then the pack. The OS family of the self-report is
//! that of the endpoint's enrollment or, if there is no enrollment or it names
//! neither Windows nor Linux, that of the endpoint's status reports. The roles are
//! those of the self-report and of the pack together, with those the operator adds
//! and without those the operator removes.
//!
//! A device is computed again for a table when the endpoint is processed, not
//! when the table is stored: [`Store::process_dai_endpoints`] does so if an os or
//! hardware table of an endpoint on the device was stored or became usable since
//! the last computation, if an endpoint with a stored os or hardware table came,
//! or if any endpoint left. One that comes without either table is no reason.
//! It goes by what the stored classification says it was computed with, so it does
//! nothing again after a restart. The confirmation of a table that was usable
//! without a gap computes nothing, however long ago the last computation was. One
//! confirmed more than 30 days after it was before, or for the first time after
//! the key of its endpoint counted as duplicated, became usable again, also if
//! nothing computed the device meanwhile. The changes have the source `HostState`
//! and the time when the later one of the two tables used was confirmed, or "now"
//! if none is used any more. If another operation is the first to compute the
//! device with a new table, that operation's source and time stay.
//!
//! Nothing is written when a table stops being usable, because 30 days have
//! passed or the key of the endpoint began to count as duplicated. The caller
//! asks for these devices once a day with [`Store::dai_expired_self_reports`] and
//! has them computed with [`Store::recompute_dai_self_reports`].
//!
//! **A limit:** a device with several endpoints, such as a PC with two operating
//! systems, takes over the values of the one whose os table was confirmed last
//! when it is computed. If the endpoints take turns, it can report a change of
//! the OS each time.
//!
//! Applying another pack version, a rollback included, leaves the devices as
//! they are and starts a *recompute*, which a caller carries out: it calls
//! [`Store::recompute_dai_customer`] for each of
//! [`Store::dai_recompute_customers`] until none is left, following it with
//! [`Store::dai_recompute_state`]. The store starts no thread. The recompute
//! gives each device whose classification it changes one version step, so a
//! write with a device version read before the apply can be refused after it.
//! [`Store::preview_classification_pack`] counts those devices for a version
//! that is only staged, one customer at a time;
//! [`Store::dai_identification_customers`] lists the customers with device
//! identification on, whether or not a pack is staged or applied.
//!
//! # Active queries
//!
//! Active query settings, target selection, send checks and round storage use
//! optimistic transactions with a snapshot and retry conflicts. Site range
//! writes also take the customer policy guard and the global active query range
//! guard, so query ranges cannot overlap across sites or customers. Answers
//! are display-only: storing them changes no device or resolution result.
//!
//! # Reads
//!
//! [`Store::dai_resolve`], [`Store::dai_resolve_endpoints`],
//! [`Store::dai_device_occupancies`], [`Store::dai_devices`],
//! [`Store::dai_devices_by_id`], [`Store::dai_ip_only_devices`],
//! [`Store::dai_ip_only_networks`], [`Store::dai_device`],
//! [`Store::dai_device_changes`], [`Store::dai_device_hosts`],
//! [`Store::dai_device_software`], [`Store::dai_device_ports`],
//! [`Store::dai_conflicts`], [`Store::dai_search`],
//! [`Store::dai_names_by_id`], [`Store::dai_coverage`],
//! [`Store::dai_coverage_subnets`], [`Store::dai_ipv6_networks`],
//! [`Store::dai_sensor_kind_receipts`] and [`Store::dai_collection_status`] read
//! one customer's devices, bindings and collection state, each from one
//! database snapshot taken as it starts, and write nothing. A device id given to one,
//! or held by a row it reads, is followed through the aliases a merge or an
//! import left to the current device.
//!
//! An address without a device is an *IP device row*.
//! [`Store::dai_ip_only_devices`] lists one per address, of both families or of the
//! one its filter names. As `IPv6` addresses can be many,
//! [`Store::dai_ip_only_networks`] gives those of the same filter as one row per site
//! and /64.
//!
//! The *MAC ownership history* of a MAC is the device that held it at each
//! time: the device a late ACK, or the replay of one by a recomputation,
//! binds. Evidence aging, import, merge and split each leave it consistent
//! with the bindings: a MAC an import removes from a device belongs to no
//! device from the removal until a device next takes it, which then holds
//! it from the removal on; a merge makes the survivor the owner wherever an
//! absorbed device was; a split makes the new device the owner of each
//! moved identifier wherever the device split was. The evidence of a MAC that
//! endpoints of several devices reported can bind another device than that one; see
//! "MACs several devices share". [`Store::dai_device`]
//! gives this history, which the other identifiers have too, as the earlier
//! owners of the identifiers a device holds and the identifiers it held
//! before.
//!
//! [`DaiDeviceClassification`]: crate::DaiDeviceClassification

use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;
use review_protocol::types::{
    DaiCursors, DaiHostConfirmation, DaiHostObservationBatch, DaiHostSnapshot, DaiHostStatus,
    DaiHostTable, DaiHostTableId, DaiObservationBatch, DeviceOccupancyAnswer,
    DeviceOccupancyRequest, SiteMap,
};
use uuid::Uuid;

use crate::{
    ChannelMember, DaiAccountChange, DaiAccountChangeKey, DaiAccountDetail, DaiAccountFilter,
    DaiAccountKind, DaiAccountListRow, DaiAccountMatch, DaiAccountMatchKey, DaiActivityChange,
    DaiBulkContextEdit, DaiCheckMatch, DaiCheckMatchKey, DaiCheckSettings, DaiChecks,
    DaiCollectionStatus, DaiConflict, DaiConflictKey, DaiConflictState, DaiCoverage,
    DaiCustomerChecks, DaiDeviceChange, DaiDeviceChangeKey, DaiDeviceCheck, DaiDeviceContextEdit,
    DaiDeviceDetail, DaiDeviceEndpoint, DaiDeviceFilter, DaiDeviceHost, DaiDeviceListRow,
    DaiDeviceLogon, DaiDeviceLogonKey, DaiDeviceTag, DaiDuplicateCandidate,
    DaiDuplicateCandidatePageKey, DaiEndpointAddress, DaiEndpointReport, DaiEndpointReportTimes,
    DaiEndpointResolveAnswer, DaiEndpointResolveItem, DaiFeedPage, DaiFeedRequest,
    DaiHostAdministrators, DaiHostBacklog, DaiHostCollectionStatus, DaiHostGap, DaiHostPage,
    DaiHostPort, DaiHostSnapshotOutcome, DaiHostSoftware, DaiHostState, DaiIdentifier,
    DaiImportOutcome, DaiImportRow, DaiIpDeviceFilter, DaiIpDeviceRow, DaiIpOnlyNetwork,
    DaiIpv6Network, DaiLogon, DaiLogonKey, DaiLogonSession, DaiLogonSessionKey, DaiMergeRun,
    DaiNames, DaiNetbiosRealm, DaiNetbiosRealms, DaiNetworkSite, DaiNetworkSites,
    DaiOperatorClassification, DaiOperatorPrivilege, DaiPage, DaiPageRequest, DaiPendingHead,
    DaiPrivilegedDomain, DaiRecomputeState, DaiRelaySite, DaiRelaySites, DaiReportedEndpoint,
    DaiResolveAnswer, DaiResolveItem, DaiResolveItemError, DaiResolveOptions, DaiRetentionRun,
    DaiSearchResult, DaiSensorKindReceipt, DaiSettings, DaiSettingsUpdate, DaiSharedIpEntry,
    DaiSharedIps, DaiSharedMac, DaiSite, DaiSiteUpdate, DaiSiteWriteCheck, DaiSitesInUse,
    DaiStoreOutcome, DaiSubnetCoverage, DaiTimeRange, DaiVerdict, Store,
    tables::{Dai, now_nanos},
};

impl Store {
    pub(crate) fn dai(&self) -> Dai<'_> {
        self.states.dai().with_packs(&self.classification)
    }

    /// Returns the DAI settings of the customer.
    ///
    /// A customer with no stored settings reads as [`DaiSettings::default`]:
    /// disabled, never enabled (no last-enabled and no first-enabled time), an
    /// inactivity multiplier of 2, 24 hours without a lease, 180 days of
    /// evidence aging, no Kerberos realm, a coverage alert below 50 percent,
    /// 180 days of history, all revisions (settings, relay site table, shared
    /// IPs and `NetBIOS` realm table) 0, and every settable observation kind and
    /// every host kind on except `SynFingerprint`, none with an enable time.
    ///
    /// The observation kinds O1, O3, O4, O5, O7, O8, O22 and O34 are always
    /// on. The ten others (`DhcpFingerprint` 2, `AccountString` 6,
    /// `MdnsAdvert` 19, `ArpPair` 20, `SynFingerprint` 21, `RadiusSession`
    /// 27, `NbnsLlmnrName` 28, `SsdpAdvert` 29, `Dhcpv6Lease` 31 and
    /// `NeighborDiscovery` 37) are
    /// settable, and [`DaiSettings::observation_kinds`] lists all ten in
    /// number order with whether each is on and when it was last turned on.
    /// One that settings stored before it was added lack is off, with no enable
    /// time.
    /// [`DaiSettings::enabled_observation_kinds`] gives those on, in number
    /// order: the `kinds` of the customer's sensors in the extractor
    /// configuration. The *effective enable time* of a kind,
    /// [`DaiSettings::effective_enable_time`], is the later of the kind's
    /// `enabled_at` and the last-enabled time, and the last-enabled time
    /// alone when the kind has no `enabled_at` or is always on.
    ///
    /// The four host kinds (`DcLog` 13, `WindowsLogon` 14, `LinuxLogon` 15 and
    /// `HostState` 16), of which endpoints rather than sensors are the source,
    /// are settable apart from those: [`DaiSettings::host_kinds`] lists all
    /// four in the same form, and [`DaiSettings::enabled_host_kinds`] gives
    /// those on.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_settings(&self, customer_id: u32) -> Result<DaiSettings> {
        self.dai().settings(customer_id)
    }

    /// Writes the settable DAI settings of the customer, given the expected
    /// settings revision, and returns the stored settings.
    ///
    /// The settings revision is incremented and the relay site table,
    /// network-to-site table and `NetBIOS` realm table revisions are left as
    /// they are. Turning
    /// `device_account_identification` on sets the last-enabled time to the
    /// time of the write; turning it off, or a write that leaves it on,
    /// keeps it. The first write that turns it on while the first-enabled
    /// time is `None` sets that to the time of the write; no later write
    /// changes it. A write that changes `device_account_identification`, or
    /// the set of settable observation kinds that are on, increments the
    /// configuration epoch of every sensor of the customer. The customer's
    /// default site is created, in the same transaction, if it has none.
    ///
    /// `update.observation_kinds` lists the settable kinds to have on; the
    /// others are turned off. A kind the write turns on gets the time of the
    /// write as its `enabled_at`, a kind it leaves on keeps its own, and a
    /// kind off has none.
    ///
    /// `update.host_kinds` lists the host kinds to have on in the same way, and
    /// `None` keeps the stored ones; an empty list turns all four off. A write
    /// that changes only them increments the settings revision and changes no
    /// sensor's configuration epoch or cursors. A write that leaves
    /// `device_account_identification` or all four host kinds off deletes the
    /// customer's host status row, in the same transaction (see
    /// [`store_dai_host_status`](Self::store_dai_host_status)). One that turns
    /// `HostState` on records, for each endpoint that is a confirmed domain
    /// controller by that for the first time, that it is one since the time of the
    /// write; see "Domain controllers" in the module documentation of `dai`. One that
    /// leaves `device_account_identification` or `HostState` off deletes the baselines of
    /// the customer's privileged groups, and one that leaves both `DcLog` and `HostState`
    /// off their members, so that no account has groups any more; see "Privileged
    /// accounts" there.
    ///
    /// Turning `device_account_identification` on also moves, in the same
    /// transaction, every existing DAI cursor row of the customer's sensors
    /// of a kind that is on to the time of the write: the read floor to it
    /// and the cursor to the start of the slot holding it, with no confirmed
    /// slot and no re-extract mark, keeping the arrival delays and whether a
    /// send has finished. Turning a settable kind on moves the rows of that
    /// kind of every sensor of the customer the same way and creates the
    /// missing ones at the time of the write. So a re-enable never fills in
    /// the time it was off. What `device_account_identification` passes over so is stored
    /// as a record gap of each sensor; see "Silent devices" in the module documentation of
    /// `dai`. The rows of a kind that is off stay as they are.
    /// The customer's sensors here are those the node table gives the
    /// customer at the write; a sensor a site of the customer still lists
    /// but the node table gives another customer keeps its rows as they are.
    /// While the border of a sensor's move to the customer lies after the time
    /// of the write, its rows are set to the border instead; see "Moving a
    /// sensor to another customer" in the module documentation of `dai`.
    ///
    /// Turning `device_account_identification` on also clears, in the same
    /// transaction, the customer's recompute progress, so that
    /// [`recompute_dai_customer`](Self::recompute_dai_customer) brings its
    /// devices to a classification pack applied while it was off.
    ///
    /// Turning `device_account_identification` on starts a learning period
    /// of 7 days, in which observations write nothing to the customer's
    /// change feed except `ConflictOpened` (see
    /// [`apply_dai_slot`](Self::apply_dai_slot)) and `ObservationsLeftOut` (see
    /// [`store_dai_observations`](Self::store_dai_observations)), nor do new matches of the
    /// checks (see [`evaluate_dai_checks`](Self::evaluate_dai_checks)), and no
    /// coverage alert moves. Turning an observation kind on starts none.
    ///
    /// `update.coverage_alert_percent` sets the threshold of the coverage
    /// alert (see [`evaluate_dai_coverage`](Self::evaluate_dai_coverage)), and
    /// `None` keeps the stored one. A write that changes the threshold, or
    /// turns `device_account_identification` on, deletes the alert of every
    /// site of the customer in the same transaction, open or not, and writes
    /// nothing to the change feed for it. Any other write keeps the alerts.
    ///
    /// `update.history_retention_days` sets the customer's history period, 90
    /// to 365 days, and `None` keeps the stored one. The write deletes nothing
    /// and brings nothing back: the next run of
    /// [`apply_dai_retention_step`](Self::apply_dai_retention_step) to start
    /// deletes the rows beyond a shorter period, which cannot be undone, and
    /// keeps what is still stored for a longer one.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing,
    /// [`DaiConfigError::InvalidSettings`](crate::DaiConfigError::InvalidSettings)
    /// if the multiplier or a duration is 0, a realm name is empty,
    /// `coverage_alert_percent` is above 100, `history_retention_days` is
    /// below 90 or above 365, `observation_kinds` lists a kind that is not a
    /// settable sensor kind or a kind twice (with the field
    /// `observation_kinds`), or `host_kinds` one that is not a host kind or a
    /// kind twice (with the field `host_kinds`), and
    /// [`DaiConfigError::StaleRevision`](crate::DaiConfigError::StaleRevision)
    /// if `expected_revision` is not the stored settings revision. Returns an
    /// error if the database operation fails.
    pub fn set_dai_settings(
        &self,
        customer_id: u32,
        expected_revision: u64,
        update: &DaiSettingsUpdate,
    ) -> Result<DaiSettings> {
        self.dai()
            .set_settings(customer_id, expected_revision, update, &now_nanos)
    }

    /// Creates the customer's default site if it has none, and returns its
    /// token.
    ///
    /// The default site has an empty display name and lists no sensor: a
    /// sensor of the customer that no site lists is in it. It is created
    /// without channels, and [`update_dai_site`](Self::update_dai_site) can
    /// give it some. Concurrent calls leave one default site. Creating it
    /// increments no configuration epoch and writes no sensor site history.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn ensure_default_site(&self, customer_id: u32) -> Result<String> {
        self.dai().ensure_default_site(customer_id)
    }

    /// Returns the customer's stored sites, in token order.
    ///
    /// Nothing is written: a customer whose default site was never created
    /// lists none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_sites(&self, customer_id: u32) -> Result<Vec<DaiSite>> {
        self.dai().sites(customer_id)
    }

    /// Returns the customer's site `token`, or `None` if it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_site(&self, customer_id: u32, token: &str) -> Result<Option<DaiSite>> {
        self.dai().site(customer_id, token)
    }

    /// Creates a site of the customer with the display name `name` listing
    /// `sensors` and `channels`, and returns its token, 8 random characters of
    /// `[a-z0-9]`. Without channels, pass an empty slice.
    ///
    /// The default site is created first if the customer has none. A sensor or
    /// channel that another site lists, the default site's channels included,
    /// moves to the new site and leaves the other one, in the same transaction.
    /// Moving a sensor moves no listed channel of it. A caller that wants a
    /// confirmation before a site loses one asks for it itself.
    ///
    /// Each time series generation policy of the customer keeps its site,
    /// follows its records to another site, or blocks the write, by the rules
    /// of [`DaiSiteWriteCheck`].
    /// [`check_dai_site_creation`](Self::check_dai_site_creation) tells which
    /// without writing.
    ///
    /// Each sensor whose assignment changes, its own site or that of a listed
    /// channel, gets a sensor site history row with the whole new assignment,
    /// effective from the first 5-minute boundary after the write; a change
    /// before that boundary replaces the one scheduled at it. The configuration
    /// epoch of every sensor of the customer is incremented.
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `InvalidSiteName` if `name` is empty or contains
    /// one of `|`, `;`, `,` and `"`; `DuplicateSiteName` if another site of
    /// the customer has the name; `DuplicateSensor` if `sensors` names one
    /// twice; `NotSensorOfCustomer` if a name is not a sensor of the
    /// customer; `EmptyChannelInputPort` if the `input_port` of a channel is
    /// empty; `ChannelVlanOutOfRange` if a `channel_vlan` is neither `None` nor
    /// 1 to 4094; `DuplicateChannel` if `channels` names one twice;
    /// `ChannelNotOfCustomer` if the sensor of a channel is not a sensor of the
    /// customer; `PoliciesLoseSensors`, listing every such policy, if a time
    /// series generation policy of the customer does not follow its records to
    /// another site and one of its sensors would neither be in the policy's
    /// site nor have a listed channel in it. Returns an error if the database
    /// operation fails.
    pub fn create_dai_site(
        &self,
        customer_id: u32,
        name: &str,
        sensors: &[String],
        channels: &[ChannelMember],
    ) -> Result<String> {
        self.dai()
            .create_site(customer_id, name, sensors, channels, &now_nanos)
    }

    /// Returns what [`create_dai_site`](Self::create_dai_site) with the same
    /// arguments would do to the time series generation policies of the
    /// customer, and writes nothing.
    ///
    /// A policy that would block the creation is part of the result, not an
    /// error. The state is read as one that was stored at some moment of the
    /// call. A later creation judges the policies again by itself.
    ///
    /// # Errors
    ///
    /// Returns every refusal of [`create_dai_site`](Self::create_dai_site) but
    /// `PoliciesLoseSensors`. Returns an error if the database operation fails.
    pub fn check_dai_site_creation(
        &self,
        customer_id: u32,
        name: &str,
        sensors: &[String],
        channels: &[ChannelMember],
    ) -> Result<DaiSiteWriteCheck> {
        let update = DaiSiteUpdate {
            name: Some(name),
            sensors: Some(sensors),
            channels: Some(channels),
        };
        self.dai().check_site_write(customer_id, None, &update)
    }

    /// Replaces the display name, the sensors and the channels of the
    /// customer's site `token`, each only if `update` gives it.
    ///
    /// What `update` leaves out stays as it is stored, and an empty list
    /// removes all sensors or all channels. The default site takes channels
    /// only: its `name` and `sensors` must be `None`.
    ///
    /// A sensor or channel added leaves the site that listed it, as in
    /// [`create_dai_site`](Self::create_dai_site). A sensor removed returns to
    /// the default site, and a channel removed to the site of its sensor. All
    /// of this takes effect at the first 5-minute boundary after the write; a
    /// change before that boundary replaces the one scheduled at it. The
    /// configuration epoch of every sensor of the customer, including one
    /// removed from the site, is incremented, also if only channels change.
    ///
    /// The time series generation policies of the customer are judged as in
    /// [`create_dai_site`](Self::create_dai_site), also if only channels of the
    /// default site change.
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `SiteNotFound` if the customer has no such site;
    /// `DefaultSiteFixed` if it is the default site and `update` gives a name
    /// or sensors; otherwise as [`create_dai_site`](Self::create_dai_site), of
    /// what `update` gives. Returns an error if the database operation fails.
    pub fn update_dai_site(
        &self,
        customer_id: u32,
        token: &str,
        update: &DaiSiteUpdate<'_>,
    ) -> Result<()> {
        self.dai()
            .update_site(customer_id, token, update, &now_nanos)
    }

    /// Returns what [`update_dai_site`](Self::update_dai_site) with the same
    /// arguments would do to the time series generation policies of the
    /// customer, and writes nothing, as
    /// [`check_dai_site_creation`](Self::check_dai_site_creation) does for a
    /// creation.
    ///
    /// # Errors
    ///
    /// Returns every refusal of [`update_dai_site`](Self::update_dai_site) but
    /// `PoliciesLoseSensors`. Returns an error if the database operation fails.
    pub fn check_dai_site_update(
        &self,
        customer_id: u32,
        token: &str,
        update: &DaiSiteUpdate<'_>,
    ) -> Result<DaiSiteWriteCheck> {
        self.dai()
            .check_site_write(customer_id, Some(token), update)
    }

    /// Removes the customer's site `token`, incrementing the configuration
    /// epoch of every sensor of the customer.
    ///
    /// The site's coverage alert is deleted in the same transaction, without
    /// a change in the change feed. Its daily coverage counts stay until
    /// [`apply_dai_retention_step`](Self::apply_dai_retention_step) deletes them.
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `SiteNotFound` if the customer has no such site;
    /// `DefaultSiteFixed` if it is the default site; `SiteHasSensors` while
    /// it lists sensors; `SiteHasChannels` while it lists channels;
    /// `SiteInRelayTable` while the relay site table names
    /// it; `SiteInNetworkTable` while a row of the network-to-site table names
    /// it; `SiteHasSharedIps` while a shared IP declaration names it;
    /// `SiteStillAssigned` while the assignment in effect, or one
    /// scheduled, still puts a sensor or a channel in it; `SiteHasPolicies`,
    /// listing them, while it is the site of a time series generation policy in
    /// the row of the policy's site history in effect or in a later one. Returns
    /// an error if the database operation fails.
    pub fn remove_dai_site(&self, customer_id: u32, token: &str) -> Result<()> {
        self.dai().remove_site(customer_id, token, &now_nanos)
    }

    /// Returns operator-declared shared IPs in site-token then IP order.
    ///
    /// Entries have no retention and survive backups and online restores.
    /// Customer deletion removes entries and declaration history.
    ///
    /// # Errors
    /// Returns an error if reading the database fails.
    pub fn dai_shared_ips(&self, customer_id: u32) -> Result<DaiSharedIps> {
        self.dai().shared_ips(customer_id)
    }

    /// Returns shared-IP candidates, newest last UTC date first, then site and IP.
    ///
    /// Includes dismissed candidates only when requested and omits removed sites.
    /// Three medium or high OS families from applied client HTTP user agents or
    /// SYN fingerprints on one UTC first-seen date raise a candidate, with or
    /// without a device binding. Matching follows the applied pack's `ua_map`
    /// and `syn` rules, including OS-name family normalization and the user-agent
    /// grade cap at medium. Disabled kinds are dropped on receipt; observations
    /// stored while enabled still count when applied after disabling the kind.
    /// Counting and raising commit atomically with observation application.
    /// No applied pack or a declared shared address yields no counted family.
    /// Families expire after seven days;
    /// open candidates after thirty days, dismissed ones 365 days after dismissal.
    /// Stored daily sets are never re-evaluated after a pack change. An open
    /// candidate widens its first and last dates on any qualifying application,
    /// even if the daily set does not grow; its families belong to its last
    /// date. A dismissed candidate remains unchanged. Both families are removed
    /// by customer deletion and preserved by backups and online restore.
    ///
    /// # Errors
    /// Returns an error if reading the database fails.
    pub fn dai_shared_ip_candidates(
        &self,
        customer_id: u32,
        include_dismissed: bool,
    ) -> Result<Vec<crate::DaiSharedIpCandidate>> {
        self.dai().shared_candidates(customer_id, include_dismissed)
    }

    /// Dismisses a candidate atomically, preserving its first dismissal time.
    ///
    /// A dismissed candidate cannot be raised until retention removes it more
    /// than 365 days after dismissal. Declaration deletes either candidate state.
    /// Nothing declares an address automatically.
    ///
    /// # Errors
    /// Returns `DaiSharedIpCandidateError::NotFound` if no candidate exists, or a
    /// database error. Refusal writes nothing.
    pub fn dismiss_dai_shared_ip_candidate(
        &self,
        customer_id: u32,
        site: &str,
        ip: std::net::IpAddr,
        now: i64,
    ) -> Result<()> {
        self.dai()
            .dismiss_shared_candidate(customer_id, site, ip, now)
    }

    /// Replaces the customer's declared shared IP set atomically with binding changes.
    ///
    /// Retained addresses keep their declaration time and take the new memo.
    /// Newly declared addresses close bindings non-estimated at `now`, removing
    /// bindings starting at or after it. Declaring does not close account products.
    /// During declared intervals strong evidence opens or extends no device binding;
    /// earlier evidence ends at the declaration. Undeclaration replays retained
    /// evidence in the same transaction, restoring bindings from evidence at or
    /// after `now`, including evidence already applied while declared. Permanent
    /// interval history keeps evidence within past declarations suppressed.
    /// While declared at resolve's `now`, all requested times answer an IP
    /// subject, ignoring fixed IPs, with no device details or certainty.
    /// Site removal returns `DaiConfigError::SiteHasSharedIps` while a
    /// declaration names that site.
    /// Owner ids follow merge aliases and must name a device of this customer.
    /// Owners gain `shared_ip_owner` with device-operator origin, without a grade,
    /// evidence or device type, even without an applied pack. Changing owners or
    /// undeclaring addresses updates only this role in the stored classifications
    /// in this transaction; pending pack changes wait for a full computation.
    /// A changed role list produces one version step and one operator change
    /// entry under `classification.roles`; an unchanged list produces neither.
    /// A merge transfers ownership; a split keeps it on the original device.
    /// Missing owners read as absent. Resolve still returns an IP subject with
    /// only the owner's current id and representative name added, and without
    /// them while device identification is off.
    ///
    /// Only `shared_ip_revision` increments; other revisions and epochs stay put.
    ///
    /// # Errors
    /// Returns `DaiConfigError::StaleRevision`, `UnknownSharedIpSite`,
    /// `UnspecifiedSharedIp`, `DuplicateSharedIp`, or `UnknownSharedIpOwner`
    /// for invalid replacements,
    /// writing nothing. Returns an error for database failures.
    pub fn replace_dai_shared_ips(
        &self,
        customer_id: u32,
        expected_revision: u64,
        entries: &[DaiSharedIpEntry],
        now: i64,
    ) -> Result<u64> {
        self.dai()
            .replace_shared_ips(customer_id, expected_revision, entries, now)
    }

    /// Returns the token of the site `sensor` was in, in the customer's
    /// network, at the time `time`.
    ///
    /// It is the site of the sensor itself. A channel of it can be in another;
    /// see [`dai_channel_site`](Self::dai_channel_site).
    ///
    /// It is the site of the latest sensor site history row of the sensor
    /// effective at or before `time` that names the customer, or else the
    /// customer's default site. Returns `None` only if neither exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_sensor_site(
        &self,
        customer_id: u32,
        sensor: &str,
        time: i64,
    ) -> Result<Option<String>> {
        self.dai().sensor_site(customer_id, sensor, time)
    }

    /// Returns the token of the site a channel, the combination of `sensor`,
    /// `input_port` and `channel_vlan`, was in, in the customer's network, at
    /// the time `time`, which can be one a change is scheduled for.
    ///
    /// In the latest sensor site history row of the sensor and the customer
    /// effective at or before `time`, it is the site of the channel, if a site
    /// listed exactly this one, else the site of the sensor. Without such a row
    /// it is the customer's default site. Returns `None` only if neither
    /// exists. A `channel_vlan` of `None` stands for no tag, not for any, and
    /// an empty `input_port`, as in imported data, matches no channel.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_channel_site(
        &self,
        customer_id: u32,
        sensor: &str,
        input_port: &str,
        channel_vlan: Option<u16>,
        time: i64,
    ) -> Result<Option<String>> {
        self.dai()
            .channel_site(customer_id, sensor, input_port, channel_vlan, time)
    }

    /// Returns the customer's site map at the time `now`: the site of each of
    /// its sensors, of their listed channels and of its time series generation
    /// policies over time, and the times in which a sensor was not its own.
    ///
    /// It is for those that decide the site of a record at the record's own time
    /// without this store, with [`SiteMap::site_of`]. For a sensor in the map,
    /// that is what [`dai_channel_site`](Self::dai_channel_site) returns, for
    /// every time from the cutoff on.
    ///
    /// # Range
    ///
    /// The *cutoff* is 30 days before `now`, for every sensor and policy alike,
    /// but does not apply to the closed periods. The rows of each sensor and
    /// policy are:
    ///
    /// 1. The *base row*, whose `from` is [`i64::MIN`], with the value in effect
    ///    at the cutoff: that of the last history row effective at or before it.
    ///    For a sensor without such a row it is the default site and no channel.
    ///    A record older than the cutoff gets this value too, which can differ
    ///    from the one of its time.
    /// 2. Every history row effective after the cutoff, scheduled ones included.
    ///
    /// Only the history rows that name the customer count, so a sensor that came
    /// from another customer shows nothing of that customer's sites. A row can
    /// name a site that has been removed since.
    ///
    /// # Sensors
    ///
    /// The map lists each sensor that belongs to the customer now, and each that
    /// a site of the customer lists, that a channel of one of them names or that
    /// has a history row of the customer, **unless it belongs to another customer
    /// or to nobody now**:
    ///
    /// - A sensor belongs to the customer whose node gives its name, by the
    ///   applied profile. If nodes of several customers give it, it is not clear
    ///   whose it is, and no map lists it.
    /// - If no node gives the name, the sensor belongs to the customer of the
    ///   latest entry of the name in the history that
    ///   [`SensorCustomerTable`](crate::SensorCustomerTable) keeps. So a sensor
    ///   whose node was removed stays in the map, also if it was never assigned
    ///   to a site. If the latest entry has no customer, the sensor belongs to
    ///   nobody.
    /// - A name that neither a node nor an entry gives to anyone is listed.
    ///
    /// A reader of the map can therefore drop the records of every sensor that is
    /// not in it, which [`SiteMap::site_of`] does not tell: it gives them the
    /// default site.
    ///
    /// # Policies
    ///
    /// The map lists each time series generation policy of the customer, drafts
    /// included.
    ///
    /// # Closed periods
    ///
    /// A sensor can move from one customer to another, and its old records stay
    /// in storage. [`SiteMap::closed_periods`] lists the times in which a sensor
    /// was not that of the customer, so that whoever counts records for the
    /// customer can leave out those for which [`SiteMap::is_closed`] returns
    /// `true`. They come from the history that
    /// [`SensorCustomerTable`](crate::SensorCustomerTable) keeps.
    ///
    /// All time of a sensor is closed, from [`i64::MIN`] to [`i64::MAX`], except:
    ///
    /// - The time of each entry of the customer, until the next entry of the
    ///   name, whoever's that is. Only the last entry of the name goes on to
    ///   [`i64::MAX`].
    /// - The time before the name was registered, if its first entry is the
    ///   customer's. For every other customer this time is closed, with
    ///   [`i64::MIN`] as the start. Once the data of the first customer was
    ///   deleted, it is closed for everyone.
    ///
    /// So time that belongs to nobody, as that of a customer whose data was
    /// deleted, is closed. The end of a period is excluded, and that of a period
    /// that has not ended is [`i64::MAX`], not `now`. Periods that touch are one.
    /// A name without an entry has no closed period: nobody is known to have had
    /// it before.
    ///
    /// The list has the periods of:
    ///
    /// - every sensor in [`SiteMap::sensors`];
    /// - every *lost sensor*: a name that is not in `sensors`, has an entry of the
    ///   customer, and whose latest entry is that of another customer or of
    ///   nobody. It stays in the list however long ago it was lost, also if its
    ///   node was removed since or the data of the later customer was deleted.
    ///
    /// **`sensors` alone decides whether a sensor belongs to the customer.** A
    /// name in `closed_periods` does not tell it, and a lost sensor is not added
    /// to `sensors`.
    ///
    /// No period is dropped or cut for its age, and `now` changes nothing in the
    /// list. A sensor without a closed period is not in it, so an empty list
    /// means that no time is known to be closed. If this server was installed
    /// anew without its backup, it does not know of earlier moves; see the limits
    /// of [`SensorCustomerTable`](crate::SensorCustomerTable).
    ///
    /// # Order
    ///
    /// Sensors are sorted by name, policies by id, rows by `from`, channels by
    /// input port and then channel VLAN tag, `None` first, and closed periods by
    /// sensor and then start. So two maps of the same content are equal.
    ///
    /// A customer without a stored site, or an unknown one, gets an empty map:
    /// no default site, no sensors, no policies and no closed periods, also if it
    /// had sensors. The default site is not created.
    ///
    /// The answer is the same with device identification on and off. Everything
    /// is read from one database snapshot. Nothing is written, and no concurrent
    /// write fails or is retried because of the call.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn dai_site_map(&self, customer_id: u32, now: i64) -> Result<SiteMap> {
        self.dai().site_map(customer_id, now)
    }

    /// Returns whether the customer is multi-site and, if it is not, the token
    /// of its one site in use.
    ///
    /// The sites in use are, by the sites as they are stored now and not by the
    /// assignment in effect, the site of each sensor of the customer, whether
    /// the node table gives it or a site lists it, and the site of each listed
    /// channel. A sensor that is known only because a channel names it does not
    /// add its own site. Two or more make the customer multi-site. With none,
    /// the default site is the one in use. A customer without a stored site is
    /// not multi-site and has no token.
    ///
    /// It answers the same with device identification on and off, and reads one
    /// database snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_sites_in_use(&self, customer_id: u32) -> Result<DaiSitesInUse> {
        self.dai().sites_in_use(customer_id)
    }

    /// Returns the customer's relay site table and its revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_relay_sites(&self, customer_id: u32) -> Result<DaiRelaySites> {
        self.dai().relay_sites(customer_id)
    }

    /// Replaces the customer's relay site table with `entries`, given the
    /// expected relay site table revision, and returns the new revision.
    ///
    /// The relay revision is incremented and the settings and `NetBIOS` realm
    /// table revisions are left as they are; a customer with no stored
    /// settings gets the default ones.
    /// The configuration epoch of every sensor of the customer is
    /// incremented.
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `StaleRevision` if `expected_revision` is not the
    /// stored relay revision; `UnspecifiedGiaddr` if an entry's `giaddr` is
    /// `0.0.0.0` or `::`; `DuplicateRelayEntry` if two entries have the same
    /// DHCP server IP and `giaddr`; `UnknownRelaySite` if an entry names a
    /// token that is not one of the customer's stored sites. Returns an
    /// error if the database operation fails.
    pub fn replace_dai_relay_sites(
        &self,
        customer_id: u32,
        expected_revision: u64,
        entries: &[DaiRelaySite],
    ) -> Result<u64> {
        self.dai()
            .replace_relay_sites(customer_id, expected_revision, entries)
    }

    /// Returns the customer's network-to-site table and its revision, both of
    /// the same replacement.
    ///
    /// An endpoint has no site, as a sensor has. The table gives the addresses
    /// that endpoints report one. The *lookup* of an address for an endpoint
    /// takes, among the rows whose `server` is the endpoint, the one with the
    /// longest matching prefix, and only if none matches, the same among the
    /// rows without a `server`. The table has no history and no age limit, and
    /// it stays when device identification is turned off. A customer without
    /// one has no row and revision 0.
    ///
    /// Two rules use it, for an address in one of the customer's internal
    /// networks; any other address is no evidence of a device or an account:
    ///
    /// - an address in a server's record, such as the client of a logon, is at
    ///   the one site in use of a customer who is not multi-site, else at the
    ///   site of the lookup for the endpoint that produced the record;
    /// - an endpoint's own address, reported at `t`, is at the site where a
    ///   sensor saw it with one of the endpoint's MAC addresses in the hour
    ///   before `t`; else at the one site in use; else at the site of the
    ///   DHCP or `DHCPv6` binding within its lease, or RADIUS binding, in effect
    ///   at `t` that one of the MAC addresses started, but for one found by neighbor
    ///   discovery; else at the site of the lookup. Evidence or bindings at two sites
    ///   decide nothing.
    ///
    /// An address without a site by its rule is not used as evidence but
    /// counted in
    /// [`dai_host_collection_status`](Self::dai_host_collection_status).
    /// [`dai_resolve`](Self::dai_resolve) uses the lookup for an endpoint id
    /// among an item's sensors, and [`dai_range_candidates`](Self::dai_range_candidates)
    /// the first rule for the unregistered addresses endpoints report, though they
    /// are not internal.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_network_sites(&self, customer_id: u32) -> Result<DaiNetworkSites> {
        self.dai().network_sites(customer_id)
    }

    /// Replaces the customer's network-to-site table with `rows`, given its
    /// expected revision, and returns the new revision.
    ///
    /// The host bits of each network are cleared before the rows are compared
    /// and stored: `10.1.2.3/24` is `10.1.2.0/24`. The same network can be in
    /// a row without a `server` and in one row for each `server`.
    ///
    /// The revision is the table's own: only a replacement changes it, and a
    /// settings write keeps it. No other revision and no sensor's configuration
    /// epoch changes. The next [`dai_resolve`](Self::dai_resolve) call uses the
    /// new table, whatever time its items ask about.
    ///
    /// The method reads and increments the customer's `dai site policy guard`
    /// row, as does [`remove_dai_site`](Self::remove_dai_site), so of the two
    /// racing each other the later is checked again, and no row ever names a
    /// site that is not stored. [`delete_dai_customer`](Self::delete_dai_customer)
    /// reads that row too, so a replacement racing it leaves no table behind.
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `StaleRevision` if `expected_revision` is not the
    /// stored revision; `TooManyNetworkSites` if there are more than
    /// [`DAI_NETWORK_SITES_MAX_ROWS`](crate::DAI_NETWORK_SITES_MAX_ROWS) rows;
    /// `DuplicateNetworkSite` if two rows have the same network and `server`;
    /// `UnknownNetworkSite` if a row names a token that is not one of the
    /// customer's stored sites, the default site included;
    /// `NotEndpointOfCustomer` if a `server` is not an endpoint of the
    /// customer; `NoStoredSite` if `rows` is empty and the customer has no
    /// stored site, because its DAI was never configured or it was deleted.
    /// Returns an error if the database operation fails.
    pub fn replace_dai_network_sites(
        &self,
        customer_id: u32,
        expected_revision: u64,
        rows: &[DaiNetworkSite],
    ) -> Result<u64> {
        self.dai()
            .replace_network_sites(customer_id, expected_revision, rows)
    }

    /// Returns the customer's `NetBIOS` realm table, every `NetBIOS` domain and
    /// Kerberos realm pair learned for it, and the table's revision, from
    /// one snapshot.
    ///
    /// `entries` are the operator mappings, ordered by domain; `learned`
    /// lists every learned (domain, realm), ordered by domain and then
    /// realm, with its number of distinct users, whether it is proposed and
    /// the slot starts of its earliest and latest pair; `revision` is
    /// [`DaiSettings::netbios_revision`].
    ///
    /// Slot application learns pairs as it applies O4 and O5 (never in a
    /// recomputation of bindings), deciding each from the canonical name
    /// computed without any mapping. It does so before the observation counts on
    /// an account, and whether or not it then does:
    ///
    /// - **Pending logons.** A successful O5 whose canonical name is
    ///   `DOMAIN\NAME` (DOMAIN from its `domain` or from a `\` in its
    ///   `user`), but for the DOMAIN `.`, which means "this computer",
    ///   records the logon (DOMAIN, NAME), and an accepted O4 whose
    ///   canonical name is `NAME@REALM` (REALM from its `realm` or from an
    ///   `@` in its `cname`) records (REALM, NAME), each trimmed and
    ///   ASCII-uppercased, at (the observation's site, the client IP, the
    ///   observation's slot start) with the device of the binding covering
    ///   the observation, as for logon subjects, and that binding's start.
    ///   Any other observation, or canonical form (`NAME`, an LDAP DN, an
    ///   O5 whose canonical name is `NAME@REALM`, an O4 whose canonical name
    ///   is `DOMAIN\NAME`), and an observation no binding covers, records
    ///   none. An O5 `user` `CORP\alice@corp.local` is a `DOMAIN\NAME`, so it
    ///   records (CORP, `ALICE@CORP.LOCAL`).
    /// - **Pairing.** An NTLM logon (D, U) and a Kerberos logon (R, U) pair
    ///   when they are at the same site and IP, under the same device and
    ///   binding start, of the same U, and their slot starts are at most 10
    ///   minutes apart. Each pair adds a hash of U to the users of (D, R),
    ///   which counts at most 64 distinct users and adds none past them,
    ///   and widens its first and last seen times by the two slot starts.
    ///   User names are stored only as hashes there. An address keeps at
    ///   most 64 pending logons of each kind per slot; a further logon still
    ///   pairs with those recorded but is not recorded itself.
    /// - **Late evidence.** An observation applied (by the `now` of
    ///   [`apply_dai_slot`](Self::apply_dai_slot)) more than 1 hour after
    ///   its slot start records no logon and pairs with nothing.
    /// - **Proposal.** For a domain D, a realm R is proposed when (D, R) has
    ///   at least 2 distinct users and more than every other realm learned
    ///   for D. A proposal changes no account that exists; only an operator
    ///   mapping written with
    ///   [`replace_dai_netbios_realms`](Self::replace_dai_netbios_realms)
    ///   does.
    /// - **Known domains.** A domain with an operator mapping, or for which a
    ///   realm is proposed now, confirmed or not, is *known*. Only then does a
    ///   successful O5 of it create its account (see **Accounts** of
    ///   [`apply_dai_slot`](Self::apply_dai_slot)), as `DOMAIN\NAME` while there
    ///   is no mapping. The O5 that completes a proposal creates its account; if
    ///   an O4 completes it, the next O5 does. Nothing is created for the logons
    ///   before. The domain `.` is never known, whatever mapping it has.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_netbios_realms(&self, customer_id: u32) -> Result<DaiNetbiosRealms> {
        self.dai().netbios_realms(customer_id)
    }

    /// Replaces the customer's `NetBIOS` realm table with `entries`, given the
    /// expected `NetBIOS` realm table revision, applies the mappings to the
    /// customer's accounts at the time `now`, all in one transaction, and
    /// returns the new revision.
    ///
    /// Each entry's domain and realm are stored trimmed and
    /// ASCII-uppercased. Every listed domain gets the entry's realm as its
    /// operator mapping, and every other domain of the customer loses its
    /// mapping; what was learned stays. The `NetBIOS` revision is incremented,
    /// and the settings revision, the relay site table revision and the
    /// sensors' configuration epochs are left as they are; a customer with
    /// no stored settings gets the default ones.
    ///
    /// A mapping of a domain D to a realm R is the last step of naming an
    /// account: a canonical name of the form `D\NAME` is `NAME@R`, of the
    /// realm form, for every account an O4, O5, O6 or O27 names, so no account of
    /// the form `D\NAME` is created or matched while it lasts. It also makes D
    /// known, so that a successful O5 of D creates its account (see
    /// [`dai_netbios_realms`](Self::dai_netbios_realms)). The exception is the
    /// domain `.`, which means "this computer": a mapping of it is stored as any
    /// other, but is not applied to an O5, which stays `.\NAME` and creates no
    /// account. Learning
    /// still reads the canonical name without the mapping. In the same
    /// transaction, every account named `D\NAME` of a mapped D:
    ///
    /// - is **renamed** to `NAME@R` when no account has that name: it keeps
    ///   its id and its bare-name index entry, its canonical name index
    ///   entry moves to `NAME@R`, and its revision is incremented;
    /// - is **merged** into the `NAME@R` account otherwise: its logon rows
    ///   move to that survivor (where the survivor has a row of the same
    ///   key, the counts are added, with the earlier first and the later
    ///   last seen time), its account evidence rows move to the survivor
    ///   (keeping one row of a key both have), its SIDs name the survivor, the
    ///   devices it used count as
    ///   used by the survivor (from the earlier first to the later last time
    ///   where both used one), its logon sessions become the survivor's, every
    ///   evidence row that recorded counting on
    ///   it records the survivor's row instead, so a repeat of an
    ///   observation counted before the merge widens the survivor's logon
    ///   row; its name index and bare-name index entries
    ///   are removed; the survivor keeps its own forms first and adds the
    ///   merged account's, up to 16, widens its first and last seen times,
    ///   has the privileged groups of both, keeps its operator value of the
    ///   privilege or, if it has none, takes the merged account's, keeps its
    ///   kind and kind source and has its revision incremented; the merged
    ///   account is deleted and
    ///   its id becomes an *alias* of the survivor, changed at `now`, and
    ///   every alias that pointed at it points at the survivor.
    ///
    /// An account local to an endpoint has no domain and stays as it is, also
    /// if D equals the endpoint's host name.
    ///
    /// Either way the account's machine account device becomes the device
    /// holding a machine account identifier equal to its new canonical
    /// name, or none. A merge is never undone: changing a mapping to
    /// another realm or removing it leaves every account as it is, and
    /// later observations are named by the new mapping, or as `D\NAME`
    /// again. No device version or device change is written. Both a rename and a
    /// merge are in the change history of the account that is left, where the merged
    /// account's own changes are found too
    /// ([`dai_account_changes`](Self::dai_account_changes)).
    ///
    /// The transaction reads and increments the customer's `dai site policy
    /// guard`, and writes the settings every slot application reads for
    /// update, so an application racing it either commits first and is
    /// renamed or merged, or is applied again under the new mappings: no
    /// `D\NAME` account of a mapped domain is left once both commit. The same
    /// holds for an application of host observations
    /// ([`apply_dai_host_observations`](Self::apply_dai_host_observations)).
    ///
    /// # Errors
    ///
    /// Returns a [`DaiConfigError`](crate::DaiConfigError) inside the error,
    /// changing nothing: `StaleRevision` if `expected_revision` is not the
    /// stored `NetBIOS` revision; `InvalidNetbiosRealm` if an entry's domain
    /// or realm is empty after trimming or contains one of `\`, `@` and
    /// `=`; `DuplicateNetbiosDomain` if two entries have the same domain
    /// once trimmed and uppercased. Returns an error if the database
    /// operation fails.
    pub fn replace_dai_netbios_realms(
        &self,
        customer_id: u32,
        expected_revision: u64,
        entries: &[DaiNetbiosRealm],
        now: i64,
    ) -> Result<u64> {
        self.dai()
            .replace_netbios_realms(customer_id, expected_revision, entries, now)
    }

    /// Returns the configuration epoch of `sensor`, 0 if none was recorded.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_sensor_config_epoch(&self, sensor: &str) -> Result<u64> {
        self.dai().config_epoch(sensor)
    }

    /// Records the hash of the configuration content of `sensor`, and
    /// returns its configuration epoch.
    ///
    /// The hash is opaque: it is only compared with the stored one. If it
    /// differs, or none is stored, it is stored and the epoch incremented.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_dai_sensor_config_hash(&self, sensor: &str, hash: &[u8]) -> Result<u64> {
        self.dai().record_config_hash(sensor, hash)
    }

    /// Deletes the customer's rows from the DAI tables.
    ///
    /// The sensor names it works on are fixed as it starts: `sensors`, the
    /// names the customer's sites list, those the channels of its sites name,
    /// and the customer's sensors per the node table. A name of `sensors` with
    /// no row is not an error; pass the names of the customer's sensors whose
    /// agents a customer data deletion has already removed from the node table.
    /// The names it *owns* are those, except a name that is another customer's as
    /// the method starts: one that the node table shows as a sensor of another
    /// customer or, if no node gives it, whose latest entry in
    /// [`sensor_customers_map`](Self::sensor_customers_map) is another customer's.
    /// That a site of the customer still lists such a sensor makes no difference:
    /// its state stays, and only the customer's own rows of it go.
    ///
    /// It deletes, in this order and in separate transactions: the
    /// observations, the cursors, each together with the observations of its
    /// kind stored meanwhile, the sends, staged parts, sensor
    /// kind receipts, summaries, record gaps, pending observations and earliest
    /// pending slots of the names it owns, each name's resolver point after its pending
    /// observations; the range days of the names it owns, except the late
    /// subnets reported for another customer, and the late subnets reported
    /// for this customer of every other sensor; the sends of other sensors that
    /// were not finished and began while the customer had the sensor, with all
    /// their parts, as told below; the observations, summaries and
    /// pending observations that name this customer of every other sensor, as
    /// one that has moved to another customer, whose earliest pending slots and
    /// resolver point, if it has one, it determines anew in the same
    /// transaction; the sensor kind receipts that name this customer of every
    /// other sensor, found by reading all of them once; every sensor site
    /// history row of the customer, and the sensor state rows of the names it
    /// owns; the customer's address
    /// activity, the times its addresses last sent something, range blocks, range
    /// subnets and ignored ranges; the
    /// customer's devices, device identifiers and device aliases; its
    /// bindings with their reverse index rows, evidence, that of its endpoints
    /// (`dai host evidence`) and the machine accounts of its domain controllers
    /// included, and IP states, one
    /// address at a time, in transactions that read the address's IP state
    /// for update before its bindings and evidence and write it, so a writer
    /// of the address racing the deletion conflicts; its fixed IPs, the times until
    /// which others were fixed,
    /// conflicts, services, software strings, DHCP fingerprints, observed
    /// attributes, device classifications and device changes; its change
    /// feed with the feed's last number; its O20 (ARP) and O37 (neighbor
    /// discovery) counting rows, switch candidates and device creation counts
    /// and the times of the O37 exclusions (its "ARP
    /// exclusion end" rows go with its evidence, and its counts of devices
    /// not created with its counters); then the customer's active query
    /// settings, site settings, IP state, answers and daily counts; its daily
    /// coverage counts and coverage alerts; then, in one transaction, its
    /// settings, check settings, sites with their channels, relay site table,
    /// network-to-site table with its revision, shared IPs with their
    /// candidates, duplicate candidates, site policy guard and recompute
    /// progress, with any
    /// coverage or change feed row an evaluation of the coverage
    /// ([`evaluate_dai_coverage`](Self::evaluate_dai_coverage)) or of the
    /// checks ([`evaluate_dai_checks`](Self::evaluate_dai_checks)) wrote
    /// meanwhile; then the devices that
    /// [`process_dai_endpoints`](Self::process_dai_endpoints) created
    /// meanwhile, and those split from them, until none is left, and after
    /// them every other row of the device tables above and the site policy
    /// guard again, which a split or a merge racing the deletion wrote; then
    /// its pending `NetBIOS` logons, `NetBIOS` realm table with its learned
    /// realms, account aliases, logons, logon sessions in both tables, account
    /// evidence, the devices its accounts used, the members and baselines of its
    /// privileged groups, the accounts of its SIDs, account bare-name and name
    /// index entries, accounts, the changes of the accounts and counters (its
    /// per-server and per-endpoint
    /// account cap counts and creation tallies included), with any account and
    /// session that
    /// [`apply_dai_host_observations`](Self::apply_dai_host_observations)
    /// created meanwhile, which creates none once the settings are gone; then
    /// its host observations, in every state, its recorded addresses without a
    /// site, the unregistered addresses its endpoints reported, its host status, its
    /// host gaps, its domains, its host state tables and the
    /// held parts of host snapshots, and its endpoints' reports, address
    /// periods, rows and hardware index, the MACs they reported, the queued
    /// pairs and those never to be merged without an operator, the `DHCPv6` client
    /// ids (DUIDs) linked to them, what the leases of each DUID showed and the signs of
    /// late Replies, with any
    /// duplicate candidate that the processing of endpoints made meanwhile,
    /// which no observation, snapshot or report adds to once the settings and
    /// sites are gone, nor a split or a merge once the devices are; and last
    /// the newly opened ports its detections recorded, which
    /// [`put_endpoint_detection_event`](Self::put_endpoint_detection_event) records no
    /// more once the settings are gone, its catch-up gaps of every sensor, also one
    /// that belongs to another customer now, with the times in which it had the
    /// sensors it lost, its slots with observations left out, likewise of every
    /// sensor, with the times of the changes about them, and the matches, of devices
    /// and of members of privileged groups, and states of its checks. The approval of
    /// an endpoint stores its VDI state whatever the settings, so the customer's
    /// deletion job, which refuses approvals, is to be created before this is called.
    /// An evaluation racing the transaction that deletes the settings
    /// conflicts with it, and then finds device identification off. A split
    /// ([`split_dai_device`](Self::split_dai_device)) or a merge
    /// ([`merge_dai_devices`](Self::merge_dai_devices)) racing the deletion of
    /// its devices conflicts with it, and then finds them unknown. Every
    /// customer-keyed row is deleted after every sensor-keyed one, so an
    /// application racing the deletion conflicts on the pending observations
    /// it reads. The restore generation, the global active query range guard,
    /// the classification packs and the rest of the recompute, which belong to
    /// no customer, stay. An interrupted call repeated with the same names
    /// removes the rest, and a repeated call after success changes nothing.
    /// Until then, retention finds every observation an interrupted call left.
    ///
    /// **Sends of other sensors.** A sensor can have belonged to the customer and
    /// belong to another one now, and a send names no customer. So this goes by the
    /// customer's data deletion job, whose
    /// [`sensor_periods`](crate::CustomerDataDeletionJob::sensor_periods) tell when
    /// the customer had which sensor. Of each sensor in it that is not one of the
    /// names above, every send is deleted that is unfinished and whose first part
    /// arrived in one of the periods. A send that began at another time stays with
    /// its parts, and can be finished. If the customer still has the sensor by its
    /// last period, and no node gives it to another customer, all its sends are
    /// deleted, like those of the names above. Without a job, only the sends of the
    /// names above are deleted. Once the job is finished, a period without an end is
    /// not used, since the sensor may have been given to another customer since.
    ///
    /// The customer's time series generation policies are left to
    /// [`IndexedTable::remove_customer_policies`](crate::IndexedTable::remove_customer_policies).
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn delete_dai_customer(&self, customer_id: u32, sensors: &[String]) -> Result<()> {
        self.dai().delete_customer(customer_id, sensors)
    }

    /// Returns the DAI restore generation.
    ///
    /// A store that has none gets a random one when it is opened, in a
    /// transaction that reads it for update, so concurrent first reads return
    /// the same value, and a method that writes nothing never draws it. Every
    /// restore of a backup replaces it with a new random one.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_restore_generation(&self) -> Result<u64> {
        self.dai().restore_generation()
    }

    /// Returns the DAI read cursors of the sensors of a `get_dai_cursors`
    /// request at the time `now`, creating the missing ones.
    ///
    /// `sensors` that is exactly `["all"]` stands for every customer sensor;
    /// any other list is answered for its customer sensors only, and the
    /// other names are skipped. For each such sensor and each observation
    /// kind on for its customer (the eight observation kinds that are always
    /// on, and each settable kind the customer has on), an entry holds the
    /// cursor, the read floor and the slots marked for re-extraction with
    /// their marks, ordered by slot start. Entries are ordered by sensor name
    /// and then kind number. A kind the customer has off gets no entry, and
    /// no row is created for it; a stored row of it is kept, untouched.
    ///
    /// `range_days` lists, for each such sensor and each range evidence, the
    /// dates within the 30 days ending with the date of `now`, strictly
    /// after the date of the sensor's first cursor time as this read sees it
    /// (so a sensor whose first cursor row this read creates lists none),
    /// whose end plus 5 minutes plus 1 hour is at or before `now`, and that
    /// carry a recollect mark or have no stored version, including dates
    /// with no range day row. Each entry carries the day's mark and stored
    /// version, both `None` for a date with no row, and they are ordered by
    /// sensor name, then date, then evidence. Listing them writes nothing.
    ///
    /// A missing (sensor, kind) row of a kind that is on is created in the
    /// same transaction, for a disabled customer's sensor too: its read floor
    /// is `now`, or, for an enabled customer, the later of `now` and the
    /// effective enable time of the kind (the later of the kind's
    /// `enabled_at` and the last-enabled time; see
    /// [`dai_settings`](Self::dai_settings)), and its cursor the start of the
    /// slot holding the read floor. While the border of the sensor's last move
    /// to another customer lies after that read floor, both are the border. The
    /// first time a sensor gets cursor rows, `now` is recorded as its first
    /// cursor time. A move of the sensor to another customer sets its existing
    /// rows to the border, with no mark, and its first cursor time to the time
    /// of the move, so no slot, mark or range day from before the move is
    /// listed; see "Moving a sensor to another customer" in the module
    /// documentation of `dai`. The read reads the settings of each customer of the sensors for
    /// update, and, before it creates a row for a customer's sensor, reads
    /// and increments the customer's `dai site policy guard` row, so a
    /// creation racing a settings write that turns device identification or
    /// a kind on or off conflicts with it and is retried. A read that
    /// creates nothing writes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_cursors(&self, sensors: &[String], now: i64) -> Result<DaiCursors> {
        self.dai().cursors(sensors, now)
    }

    /// Returns the first cursor time of `sensor`: the `now` of the cursor
    /// read that created its first cursor row, or `None` if none did.
    ///
    /// It changes afterwards only when the sensor moves to another customer, to
    /// the time of the move.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_first_cursor_time(&self, sensor: &str) -> Result<Option<i64>> {
        self.dai().first_cursor_time(sensor)
    }

    /// Stores one part of a send of DAI observations at the time `now`, in
    /// one optimistic transaction, and returns the outcome with the current
    /// restore generation.
    ///
    /// The checks run in this order:
    ///
    /// 1. If the send (sensor, kind, slot start, `send_id`) is finished under
    ///    the current restore generation, the outcome is
    ///    [`DaiStoreOutcome::Stored`] with the marks it returned, and nothing
    ///    is written. This does not hold for a slot from before the border of
    ///    the sensor's last move to another customer.
    /// 2. If the sensor is not a customer sensor, or its customer has device
    ///    identification off, the outcome is
    ///    [`DaiStoreOutcome::NotCollected`], and nothing is written.
    /// 3. An invalid field is refused with a
    ///    [`DaiBatchError`](crate::DaiBatchError), writing nothing.
    /// 4. If the batch's restore generation, configuration epoch or network
    ///    digest is not the current one, or its slot starts before the border
    ///    of the sensor's last move to another customer, or the sensor has no
    ///    cursor row for the batch kind or the kind of a late slot, the outcome is
    ///    [`DaiStoreOutcome::Resync`], and nothing is written.
    /// 5. If the send has earlier parts whose part count, check values or
    ///    send metadata differ from this part's, the send and its staged
    ///    parts are deleted, and the outcome is [`DaiStoreOutcome::Resync`].
    ///    The numbers of observations left out are among the metadata.
    /// 6. Until the last missing part arrives, the part is staged and the
    ///    outcome is [`DaiStoreOutcome::Staged`].
    /// 7. The last missing part finishes the send: its observations are
    ///    filtered and stored, the catch-up skip, the re-extract mark, the
    ///    cursor (with the record that a send of the batch kind has finished
    ///    since the cursor row was created), the catch-up gaps, the record of
    ///    what the agent left out of the slot, the late-slot marks and the sensor's
    ///    state are updated, and the outcome is [`DaiStoreOutcome::Stored`]
    ///    with the marks assigned to the late slots. An observation of a slot
    ///    that started more than 7 days before `now` widens the summary
    ///    instead of a per-slot row, first folding into it the slot's
    ///    per-slot row that retention has not folded yet. A stored row of
    ///    another customer is replaced and not merged with.
    ///
    /// A late slot from before the border of the sensor's last move to another
    /// customer gets a mark in the answer too, but neither the mark nor the delay
    /// is stored, so no cursor read lists it. A last record time from before that
    /// move is ignored. See "Moving a sensor to another customer" in the module
    /// documentation of `dai`.
    ///
    /// Observations that differ only in the channel they name, or in whether they
    /// name one, are stored apart, on every path. Each is stored, and its address
    /// activity recorded, at the site its channel had at the slot start, or that
    /// of the sensor if it names none or one that no site listed then; see
    /// "Channels of observations" in the module documentation of `dai`.
    ///
    /// An `IpActivity` with the side `Client` and a `Service` tell that their address sent
    /// something itself. The latest time of it is kept for the address, its site and the
    /// sensor, by which the check
    /// [`DeviceSilent`](crate::DaiDeviceCheck::DeviceSilent) goes, and a send writes it at
    /// most once. If the send moves the last record time of the sensor forward by more than
    /// an hour, the time in between is stored as a record gap in the same transaction. See
    /// "Silent devices" in the module documentation of `dai`.
    ///
    /// A send with a number of observations left out above 0 is stored as any other,
    /// and what it left out is recorded with the slot, unless the customer has the kind
    /// off. If `left_out` is above 0, the customer's change feed can get an
    /// [`ObservationsLeftOut`](crate::DaiFeedChange::ObservationsLeftOut) in the same
    /// transaction. See "Observations left out" in the module documentation of `dai`.
    ///
    /// Finishing a send filters out, one at a time, each observation whose
    /// body variant is not of the batch kind; whose first or last seen time,
    /// or the `time` of a `DhcpLease`, `RadiusSession` or `Dhcpv6Lease`, is
    /// outside the slot; or that has a string field, a byte field
    /// (`Vec<u8>`) or an element of a string list longer than 512 bytes, or a
    /// channel whose input port is. If
    /// the batch kind is a settable kind the customer has off when the send
    /// finishes, every observation of the send is filtered out, and nothing
    /// of it is stored or applied; the send is otherwise handled as any
    /// other. Every filtered observation counts in the date's
    /// filtered-at-receipt count, and the warnings logged name the sensor,
    /// the kind number and the slot, never a value of the body or the channel.
    ///
    /// The method reads the customer's `dai site policy guard` row for update
    /// before it reads the settings, the configuration epoch, the sites or
    /// the networks, so a store racing a configuration write of the customer
    /// conflicts with it and is checked again.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and writing nothing, a
    /// [`DaiBatchError`](crate::DaiBatchError) if `slot_len_secs` is not 300,
    /// `slot_start` or a late slot's start is not a multiple of 300 seconds,
    /// `part_count` is 0, `part` is not below `part_count`, or
    /// `counted_from` is outside the slot. Returns an error if the
    /// customer's networks cannot be encoded, if an enabled customer has no
    /// default site, or if the database operation fails.
    pub fn store_dai_observations(
        &self,
        batch: &DaiObservationBatch,
        now: i64,
    ) -> Result<DaiStoreOutcome> {
        self.dai().store_observations(batch, now)
    }

    /// Makes the next step of `run`, and returns whether the run is finished.
    ///
    /// A run applies the DAI retention rules below, in their order, at the time
    /// given to [`DaiRetentionRun::new`], in every step. The caller makes a new
    /// run periodically and calls this until it returns `true`; a further call
    /// does nothing and returns `true` again. A run is used with one store only.
    ///
    /// # Steps
    ///
    /// A step is short, so that a caller that shares the store under a lock holds
    /// it for a short time only. Other callers get their turn only if the caller
    /// releases the store between two steps. A step
    ///
    /// - folds at most 25,000 old observations, all of one sensor and kind;
    /// - or visits at most 200,000 observation summaries and deletes at most
    ///   50,000 of them;
    /// - or visits at most 100,000 of the times of what addresses last sent and deletes
    ///   at most 10,000 of them;
    /// - or applies one of the other rules, or a group of them, as a whole.
    ///
    /// It commits in several transactions, each row's change atomic. Where the
    /// next step goes on is kept in `run` and not stored. If the process ends, or
    /// `run` is dropped, a new run does what is left.
    ///
    /// Between two steps, and in other threads during one, the store can be used
    /// as at any other time, also by another run:
    ///
    /// - **Reading.** Only storing, folding and deleting observations reads the
    ///   per-slot observations and the summaries. So a run that is half done
    ///   changes no answer of coverage, checks, duplicate candidates, the
    ///   recompute or a preview by it.
    /// - **Storing.** What was stored for one slot is always in exactly one of the
    ///   two tables: an observation of a slot older than 7 days goes into the
    ///   summary, together with the row of its slot if there still is one.
    /// - **Deleting and moving.** A row that is gone when its turn comes is passed
    ///   over, and no summary is written for it. The customer of a sensor is
    ///   looked up in the transaction that deletes.
    /// - **Saving settings.** The history periods are those of the first step. A
    ///   save during the run counts from the next run.
    /// - **Restoring.** If a restored database was put in place, whether or not the
    ///   restore then returned an error, an unfinished run starts from the
    ///   beginning with the next step and reads the periods again. A finished run
    ///   stays finished.
    /// - **Time.** What becomes old during the run is left to the next one.
    ///
    /// # Rules
    ///
    /// The *history period* of a customer is its
    /// [`DaiSettings::history_retention_days`], 180 days without stored
    /// settings, whether device identification is on or off. A row belongs to
    /// the customer in its key, as a catch-up gap and a slot with observations left out
    /// do, whoever has the sensor now.
    /// A summary has only a sensor in its
    /// key and belongs to the sensor's current customer; if the sensor has none,
    /// or two customers have its name, the period is 180 days.
    ///
    /// Below, `now` is the time of the run, and ages count from it.
    ///
    /// It folds the per-slot observations whose slot started more than 7 days
    /// ago into the summaries, those of each channel apart, and never merges
    /// those of two customers: a summary of another customer is replaced, but one of
    /// the sensor's current customer stays and the observation of an earlier one is
    /// dropped; deletes the pending observations whose
    /// slot started more than 30 days ago, counting each as not applied for
    /// the customer it belongs to, and, in the transaction that deletes a
    /// sensor's expired pending observations, recomputes its earliest
    /// pending slots and rewrites its resolver point, if it has one, as
    /// [`apply_dai_slot`](Self::apply_dai_slot) computes it; deletes the
    /// sends created more than one day ago, finished or not, with their
    /// staged parts; removes the re-extract marks whose slot started more
    /// than 30 days ago; and deletes the summaries and address activity last
    /// seen, the times of what addresses last sent, and the catch-up gaps, the slots with
    /// observations left out and the times
    /// in which a customer had a sensor it lost that ended, longer ago than the history
    /// period, the times of the last changes about observations left out that are older
    /// than 24 hours, the record gaps that ended more than 365 days ago, the longest
    /// history period, and the counters (the per-server and per-endpoint refused
    /// account creations, the logons not counted for want of a device and the
    /// numbers of the ranges of `dai host ranges` included), range blocks, range
    /// subnets and range days
    /// dated more than 30 days before the date of `now`, and the per-server and
    /// per-endpoint account creation tallies of the days before it. Ignored
    /// ranges stay.
    ///
    /// It deletes the host observations received more than 7 days ago, in any
    /// state and whatever their slot, except the ends of logons that have
    /// waited for no more than 24 hours, and the host gaps that ended and the
    /// rows of `dai domains` whose time is longer ago than the history period.
    /// No host observation is folded into a summary, and deleting an unapplied
    /// one counts nowhere. It also deletes the held parts of the host snapshots
    /// that were not complete 10 minutes after their first part arrived,
    /// the addresses without a site last recorded more than 24 hours ago, and the
    /// rows of `dai host ranges` dated more than 14 days before the date of `now`. The
    /// host status, the stored host state tables and the network-to-site table
    /// have no age limit.
    ///
    /// It deletes the periods in which an endpoint reported an address 30 days
    /// after their last time, and the rows of the MACs an endpoint reported whose
    /// last time is longer ago than the history period. It also deletes the
    /// `DHCPv6` client ids (DUIDs) linked to an endpoint whose time of last use is
    /// longer ago than the history period, whether or not they overlap, and the signs
    /// of late `DHCPv6` Replies 30 days after they were written. What the leases of a
    /// DUID showed of a device is deleted 30 days after the last slot in which they did,
    /// when it can support no duplicate candidate any more. The other rows of an
    /// endpoint stay as long as the endpoint, also with device identification off.
    ///
    /// Active query answers last seen and IP states last queried longer ago
    /// than the history period, and active query daily counts dated more than
    /// 30 days before `now`'s UTC date, are deleted, including those of removed
    /// sites and disabled customers. Daily coverage counts dated 30 days or
    /// more before that date are deleted likewise, which keeps the 30 dates
    /// [`dai_coverage`](Self::dai_coverage) reads.
    ///
    /// Then, for the device tables, it:
    ///
    /// 1. deletes the O20 (ARP) and O37 (neighbor discovery) state that is no
    ///    longer read: the IP
    ///    addresses of each (site, MAC, VLAN) counting row last seen more
    ///    than 24 hours before `now`, and a row with none left; the switch
    ///    candidates written more than 1 hour before `now`; and the device
    ///    creation counts of the UTC hours before the hour of `now`; and
    ///    deletes the exclusions of O37 whose latest time is longer ago than the
    ///    history period;
    /// 2. gives every binding with no end whose last strong evidence time
    ///    plus inactivity time is before `now` that time as its end, marked
    ///    estimated (a rule applying an observation timed before it treats
    ///    the binding as it did before the end was written);
    /// 3. makes every active device holding a MAC, an operator asset id, an
    ///    endpoint id or a hardware identifier of an endpoint
    ///    last seen more than 90 days ago "not seen", with one change entry
    ///    of source expiry; a device no observation has applied to yet, as
    ///    one an import created, has no last seen time and counts from its
    ///    creation, until the first observation applied to it sets its
    ///    first and last seen times and makes it active; a hidden device
    ///    stays hidden. Then it takes each endpoint that is a VDI and whose
    ///    latest report is older than the history period off its device, with
    ///    one change entry of source expiry, and forgets that an operator
    ///    placed it: a VDI that is reset at each start leaves a new endpoint id
    ///    behind every time;
    /// 4. deletes, when their time is longer ago than the history period: the
    ///    ended bindings (by end) with their reverse index rows; the times until
    ///    which addresses were fixed for devices an import took them from; the evidence
    ///    (by last seen), except binding evidence and "ARP exclusion end" rows
    ///    at or after the start of a stored binding of its (site, IP) that has
    ///    no end or ended within the period, which a recomputation may still
    ///    replay; the reports of endpoints and the machine accounts of domain
    ///    controllers in `dai host evidence` (by last time),
    ///    except those that reach the start of such a binding; the device aliases (by the time they became one); the device
    ///    changes (by time); the conflicts, in any state (by last time); the
    ///    services and software strings, DHCP fingerprints and observed
    ///    attributes (by last seen); the IP states (by the time of their order
    ///    key); and the earlier owners of an identifier (by the time the
    ///    identifier left them), except one whose device still has a stored
    ///    binding with that identifier as its evidence identifier, as one made through
    ///    a DUID linked to an endpoint has the id of that, or started by
    ///    evidence for which the endpoint of that identifier was chosen;
    /// 5. ends the DHCP server flag of every device last seen as a DHCP server
    ///    longer ago than the history period, and then removes the names of
    ///    every source except operator last seen longer ago than it, each with
    ///    one change entry of source expiry per device; a name an operator set
    ///    never expires;
    /// 6. deletes the changes of the change feeds recorded longer ago than the
    ///    history period, whenever they were observed; the last number of each
    ///    customer stays (see [`dai_change_feed`](Self::dai_change_feed)), and the
    ///    newly opened ports of detections that are older than it.
    ///
    /// The services, software strings, DHCP fingerprints and observed
    /// attributes are deleted device by device, the fingerprints of a MAC
    /// with the device that holds it. A row is checked again in the
    /// transaction that deletes it, so one seen again meanwhile stays. The
    /// same transaction computes the device's [`DaiDeviceClassification`]
    /// without the rows it deletes, at `now`, so the run can change a
    /// device's version: a change of an inferred value is one version step
    /// and one change entry of source expiry. The DHCP server flag is an input
    /// like these: it ends device by device too, checked again in its
    /// transaction, which computes the classification without it, so the role
    /// that rests on it ends in the same change entry. Seen as a DHCP server
    /// again, the device gets both back. The classifications themselves never
    /// expire.
    ///
    /// Daily IP OS-family sets expire when their UTC date is more than seven
    /// days before the UTC date of `now`. Open shared-IP candidates expire when
    /// their last date is more than thirty days before that date. Dismissed
    /// candidates expire only when their first dismissal time is more than
    /// 365 days before `now`, regardless of their observation dates. Each row is
    /// checked again within its deletion transaction against concurrent writes.
    ///
    /// Duplicate candidates dismissed more than 365 days before `now` are
    /// deleted the same way, after which a run may raise the pair again; open
    /// ones stay (see
    /// [`find_dai_duplicate_candidates`](Self::find_dai_duplicate_candidates)).
    /// The pairs queued to be merged without an operator, and those never to be,
    /// are deleted when a device of them no longer exists, and never for their age.
    ///
    /// Devices, identifiers (including the ownership history of a MAC an
    /// import removed from its device) and fixed IPs are never removed by
    /// retention.
    ///
    /// Then it deletes the pending `NetBIOS` logons whose slot started more
    /// than 1 hour 10 minutes ago, and the learned (`NetBIOS` domain, realm)
    /// pairs last seen longer ago than the history period, with the realms row
    /// of a domain left with neither an operator mapping nor a learned realm;
    /// operator mappings are never deleted by retention (see
    /// [`dai_netbios_realms`](Self::dai_netbios_realms)).
    ///
    /// Then it deletes the account bindings and device account sessions that
    /// ended, and the RADIUS session state whose latest record is, longer ago
    /// than the history period, and gives each of the first two with no end
    /// whose last record plus inactivity time has passed that time as its end,
    /// marked estimated.
    ///
    /// Then, for the account tables, it deletes the logons dated more days than
    /// the history period before the date of `now`, the account evidence whose
    /// time is longer ago than the period, each logon session, in both tables, that
    /// started longer ago than it, each account alias that both was
    /// changed longer ago than the period and points at an account last seen
    /// longer ago than it (or at none), so an alias lasts at least the period
    /// after the merge that made it and as long as later evidence keeps its
    /// account seen, each `dai account devices` row whose last time is longer
    /// ago than the period, so that the account's next use of the device is a
    /// first use again, each member of a privileged group removed more than 30 days ago
    /// that no usable group table of a present or past domain controller of its domain,
    /// not denied, still has, each account change whose time is longer ago than the
    /// period, each row of `dai account sids` whose time is longer ago than
    /// the period and whose SID is no current member of a privileged group, and then each
    /// account last seen longer ago than the period that is in no privileged group and
    /// that no logon, logon session, account evidence row, alias,
    /// `dai account devices` row, account binding, device account session or match of
    /// `PrivilegedGroupAdded` refers to, with its
    /// canonical name and bare-name index entries, its SIDs and its changes. A current
    /// member of a privileged group is never deleted. An account a row still
    /// refers to stays, and one whose alias this run deleted goes in the same
    /// run when nothing else refers to it. A step that changes a binding or
    /// evidence row reads the address's IP state for update first and writes it
    /// back.
    ///
    /// Conflicts stored by the releases from 0.69.0 on that had no conflict
    /// id and state are not converted, and not deleted here either. While one
    /// is left, of whichever customer, every run fails when it comes to the
    /// conflicts, and does nothing of what follows them for any customer. For
    /// the customer that has it, merges of devices,
    /// [`dai_conflicts`](Self::dai_conflicts) and the application of an
    /// observation that clashes over the same account fail too. Deleting those
    /// rows of the `dai conflicts` table once, when updating, resolves this.
    ///
    /// # Errors
    ///
    /// Returns an error if the settings or a conflict of any customer are
    /// stored in the earlier form, or if the database operation fails.
    ///
    /// What the step committed before stays. The next step of the same run
    /// repeats at most the transaction that failed and the search after it, and a
    /// rule applied in one step from its beginning; a new run finds what is left,
    /// too. The first step reads the history periods before anything else: if it
    /// cannot, nothing is folded or deleted.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn apply_dai_retention_step(&self, run: &mut DaiRetentionRun) -> Result<bool> {
        self.dai().retention_step(run, self.states.reopens())
    }

    /// Applies up to `max_count` of the pending observations of `sensor`'s
    /// slot starting at `slot_start`, in apply order, and returns the
    /// sensor's resolver point.
    ///
    /// [`DAI_APPLY_DEFAULT_MAX_COUNT`](crate::DAI_APPLY_DEFAULT_MAX_COUNT)
    /// is the default `max_count`. In one optimistic transaction, retried
    /// from the start on a commit conflict, it applies the observations by
    /// the rules below, deletes them, recomputes the earliest pending slot of
    /// each (sensor, kind) it took observations of, and sets the sensor's
    /// resolver point: the earliest slot start among its remaining pending
    /// observations of any kind, or `None`, "caught up", if none remain. The
    /// resolver point is written even when nothing was applied, so a caller
    /// can call again for the sensor until it is caught up. `now` is used
    /// for the date of a counter and as the computation time of the device
    /// classifications it computes; change entries carry the time of the
    /// observation instead.
    ///
    /// The rules read only the pending observation (body, first seen, last
    /// seen), so the observations of a slot already folded into the
    /// summaries apply too. The customer is the sensor's current customer;
    /// the pending observations of a sensor that is not a customer sensor
    /// are deleted unapplied with a warning, and so are those of an earlier
    /// customer of the sensor. The customer's settings are
    /// read at apply time and apply to this application only; device
    /// identification being off does not stop it.
    ///
    /// - **Order.** Observations apply by order key (time, rank, identifier
    ///   hash): the time is the body `time` for O1, O27 and O31 and the first seen
    ///   time otherwise; O1 messages rank DECLINE, RELEASE, ACK, INFORM ACK, and
    ///   the other kinds after them by kind number. Those of one order key, which
    ///   differ only in channel, apply without a channel first and then by input
    ///   port, the untagged channel before the tagged ones. So the result does
    ///   not depend on how the slot is split over calls.
    /// - **Site.** An observation's site is, at the slot start, that of the
    ///   channel it names, or the sensor's site if it names none or one that no
    ///   site listed then. One call can apply observations at several sites; each
    ///   has its own addresses, bindings and evidence. A relayed O1 (a `giaddr` that is not unspecified) takes the
    ///   relay site table's entry for its `server_ip` and `giaddr`, else,
    ///   for a customer that is not multi-site, the site just described; a
    ///   multi-site customer without an entry does not apply it and counts it
    ///   as relay DHCP whose site could not be determined. A customer without
    ///   a default site does not apply it and counts it as not applied.
    ///   A relayed O31 (`link_addr` set and not unspecified) uses the same
    ///   lookup with (`server_ip`, `link_addr`) and the same missing-entry
    ///   rule. A multicast O31 `server_ip` never matches a relay entry.
    ///   An unrelayed O31 uses the site just described; an address record writes
    ///   evidence at the determined site, and a prefix writes no evidence.
    /// - **Evidence.** Every O1, O4 and O5 applied is indexed at its site and
    ///   IP, and so is every O20 and O37 at its `ip`, every O27 at every IP its generation has bound and at its
    ///   `framed_ip` when set, every O31 of an address (with no `prefix_len`) at its `ip` and
    ///   every O6 that matches an account (see **Accounts**) at its
    ///   `client_ip`;
    ///   the same observation applied again (stored again with a filled
    ///   value or wider times, or from another sensor or channel of the site) merges
    ///   into the evidence of its slot, kind and identifier hash and changes
    ///   no binding, except that an O20 or O37 whose merged times widen extends
    ///   what it bound as a replay of the merged row would.
    ///   With evidence that carries a MAC is stored whose it is, decided when it is
    ///   first applied, if endpoints of several devices reported the MAC. Below, "the
    ///   device holding the MAC" is the device of the evidence that this gives, but
    ///   for the creation of a device, evidence aging and the confirmation of the MAC;
    ///   and evidence of which it could not be decided extends only bindings started
    ///   by such evidence, and those no other. "MACs several devices share" in the
    ///   module documentation of `dai` has the rules.
    ///   Evidence that carries a MAC an endpoint had confirms the reports of that
    ///   endpoint stored before it, and has the bindings of its address derived
    ///   again if there are any; see "Addresses endpoints report" in the module
    ///   documentation of `dai`.
    /// - **Bindings.** O1 ACK, RELEASE and DECLINE, a verified O4, O20, non-VPN O27,
    ///   O31 address records and O37 are binding evidence, the only observations that
    ///   start, extend or
    ///   close bindings. The reports of endpoints do so too
    ///   ([`process_dai_endpoints`](Self::process_dai_endpoints)). A binding's evidence kind is that of the strongest
    ///   evidence holding it: an O1 (DHCP) binding is *strong* (as are the
    ///   RADIUS and `DHCPv6` kinds), an O20 (ARP) or O37 (neighbor discovery)
    ///   binding is weak. An ACK whose
    ///   `chaddr` is a MAC (6 bytes, not all `00` or `FF`, group bit 0)
    ///   creates the MAC's device if no device holds it, extends that
    ///   device's open strong binding at the address, or closes the open
    ///   binding (another device's, or the device's own O20, O37 or self-report
    ///   binding) and starts its own, with its `server_id` and an inactivity time fixed
    ///   from its `lease_secs` and the settings; an ACK with any other
    ///   `chaddr` closes the open binding. RELEASE and DECLINE close the open
    ///   binding with their MAC and `server_id`. Past its last strong
    ///   evidence time plus inactivity time a binding counts as ended.
    /// - **O31 (`DHCPv6`).** The positive-lifetime Reply address records of one
    ///   DUID and IAID at a site and address are a lease, whose device is decided
    ///   once: it is the existing holder of `duid_mac` at body `time`, else that of
    ///   the endpoint the DUID is linked to, if there is one and the DUID does not
    ///   overlap, else the one neighbor discovery (O37) shows during the lease, which
    ///   can also be applied later. None of these creates a device or identifier. What
    ///   decided is stored with the Reply when it is first applied, and later Replies
    ///   of the lease take it over. If the lease turns out to have ended before the O37
    ///   that decided, it is decided anew. "`DHCPv6` leases" in the module documentation of
    ///   `dai` has the rules. One without a device by its MAC that is applied 15 minutes
    ///   or more after its time leaves a sign for the processing of endpoints, see
    ///   "DUIDs of endpoints" there.
    ///   A positive-lifetime Reply address record with a device extends the device's
    ///   open O31 binding, otherwise closes any open binding and opens an O31
    ///   binding by the MAC or the endpoint, with no `server_id` and inactivity
    ///   computed as
    ///   for an O1 ACK with lease length `valid_lifetime`. A binding whose device
    ///   neighbor discovery showed is extended only by a Reply that rests on the same
    ///   MAC so, and such a Reply extends no other. Each Reply stores
    ///   its DUID and IAID on that binding. A zero-lifetime Reply, Release or
    ///   Decline closes only an open O31 binding matching that latest DUID
    ///   and IAID, with an observed end, even without a device. Positive
    ///   Replies touch the device at body `time`, without confirming the MAC
    ///   or aging identifiers. Without a device they close only an open O31 binding
    ///   of another DUID or IAID, as the server gave the address away.
    ///   A prefix Reply instead attaches an observed `Dhcpv6Lease` attribute
    ///   through (site, prefix IP) and touches the device, opening no binding.
    ///   Its key hashes (DUID, IAID, prefix IP, prefix length), keeping one row
    ///   per device and prefix across renewals and merges, widening seen
    ///   times and keeping the body and attachment of the latest body `time`.
    ///   Prefix records never change bindings, and go by the MAC only.
    ///   Attributes retain the existing
    ///   retention by the customer's history period, erase and split rules and
    ///   do not classify devices.
    ///   Late address records replay all binding evidence at their site and
    ///   IP in time order, as late O1 records do; every other recomputation
    ///   replays O31 too. Replay goes by the stored decisions and makes none, resolves
    ///   the ownership of the MAC, or of the stored
    ///   endpoint, at body `time`, creates
    ///   and touches no device, and gives a binding the inactivity stored with its
    ///   Reply, by `valid_lifetime` and the settings of when that was first applied.
    /// - **O20 (ARP).** An O20's time is its first seen time, which decides
    ///   the device holding its MAC, the binding open at its site and `ip`,
    ///   where a binding it opens starts and when one it closes ends; a
    ///   binding it opens or extends takes its last seen time as its last
    ///   strong evidence time. It is applied as follows.
    ///   - *Exclusion.* An O20 whose MAC is a virtual router MAC (VRRP
    ///     `00:00:5e:00:01:xx` and `00:00:5e:00:02:xx`, HSRP
    ///     `00:00:0c:07:ac:xx`, `00:00:0c:9f:fx:xx` and, for `IPv6`,
    ///     `00:05:73:a0:0x:xx`) or not a unicast MAC
    ///     (6 bytes, not all `00` or `FF`, group bit 0) is excluded. Every
    ///     other O20 adds its `ip`, with its last seen time, to the IP
    ///     addresses of its (site, MAC, VLAN), a missing VLAN being a value of
    ///     its own; it is excluded when 16 or more distinct addresses of that
    ///     row were last seen within the 24 hours up to its last seen time,
    ///     itself included. The O20 that raises that count from below 16 to
    ///     16 or more closes, at its time, every O20 binding of its MAC open
    ///     then at any IP address of the site, with an estimated end that
    ///     still ends it, and writes an "ARP exclusion end" evidence row,
    ///     holding the MAC and the evidence key that O20 had when the row was
    ///     written (a record only: a later merge into that O20's row moves it
    ///     to another key), at each address where it closed one. Once the
    ///     count is below 16 again, later O20 of the MAC are evidence again;
    ///     a binding an exclusion closed is never reopened. An excluded O20 keeps its evidence row and creates,
    ///     opens, extends or switches nothing, and changes no switch
    ///     candidate.
    ///   - *Device.* An O20 that is not excluded applies to the device
    ///     holding its MAC at its time. If none does, it creates one holding
    ///     the MAC from its time, last confirmed then, unless 200 devices were
    ///     already created from O20 and O37 in the site in the UTC hour of `now`;
    ///     past that cap it creates no device, binds nothing and counts one
    ///     device not created for the date of `now`. An O20 changes no other
    ///     last confirmed time and runs no evidence aging.
    ///   - *Binding.* With no binding open at the address, it opens an O20
    ///     binding of the device by its MAC, with no `server_id` and the
    ///     no-lease inactivity time. It extends the device's own open O20
    ///     binding, and closes its own open self-report binding and opens an O20
    ///     binding. An open strong binding stays as it is: the device is
    ///     touched if it is the device's, and nothing happens if it is
    ///     another device's. Another device's open O20 or self-report binding is
    ///     switched only by the switch rule. Where a report of an endpoint starts,
    ///     or evidence with a MAC that several devices shared is, at or before the
    ///     O20, the stored O20 rows decide it, as "Addresses
    ///     endpoints report" in the module documentation of `dai` says.
    ///     Otherwise the address's switch candidate is set to
    ///     the O20's MAC and slot unless it already holds that MAC; when it
    ///     holds the MAC from a different slot, the open binding is closed
    ///     at the O20's time and an O20 binding of the device opened then,
    ///     and the candidate is cleared; an O20 of the bound device last
    ///     seen at or after the candidate was written clears it, even one
    ///     merged into an earlier evidence row, while one the candidate is
    ///     newer than, such as an unchanged re-send, leaves it; a candidate
    ///     written more than 1 hour before an O20's time counts as absent.
    ///     The device is touched whenever it is bound or its binding is
    ///     extended.
    ///   - *Recorded decisions.* The first application of an O20 records in
    ///     its evidence row whether it was excluded (virtual MAC or
    ///     threshold), not bound because of the cap, and whether it switched
    ///     a binding. The same O20 applied again (re-sent, or from another
    ///     sensor or channel of the site) keeps that record and acts by it, deciding
    ///     nothing again and creating no device, except that a recomputation
    ///     decides a switch again, and records it, where the stored rows
    ///     decide it; if the merge makes its last
    ///     seen time later and its MAC was counted, that later time goes to
    ///     its counting row, without deciding anything from the count. The
    ///     MAC owner is still touched when a shared-IP declaration suppresses
    ///     its binding, including on repeated evidence. Shared-IP suppression
    ///     uses the O20's first seen time: if that precedes a declaration,
    ///     its merged last seen time still supplies `last_strong`, even across
    ///     the declaration, but the binding ends at the declaration time.
    ///     Repeated application and replay follow the same rule.
    ///     The 16 addresses, 24 hours, 200 devices per hour, two slots and 1 hour
    ///     are fixed, not settings.
    /// - **O37 (neighbor discovery).** An O37 ties an `IPv6` address to a MAC. A
    ///   `Claimed` one is applied as an O20 is, with O37 bindings in place of O20 ones,
    ///   except that a single one replaces another device's tentative binding. A
    ///   `Confirmed` one extends an O37 binding of its device, closes another
    ///   device's tentative one, and opens a binding only where the last one was its
    ///   device's and ended by inactivity or after an earlier one from another slot. A
    ///   `Tentative` one extends an O37 binding of its device and else opens a
    ///   tentative binding where none is open. Neither replaces a self-report
    ///   binding. An O37 also shows the device of a `DHCPv6` lease that nothing else
    ///   gives one, for the Replies before it too, and a second `Claimed` of another
    ///   device takes such a lease; see **O31**. The O37s of a MAC are excluded from 64
    ///   distinct addresses on, counted apart from those of O20, and the time of each
    ///   exclusion is stored. It ends the bindings of the leases an O37 of the MAC showed
    ///   the device of too.
    ///   Devices are created under the cap O20 and O37 share, and those not created are
    ///   counted together. "Neighbor discovery" in the module documentation of `dai`
    ///   has the rules, and what is recorded in the evidence row.
    /// - **Late evidence.** Binding evidence earlier in order than the latest
    ///   applied at its address recomputes that address's bindings from the
    ///   binding in effect at its time, replaying the stored evidence, the
    ///   "ARP exclusion end" rows and the reports of endpoints, so the bindings equal those of applying
    ///   everything in order under the identifier ownership history. A late
    ///   O20 or O37 is decided in its place in that replay. The replay acts by the
    ///   decisions each O20 and O37 recorded, but for the switches the stored rows
    ///   decide, and by the endpoints chosen for shared MACs and what is stored of the
    ///   device of `DHCPv6` leases, never
    ///   deciding again from the current
    ///   counting rows or switch candidates, binds with the device holding
    ///   the MAC at the O20's or O37's time, and changes no device and no O20 or O37
    ///   state;
    ///   each "ARP exclusion end" row closes, with an estimated end, the
    ///   open O20 or O37 binding, by its kind, of its MAC, after every observation of
    ///   its time,
    ///   so a binding opened at that time is closed as the crossing closed
    ///   it.
    /// - **Evidence aging.** An ACK whose MAC was last confirmed more than the
    ///   evidence aging time before it moves the MAC to a new device, unless
    ///   its device has an operator asset id, an endpoint id or a hardware
    ///   identifier of an endpoint, or is confirmed.
    /// - **Other kinds.** An INFORM ACK confirms the open binding of its MAC, and
    ///   touches and names its device, or that of the endpoint chosen for a shared
    ///   MAC.
    ///   O4, O5, O3, O7, O8 and O22 act only on the device of the one binding
    ///   in effect over their whole first-to-last-seen range: they confirm
    ///   it, and a verified O4, when that binding's evidence kind is
    ///   `DhcpLease`, `RadiusSession`, `Dhcpv6Lease` or `EndpointReport` (never
    ///   `ArpPair` or `NeighborDiscovery`, nor for a `Dhcpv6Lease` whose device neighbor
    ///   discovery showed),
    ///   attaches its machine account (or records a conflict if another
    ///   device holds it, see below) and moves the binding's last strong
    ///   evidence time, alike when applied and when a recomputation replays
    ///   it; O3 sets
    ///   the DHCP server flag, or, if it is set, only moves forward the time the
    ///   device was last seen as a DHCP server, O7 widens a
    ///   service, O8 a software string and O22 adds a DNS name. None of them
    ///   creates a device or a binding.
    ///   A verified O4 spanning a shared-IP declaration uses binding coverage
    ///   up to the declaration and keeps the binding end capped there.
    ///   If its interval overlaps a declared interval without a covering
    ///   binding, it still confirms an already-owned machine-account identifier
    ///   and touches its device; it attaches no unowned identifier and extends
    ///   no binding.
    /// - **Conflicts.** A verified O4 whose machine account another device
    ///   holds creates a conflict between the holder and the device of its
    ///   binding: open, with a new random id and the O4's first and last seen
    ///   times. If the account has a conflict, its times are widened; if that
    ///   lacks one of the two devices, the device is added, the conflict
    ///   becomes open, whatever its state was, and its version rises. The
    ///   replay by a recomputation records no conflict.
    /// - **RADIUS sessions (O27).** The session key includes customer, site,
    ///   NAS IP, NAS id (including empty), session id and generation. Records
    ///   are ordered by body time. A Start after a Stop begins a generation;
    ///   a late earlier Start belongs with that Stop. Late records repartition
    ///   affected generations by time, including earlier generations. At most
    ///   64 MAC, IP or account transitions belong to a generation: the next
    ///   transition closes it with estimated ends and the following record
    ///   begins another. A missed Start opens at the first Interim. A Stop-only
    ///   generation creates its account but makes none of the three products.
    ///   A Stop closes all products regardless of its Framed-IP. Without a
    ///   Stop, inactivity ends each product at the last record plus the
    ///   customer's no-lease inactivity time, estimated; a later record opens
    ///   another interval. Gaps between records follow the same rule, and
    ///   session state retains the intervening confirmations needed to
    ///   reproduce continuous intervals and gaps during re-derivation.
    ///   - *Classification.* A MAC-shaped user, or a user equal to the calling
    ///     station after trimming, ASCII case folding and removing MAC
    ///     separators, is MAB and makes no account products. Port type 5
    ///     (Virtual) or an absent calling MAC is VPN: with Framed-IP it makes
    ///     only an account binding. Other records are 802.1X: with Framed-IP
    ///     they bind the calling MAC's device, using the ACK identifier steps,
    ///     and open account bindings and device account sessions. A locally
    ///     administered MAC never creates a device, including by aging; without
    ///     an owner it makes only an account binding. Without Framed-IP, only
    ///     a device account session is made, once a device holds the MAC; later
    ///     Interims and Stops check again, starting it at the session start.
    ///     After an explicit Stop, later IP-less Stops and Interims preserve
    ///     the completed device account interval without opening another.
    ///     A new Start opens a new generation.
    ///     Every application uses identifier owner history at record time,
    ///     including replay. Applied devices are touched at record time; O27
    ///     never attaches a machine account identifier.
    ///   - *Transitions.* Device bindings follow (IP, device), account bindings
    ///     (IP, account), and device account sessions (device, account). A
    ///     changed key closes the old interval at record time. Another or
    ///     absent Framed-IP releases the previous address without reopening it.
    ///     An ACK replaces even its own device's O27 binding with O1, carrying
    ///     its server id and inactivity. O27 over its own device's O1 or O31
    ///     binding touches only the device, leaving that binding's last strong
    ///     time unchanged, while still making account products. O27 replaces
    ///     O20, O37 and self-report bindings. Between different devices the later strong
    ///     evidence wins;
    ///     displacement also closes the session's account binding there, and
    ///     the next session record may reopen both. A Stop never closes O1.
    ///     If sessions produce the same address/start key for a device binding
    ///     or account binding, the later replayed record owns the row; the
    ///     displaced session cannot extend or close it.
    ///   - *Evidence and replay.* Every record is indexed at every IP the
    ///     generation has bound, with earlier kept records copied to a newly
    ///     bound address. IP-less records and Stop-only records participate.
    ///     Non-VPN O27 is binding evidence by its own fields, even without a
    ///     device or address at first application. VPN records are replayed for
    ///     their account bindings. Late session or address evidence, and device
    ///     splits, replay all indexed evidence in time order, retaining O1
    ///     evidence and reconstructing the account products too. IP-less
    ///     device account sessions are derived from session state. Replays
    ///     create no device or account and consume no creation cap. The account
    ///     is the immutable first-application decision (including no account),
    ///     resolved through later account merges. Device ownership is evaluated
    ///     anew from MAC owner history; arrival-order independence is not promised.
    ///   - *Accounts.* Every non-MAB canonical user finds or creates its account
    ///     under the shared 200-per-server-per-UTC-application-day cap, with the
    ///     seven-day first-enable grace period and refused-attempt counter.
    ///     Existing accounts remain usable past the cap. A later record can
    ///     create an account a previous record was refused; its products start
    ///     with that later record. O27 widens account times by body time and
    ///     records up to 16 user forms, but adds no logon or account evidence.
    ///     `NetBIOS` mapping is the final canonicalization step; O27 teaches no
    ///     realms and records no pending logon. Account-product writes touch
    ///     their account row to serialize with mapping replacement and expiry.
    ///     Account products alone add no device version or change entry.
    ///   - *Merges, splits and retention.* Account merge rewrites session
    ///     decisions and both account products to the survivor; rename keeps
    ///     the id. Device merge moves device account sessions to its survivor;
    ///     split moves them with their calling MAC, or with the endpoint chosen
    ///     for it if it was shared. On a device-account key
    ///     collision the later end wins, with open latest; re-derivation also
    ///     considers the other sessions sharing that key. Account products
    ///     expire the customer's history period
    ///     ([`DaiSettings::history_retention_days`]) after their end; session
    ///     state expires that period after its latest record, after which
    ///     nothing from it is re-derived. While a session is retained, its
    ///     records also restore unexpired account intervals whose indexed
    ///     evidence has already expired. Neither applying a late record nor
    ///     replay writes an account product that ended longer ago than the
    ///     period the settings have then, even while their session records
    ///     remain available. Reusing an expired session's NAS and session id
    ///     leaves its retained account products intact until their own ends
    ///     reach that limit. Account products protect their account from
    ///     expiry. O27 evidence, including VPN, follows binding-evidence
    ///     retention. Customer deletion removes all three families and online
    ///     backup/restore preserves them.
    /// - **Observed bodies.** O2 stores a DHCP fingerprint by customer, MAC
    ///   and body identifier hash, even without a device holding that MAC.
    ///   It touches no device or binding. O19 with services or TXT, every
    ///   O21 and every O29 store attributes on the device of the binding
    ///   covering the whole sighting at its site and body IP.
    ///   Without a covering binding they attach nothing. Repeated bodies
    ///   widen first and last seen; attributes keep the attachment site and
    ///   IP of the latest sighting. O19 and O29 touch the covered device.
    ///   O21 touches it only if its optional MAC matches a held MAC identifier,
    ///   like an unverified O4. It leaves binding last strong, inactivity and
    ///   end unchanged. These kinds create no device or binding and write no
    ///   evidence. Attribute and fingerprint writes by themselves add no
    ///   version or change; what is inferred from them does. A customer
    ///   without a default site applies none of these and counts them as not
    ///   applied.
    /// - **Names.** O22 maps Query, Canonical and Ptr to `dns_query`,
    ///   `dns_canonical` and `dns_ptr`. O19 host adds mdns; O28 name adds nbns
    ///   or llmnr by source. They touch only the device of the covering
    ///   binding, store names as received and ignore empty names. O28 unit ID
    ///   is neither stored on a device nor used to find, create or link one.
    ///   Sources rank lowest first: `dns_query`, `dns_canonical`, `dns_ptr`, nbns,
    ///   llmnr, mdns, dhcp, operator. The newest name of the highest source
    ///   represents the device; change entries use these source spellings.
    /// - **Classification.** An observation that adds a DHCP fingerprint, an
    ///   attribute, a software string or a service, sets the DHCP server
    ///   flag, or attaches a MAC to a device or moves it computes the
    ///   [`DaiDeviceClassification`] of each device concerned from all its
    ///   inputs, at `now`. One that only widens seen times computes none. A
    ///   fingerprint concerns the device that holds its MAC now; if none
    ///   does, it counts once one does.
    /// - **Accounts.** An account is a customer's row named by a canonical
    ///   name and identified by a random UUID v4 assigned at its creation.
    ///   A canonical name is `NAME@REALM`, `DOMAIN\NAME` or `NAME`, NAME
    ///   being its name part, read from the account text (the O4 `cname`
    ///   components joined with `/`, the O5 `user`, the O6 `account`),
    ///   trimmed, with only ASCII letters uppercased, by the first of these
    ///   rules that applies: (1) an empty text, or an empty NAME after
    ///   splitting, has none, and the observation counts no logon; (2) a
    ///   text containing `=` (an LDAP DN) is `NAME`, unsplit; (3) a RADIUS
    ///   user name `host/<host>` (prefix ignoring case) is `<FIRST
    ///   LABEL>$@<REST>`, REST the text after the first dot, or `<HOST>$`
    ///   with no dot; (4) a text containing `\` is `DOMAIN\NAME`, DOMAIN
    ///   the part before the first `\` (`NAME` if it is empty); (5) a text
    ///   containing `@` is `NAME@REALM`, REALM the part after the last `@`,
    ///   a UPN suffix included (`NAME` if it is empty); (6) otherwise the
    ///   source's own domain: `NAME@realm` for O4, `domain\NAME` for O5
    ///   (each `NAME` if the `realm` or `domain` is empty; separators inside
    ///   the O5 `user` win over its `domain`), `NAME` for O6 and O27. A text
    ///   whose name would be `\\<endpoint id>\...`, as the index lists the
    ///   local accounts of endpoints, has none. O27 also strips the RADIUS
    ///   `host/` prefix. An account whose name part ends in `$` is a
    ///   machine account, any other a user account, whatever the form
    ///   (`CORP\PC01$` and `PC01$` are machine accounts); its kind source
    ///   is the name, and it is not privileged: it has no operator value, and only a
    ///   SID gives it groups. It keeps the first 16
    ///   distinct texts it was seen as (the account text, trimmed, case as
    ///   received, as `corp\alice`, `alice@corp.local` or `alice`; the
    ///   source's realm or domain that rule 6 applies to the canonical name
    ///   is not added to it), and its first and last seen times widen with
    ///   every observation that counts for it. A non-machine
    ///   account is listed under its name part in a bare-name index.
    ///   (7) Last, a `DOMAIN\NAME` whose DOMAIN the customer's `NetBIOS` realm
    ///   table maps to a realm R is `NAME@R`, of the realm form; see
    ///   [`replace_dai_netbios_realms`](Self::replace_dai_netbios_realms).
    ///   Rule 7 applies to every account an O4, O5, O6 or O27 names, so no
    ///   `DOMAIN\NAME` account of a mapped domain is created or matched. The one
    ///   exception is an O5 of the DOMAIN `.`, which means "this computer": it
    ///   stays `.\NAME` whatever `.` is mapped to.
    ///   - *`NetBIOS` learning.* A successful O5 and an accepted O4 also teach
    ///     which `NetBIOS` domain is which realm, by their canonical names
    ///     without rule 7, as
    ///     [`dai_netbios_realms`](Self::dai_netbios_realms) describes;
    ///     learning alone changes no account. An O5 of the DOMAIN `.` teaches
    ///     nothing.
    ///   - *Creation.* An accepted O4 (`accepted`: AS-REP or TGS-REP) and an
    ///     O5 with `success` of a known domain create the account of their
    ///     canonical name when there is none, then count on it. The domain of
    ///     an O5 is what the client wrote, and a server that checks the user
    ///     against its own accounts takes any. So it is *known* only if the
    ///     canonical name without rule 7 is a `DOMAIN\NAME` and that DOMAIN,
    ///     not `.`, has an operator mapping, or a realm proposed for it now,
    ///     confirmed or not; what the O5 itself teaches counts. Any other O4,
    ///     any other O5 (of an unknown or empty domain, of a `NAME@REALM`, or
    ///     one that did not succeed) and an O6 never create one, not even in
    ///     the first 7 days, when there is no daily cap: they count only on
    ///     the account of exactly their canonical name, or, for an O6 whose
    ///     canonical name is a bare `NAME`, on the one account the
    ///     bare-name index lists for that NAME, if it lists exactly one;
    ///     otherwise they count nothing.
    ///   - *Daily cap.* Each responding server (the `server_ip` of the O4 or
    ///     O5) creates at most 200 accounts per UTC day of the application
    ///     time `now`, or 10,000 if the device of the binding of its address
    ///     at the site that covers the observation has an endpoint that is a
    ///     confirmed domain controller now (see "Domain controllers" in the
    ///     module documentation of `dai`). An O5 that creates no account because
    ///     its domain is not known is neither counted toward the cap nor refused
    ///     by it. Past the cap, an observation that would create an
    ///     account creates none and counts nothing (its evidence is still
    ///     indexed), adding 1 to the server's refused-creation count of the
    ///     date, which [`dai_collection_status`](Self::dai_collection_status)
    ///     lists; observations of existing accounts still count. From the
    ///     customer's `first_enabled_time` until 7 days after it there is no
    ///     cap and nothing is counted toward it.
    ///   - *Logons.* Each counted observation adds one success, failure or
    ///     unknown to the logon row of its account keyed by the UTC date of
    ///     its first seen time, a source subject, a target subject and a
    ///     protocol, and widens the row's first and last seen times. A
    ///     subject is that of an address at the observation's site when the
    ///     observation is applied: `dev:<device id>` of the device of the
    ///     binding covering the observation's first-to-last-seen range, else,
    ///     while device identification is on, the IP subject id
    ///     [`dai_resolve`](Self::dai_resolve) gives at that site. While it is
    ///     off it is `ip:<IP>`, never with the site. The source is the client
    ///     IP; the target the `server_ip` of an O5 or O6, and empty for an O4.
    ///     The protocol is `Kerberos` for O4,
    ///     `Ntlm` for O5 and the O6 `source` (`Rdp`, `Ldap`, `Http` or
    ///     `Ftp`). An accepted O4 is a success, an O4 with an `error_code` a
    ///     failure and any other O4 unknown; an O5 is a success or a failure
    ///     by `success`; an O6 from `Ldap` is a success, a failure or unknown
    ///     for `success` `Some(true)`, `Some(false)` or `None`, and one from
    ///     `Rdp`, `Http` or `Ftp` is unknown whatever `success` holds. Logon
    ///     rows are not rewritten when a device they name is merged or split.
    ///   - *Once per observation.* An observation counts only when its
    ///     evidence row of its slot, kind and identifier hash at (its
    ///     site, client IP) was not there yet; that evidence row then records
    ///     the logon row it counted on. The same observation applied again,
    ///     from the same or another sensor or channel of the site, only widens the
    ///     first and last seen times of that recorded logon row, if there is
    ///     one, whatever the account, subjects or bare-name match would be
    ///     now (after a merge or split of a device it named, or once its
    ///     bare NAME lists several accounts): it creates no account, counts
    ///     on no other row and adds no refused creation, even when its first
    ///     application created nothing. An O6 that matches no account, and
    ///     is not such a repeat, writes no evidence. Once the account it
    ///     counted on is merged into another, the recorded row is the
    ///     survivor's.
    ///   - *Account evidence.* An accepted O4 and a successful O5 that count
    ///     on a non-machine account write one account evidence row at
    ///     (its site, client IP, the observation's last seen time, the
    ///     account, the source), of source Kerberos or NTLM.
    ///   - *Devices used.* `dai account devices` holds the first and last
    ///     time each account used each device, by an accepted O4 or a
    ///     successful O5 that counts a logon whose source subject is a
    ///     device, or by an O27 of an account and a device that one of the
    ///     account's device sessions starts at, continues through or ends
    ///     at. The O27 is decided once, after its application derived the
    ///     sessions again. If only a later derivation finds the device of
    ///     an O27, the next record of the session records the use. No other
    ///     observation records one, nor does one merged into an observation
    ///     applied before or a recomputation, and a machine account is never
    ///     recorded. An earlier use lowers the first time; the last time
    ///     moves only to a later UTC date.
    ///   - *Machine account device.* An account's machine account device is
    ///     the device holding a machine account identifier exactly equal to
    ///     its canonical name, or none. Observation-derived links require a
    ///     machine account of the form `NAME$@REALM`; operator marks and imports
    ///     link any existing account with an equal canonical name, regardless
    ///     of kind or name form. It is set when the account is created
    ///     and when a verified O4 attaches that identifier, and kept by
    ///     [`merge_dai_devices`](Self::merge_dai_devices) and
    ///     [`split_dai_device`](Self::split_dai_device), and set again when
    ///     a `NetBIOS` realm mapping renames or merges the account.
    ///
    ///   All of this concerns the *domain accounts*. The accounts local to an
    ///   endpoint, which
    ///   [`apply_dai_host_observations`](Self::apply_dai_host_observations)
    ///   creates, are found by no O4, O5, O6 or O27, are in no bare-name index
    ///   and have no machine account device.
    ///
    ///   Accounts also change through operator account edits and machine
    ///   account marks or imports, never by a recomputation of bindings.
    ///   Account edits change no device version or change history; machine
    ///   account marks and imports follow the device version rules below.
    /// - **History.** Each substantive device change increments its version
    ///   and writes one change entry. A change of an inferred value is one,
    ///   in the same entry as the observation's other changes of the device,
    ///   with the observation's kind as its source.
    /// - **Change feed.** An observation also appends what it changed to the
    ///   customer's change feed (see
    ///   [`dai_change_feed`](Self::dai_change_feed)), recorded at `now` and
    ///   observed at the time of the device's change entry:
    ///   - `NewDevice`, if it creates the device, also by evidence aging;
    ///   - `DeviceTypeChanged` and `OsChanged`, if the type, or the OS
    ///     family, has a value of grade medium or higher both before and
    ///     after and the two differ. An empty or conflicting field has no
    ///     value, and a change of only the OS name or version is none;
    ///   - `RolesChanged`, if the set of the roles of grade medium or higher
    ///     differs, with everything it adds and removes, a role whose grade
    ///     crosses medium included;
    ///   - `ServiceNew`, if it adds the service (port, protocol) to the
    ///     device. A service an operator marked as removed is still there;
    ///     one that retention deleted is new again;
    ///   - `SoftwareVersionNew`, if it adds an SSH server banner to the
    ///     device: one for each distinct (product, version) that the pack
    ///     applied now gives for the banner and for no other SSH server
    ///     banner of the device. A product without a version, a stored
    ///     banner that only a new pack recognizes, and every other software
    ///     string write none;
    ///   - `AccountFirstDevice`, if it is the first use of a device by an
    ///     account (see *Devices used*), or `PrivilegedAccountFirstDevice`
    ///     instead if the account is privileged at that time;
    ///   - `ConflictOpened`, if it creates a conflict or adds a device to
    ///     one, also to one that is open, with the conflict's id, the kind of
    ///     its identifier and all devices it has then.
    ///
    ///   A value or role an operator set has no grade and counts as medium
    ///   or higher. A change of the type, the OS family or the roles is not
    ///   written if the device's stored classification was computed with
    ///   another pack version than the new one, or with none or never while a
    ///   pack is applied, because the change may come from the pack; a device
    ///   the observation creates has none, and its roles are written as
    ///   added. A recomputation of bindings writes nothing, and nor does an
    ///   observation whose time is before the end of the customer's learning
    ///   period, 7 days after its last-enabled time, or of a customer that
    ///   has none, except `ConflictOpened`: the same devices would not report
    ///   the conflict again later. Nor is a service or software change
    ///   written before 7 days after the device was created, or an account
    ///   change before 7 days after the account's first seen time. The rows
    ///   are written all the same, so nothing is reported later for them.
    ///
    /// Applying reads no per-kind enablement: receipt drops disabled kinds
    /// when a send finishes. Turning one off leaves already queued rows
    /// applicable and stored attributes and fingerprints until retention.
    /// Turning `AccountString` off deletes no account or logon; they expire
    /// by retention. Turning O20 or O37 off neither stops what was stored while it
    /// was on from being applied nor closes its bindings or deletes its state,
    /// which end and expire by the rules above and retention. New tables
    /// receive only newly applied observations, without migration or
    /// backfill. Backups and online restores preserve the fingerprint,
    /// attribute, account, `dai account devices`, `NetBIOS` learning,
    /// `NetBIOS` realm, account alias, O20 and O37 tables, the change feeds
    /// and the checks.
    ///
    /// The transaction reads the customer's `dai site policy guard` row for
    /// update, without incrementing it, before the configuration, so a
    /// configuration write racing it conflicts; reads every `dai earliest
    /// pending` row of the sensor for update before it scans the slot, so a
    /// store adding an observation the scan misses conflicts; reads each
    /// pending observation it applies for update, so a store overwriting it
    /// conflicts; and reads each address's `dai ip state` row for update
    /// before its bindings or evidence, writing it whenever it changes them,
    /// so two applications at one address conflict. One that appends to the
    /// change feed reads the feed's last number for update and writes it, so
    /// two of one customer conflict too. It conflicts likewise
    /// with any other write that computes one of the same devices, and with
    /// an apply of a classification pack if it computes any.
    ///
    /// # Errors
    ///
    /// Returns an error, writing nothing, if `max_count` is 0, and an error
    /// if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn apply_dai_slot(
        &self,
        sensor: &str,
        slot_start: i64,
        max_count: usize,
        now: i64,
    ) -> Result<Option<i64>> {
        self.dai().apply_slot(sensor, slot_start, max_count, now)
    }

    /// Imports operator device rows for the customer, and returns one outcome
    /// per row, in order.
    ///
    /// The rows are applied in order, each in its own optimistic
    /// transaction at the time of its attempt, so each row sees the effect
    /// of the earlier ones; a row's writes are atomic, a refused row writes
    /// nothing, and the other rows are written regardless. A row is refused,
    /// as a [`DaiImportOutcome::Error`] with the reason, if its operator
    /// asset id is empty or an earlier row of the request has it, a MAC is
    /// not exactly 6 bytes, is all `00` or all `FF` or has the group bit of
    /// its first byte set, a fixed IP names a token that is not one of the
    /// customer's sites, its asset id and MACs name two or more devices
    /// ("merge first", with those devices), its asset id is new but its MACs
    /// belong to a device with another asset id, a fixed IP is fixed to
    /// another device, or its tags or owner are over a limit (`TooManyTags`,
    /// `TagTooLong` or `OwnerTooLong`). Duplicates within a row are collapsed.
    ///
    /// The row's device is the one holding its asset id, which it
    /// **updates**; else the one device holding any of its MACs, to which it
    /// **attaches** the asset id, keeping the device's origin; else a new
    /// device it **creates**: a random UUID v4, verdict observed, activity
    /// active, origin import, holding the asset id, with no first and last
    /// seen time until an observation applies to it. Afterwards the device's
    /// operator name, MACs and fixed IPs are the row's: an absent or empty
    /// name removes it, a MAC the row does not list leaves the device
    /// (its bindings stay, and the MAC belongs to no device from the import
    /// time until a device next takes it), unless an endpoint of the device
    /// reported it in the last 30 days, which would bring it back, and a fixed
    /// IP it does not list is deleted, and only until when it was fixed is kept. Its
    /// observed names stay. Of the tags, the owner, the
    /// criticality and the memo, one the row does not have keeps what the
    /// device has, one that is given but empty clears it, and any other
    /// replaces it, the tags as a whole. A nonempty `machine_account`
    /// replaces all machine account identifiers with the normalized NAME$@REALM
    /// value in the same version and import change entry; absent or empty
    /// leaves them alone. Invalid form, another holder (device id only), or a
    /// duplicate normalized value in an earlier request row refuses only that row.
    /// The conflict over each account whose holder the row changes is deleted:
    /// those of the accounts the device loses, and that of the account it
    /// newly takes. An account the device held before and after keeps its
    /// conflict, so importing the same row again leaves every conflict as it is.
    /// Form validation follows `set_dai_device_machine_account`; an existing
    /// account with an equal canonical name is linked regardless of kind or
    /// name form, without creating one. A MAC or
    /// asset id the row adds is last confirmed at the import time. A MAC the
    /// row adds or removes computes the device's [`DaiDeviceClassification`]
    /// again, in the row's transaction and change entry. A row that
    /// changes the device writes one version and one change entry of source
    /// import (kind created or changed); a row equal to the stored values
    /// writes none and is reported as updated.
    ///
    /// # Errors
    ///
    /// Returns, writing nothing,
    /// [`DaiDeviceError::TooManyImportRows`](crate::DaiDeviceError::TooManyImportRows)
    /// inside the error if there are more than
    /// [`DAI_IMPORT_MAX_ROWS`](crate::DAI_IMPORT_MAX_ROWS) rows. Returns an
    /// error if the database operation fails, the rows before the failing
    /// one being written.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn import_dai_devices(
        &self,
        customer_id: u32,
        rows: &[DaiImportRow],
    ) -> Result<Vec<DaiImportOutcome>> {
        self.dai().import_devices(customer_id, rows, &now_nanos)
    }

    /// Merges the devices `others` into `survivor` in one transaction, with
    /// `choices` for the survivor's operator context, and returns the
    /// survivor's current id.
    ///
    /// Attribute rows move to the survivor. Same-kind, same-body rows widen
    /// their times and keep the attachment address of the later sighting.
    /// MAC-keyed fingerprints do not move.
    ///
    /// The survivor takes the absorbed devices' bindings with their reverse
    /// index rows, identifiers, names (the union), DHCP server flag (or, with
    /// the latest time any of the devices was seen as a DHCP server),
    /// services (a service both have widens its times, ors its external
    /// client flag and stays removed only if both were), software strings
    /// (widening times), observed attributes and fixed IPs; its first and
    /// last seen times widen,
    /// a time it has none of taking the absorbed one's; an operator asset id
    /// only an absorbed device has moves to it; it keeps its verdict,
    /// activity and origin. Each absorbed device's row is deleted and its id
    /// becomes an alias of the survivor, reason merged; every alias,
    /// conflict, fixed IP and ownership history entry that named an
    /// absorbed device names the survivor. A conflict left with one device is
    /// deleted, unless it named only one before; another one keeps its id and
    /// its state, also when the survivor was not in it before, and its version
    /// rises. If at least two of the merged devices have an endpoint, all the
    /// endpoints of the survivor count as placed by an operator from then on,
    /// so that no rule moves them (see
    /// [`process_dai_endpoints`](Self::process_dai_endpoints)). Where one
    /// merged device's ACK took an address over from another's binding, the
    /// two now name one device and the ACK extends that binding instead, as a recomputation
    /// would replay it; likewise a verified O4 of an absorbed device's
    /// machine account now extends the survivor's binding it covers. So the
    /// bindings of each address any merged device holds are derived again
    /// from the earliest one of any merged device there, by the new
    /// ownership, and a later recomputation reproduces them. So are those of the
    /// addresses their endpoints reported in the last 30 days, which may have none
    /// because two of the devices reported them. The extended
    /// binding keeps its own inactivity time, so it may
    /// end earlier than the one it absorbed did. The survivor and each
    /// absorbed device get one change entry of kind merged, source operator,
    /// naming the other side (the survivor's names the first absorbed
    /// device).
    ///
    /// The survivor's tags, owner, criticality and memo are those `choices`
    /// sets or clears, whatever the devices have. For one it leaves at
    /// [`DaiValueChange::Keep`](crate::DaiValueChange::Keep), no choice is
    /// made: the tags are then the union of all devices' tags, a tag spelled
    /// as on the survivor or else on the first of `others` that has it, and
    /// each other value is the one the devices that have one agree on. The
    /// memo follows this rule too: the merge is refused, rather than an
    /// absorbed device's memo lost, if they differ. A criticality that is not
    /// set does not differ from any other. The entry of each absorbed device
    /// records every one of the four values it had, with `null` after it, so
    /// a value that was not chosen is still found there.
    ///
    /// The survivor's [`DaiOperatorClassification`] takes over what it leaves
    /// open from each absorbed device in the order of `others`, each merged
    /// into the result so far: the type and the vendor each on their own, the
    /// OS fields only all together, if the survivor sets none of them, and
    /// the added and the removed roles in union, where a role one side adds
    /// and the other removes follows the survivor. Its changes are part of
    /// the survivor's entry.
    ///
    /// The survivor's [`DaiDeviceClassification`] is computed again from the
    /// inputs it has then, a change of an inferred value being part of its
    /// entry, and those of the absorbed devices are deleted.
    ///
    /// The matches the absorbed devices have of the checks move to the
    /// survivor. If several of the merged devices match one check, the match
    /// with the earliest first time stays; one of `DeviceSilent` gets the latest
    /// time any of them was last heard. Nothing is written to the change
    /// feed; the next evaluation judges the survivor as it is then.
    ///
    /// Shared addresses owned by absorbed devices name the survivor in the same
    /// transaction, without changing the shared-IP revision. Concurrent shared-IP
    /// replacements and merges have the result of a serial order, including when
    /// a replacement adds another address for an existing owner.
    ///
    /// In the same transaction, a duplicate candidate whose two devices become
    /// one is deleted, dismissed or not, and any other one of an absorbed
    /// device names the survivor instead. If the survivor then has two rows
    /// with the same device, one is kept: a dismissed one over an open one,
    /// the later dismissal of two dismissed ones and the earlier raised of two
    /// open ones. A merge and a run of
    /// [`find_dai_duplicate_candidates`](Self::find_dai_duplicate_candidates)
    /// have the result of a serial order. What the `DHCPv6` leases of a DUID showed of an
    /// absorbed device counts for the survivor. Likewise the pairs queued to be merged
    /// without an operator, and those never to be, name the survivor instead of an
    /// absorbed device, and a pair that becomes one device is deleted.
    ///
    /// Each account whose canonical name equals a machine account identifier
    /// of an absorbed device gets the survivor as its machine account
    /// device. The accounts that used an absorbed device have used the
    /// survivor, from the earlier first to the later last time where they
    /// used both. Logons naming an absorbed device are not rewritten.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError): `NoDevicesToMerge` if
    /// `others` is empty; `UnknownDevice` if an id names no device of the
    /// customer; `SurvivorAmongOthers` if one of `others` is, or is an alias
    /// of, the survivor; `AssetIdConflict` if two of the devices carry
    /// different operator asset ids; `MergeChoiceNeeded`, naming each of the
    /// owner, the criticality and the memo that differs between the devices
    /// with no choice made; `TooManyTags` if the tags chosen, or with no
    /// choice the union, are over the limit; `TagTooLong` or `OwnerTooLong`
    /// if a chosen one is. The devices are asked for choices before the
    /// union is held against its limit. Returns an error if the database
    /// operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn merge_dai_devices(
        &self,
        customer_id: u32,
        survivor: Uuid,
        others: &[Uuid],
        choices: &DaiDeviceContextEdit,
    ) -> Result<Uuid> {
        self.dai()
            .merge_devices(customer_id, survivor, others, choices, &now_nanos)
    }

    /// Moves the identifiers `identifiers` of `device` to a new device in
    /// one transaction, and returns the new device's id.
    ///
    /// The new device is a random UUID v4, verdict observed, activity
    /// active, of origin import with the operator asset id if that moves and
    /// of origin observation otherwise. Each moved identifier belongs to the
    /// new device wherever it belonged to the device split, and the new
    /// device takes exactly the bindings of the device whose evidence
    /// identifier moves, with their reverse index rows. One started by evidence
    /// whose MAC several devices shared and for which an endpoint was chosen moves if
    /// the `EndpointId` of that does, and not with its MAC (see "MACs several devices
    /// share" in the module documentation of `dai`). Where an identifier
    /// that stays extended such a binding, or a moved one extended a binding
    /// that stays, the binding is divided where a recomputation would divide
    /// it: the bindings of each address the device split holds are derived
    /// again from its earliest one there, by the new ownership, so a later
    /// recomputation reproduces them. The reports of an endpoint whose id moves
    /// are of the new device then, and the addresses it reported in the last 30
    /// days are derived again too. A verified O4 extends a binding only
    /// for the device holding its machine account, so an O4 of an account
    /// that stays no longer extends a moved binding, nor one of a moved
    /// account a binding that stays. The new device's first and last seen
    /// times are the earliest start and the latest last strong evidence time
    /// of its bindings, or the time of the split if it has none. Names, the
    /// DHCP server flag with its time, services, software strings, fixed IPs,
    /// the tags, the owner, the criticality, the memo and the operator's
    /// classification stay, the new device having none. An attribute moves
    /// only when a binding of the new device at its stored site and IP covers
    /// its last seen time; otherwise it stays. MAC-keyed fingerprints do not
    /// move. Both devices
    /// get one change entry of kind split, source operator, naming the other.
    /// The [`DaiDeviceClassification`] of each is computed from the
    /// inputs it has then, as part of its entry. Each account whose
    /// canonical name equals a moved machine account identifier gets the
    /// new device as its machine account device; logons naming the device
    /// split are not rewritten. The accounts that used the device split keep
    /// having used it and have used the new device too, at the same times, so
    /// that neither is reported as one they had not used. The conflict over
    /// each moved machine account or hardware identifier is deleted.
    ///
    /// The two devices are never merged without an operator from then on, as long
    /// as both exist, also after either was merged with a third one
    /// ([`merge_dai_queued_devices`](Self::merge_dai_queued_devices)).
    ///
    /// The hardware identifiers of an endpoint whose `EndpointId` is among
    /// `identifiers` move with it, except those another endpoint that stays has
    /// too. Such an endpoint counts as placed by an operator from then on, so
    /// that no rule moves it (see
    /// [`process_dai_endpoints`](Self::process_dai_endpoints)).
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError): `EmptySplit` if
    /// `identifiers` is empty; `UnknownDevice` if `device` names no device of
    /// the customer; `IdentifierNotOnDevice` if one is not on it;
    /// `SplitAllIdentifiers` if they, with the hardware identifiers that move
    /// along, are all of its identifiers. Returns an
    /// error if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn split_dai_device(
        &self,
        customer_id: u32,
        device: Uuid,
        identifiers: &[DaiIdentifier],
    ) -> Result<Uuid> {
        self.dai()
            .split_device(customer_id, device, identifiers, &now_nanos)
    }

    /// Sets the verdict, the activity, or both, of up to
    /// [`DAI_STATE_CHANGE_MAX_DEVICES`](crate::DAI_STATE_CHANGE_MAX_DEVICES)
    /// devices in one transaction.
    ///
    /// "Not seen" cannot be set; setting active on a device that is not seen
    /// makes it active. Each device whose values change gets one version and
    /// one change entry of source operator; the others get none. No binding
    /// changes.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError): `TooManyDevices` if
    /// `devices` has more ids than the limit; `UnknownDevice` if one names no
    /// device of the customer. Returns an error if the database operation
    /// fails.
    pub fn set_dai_device_states(
        &self,
        customer_id: u32,
        devices: &[Uuid],
        verdict: Option<DaiVerdict>,
        activity: Option<DaiActivityChange>,
    ) -> Result<()> {
        self.dai()
            .set_device_states(customer_id, devices, verdict, activity, &now_nanos)
    }

    /// Sets the operator-removed flag of the service of `device` on `port`
    /// of the IP protocol number `protocol`.
    ///
    /// A later observation of the service keeps the flag. Setting it
    /// computes the device's [`DaiDeviceClassification`] again, at the
    /// current time, with the applied classification pack, so this call can
    /// change the device's version: if the value, grade or origin of any
    /// field changes, it gives the device one version step and one change
    /// entry of source operator. Removing a service can remove roles that
    /// depended on it and the type filled from those roles, in that same step.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError): `UnknownDevice` if `device`
    /// names no device of the customer; `UnknownService` if it has no such
    /// service. Returns an error if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn remove_dai_service(
        &self,
        customer_id: u32,
        device: Uuid,
        port: u16,
        protocol: u8,
    ) -> Result<()> {
        self.dai()
            .remove_service(customer_id, device, port, protocol, &now_nanos)
    }

    /// Replaces what an operator set of the classification of `device` by
    /// `classification`, and returns the device's version afterwards.
    ///
    /// The whole [`DaiOperatorClassification`] is replaced; an empty one
    /// removes it and brings back the pack's result. With an OS name, the
    /// OS family is stored as that name's family, whether or not it is given.
    /// What is stored decides the device's [`DaiDeviceClassification`], as
    /// described there, and is not checked again when another pack is
    /// applied. The role sets add or remove inferred roles and may fill an empty type.
    ///
    /// The change and the computation it causes are one transaction, one
    /// version step and one change entry of source operator, even if the
    /// resulting classification stays the same. The entry holds the changes
    /// of `operator_classification.device_type`, `.os_family`, `.os_name`,
    /// `.os_version`, `.vendor`, `.add_roles` and `.remove_roles`, with the
    /// value before and after as JSON, the roles as an array in the order of
    /// [`DaiDeviceRole`], and `null` for none, then those of
    /// `classification.*`. Setting what is stored already, the family of a
    /// name included, writes nothing; it is checked like any other, so a
    /// stored value the applied pack lacks is refused when it is given again.
    ///
    /// `expected_version` is the device version the caller read. Any change
    /// of the device raises it, and so can the recompute an apply of a
    /// classification pack starts, so after an apply a write with an older
    /// version is refused and has to be repeated on the device read again.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError), checked in this order
    /// against the pack version applied when the write commits:
    ///
    /// - `UnknownDevice` if `device` names no device of the customer;
    /// - `StaleDeviceVersion`, with the stored version, if `expected_version`
    ///   is not the device's;
    /// - `UnknownOsName`, `UnknownOsVersion` or `UnknownVendor` if the value
    ///   is not in the pack's vocabulary, as none is with no pack applied;
    /// - `OsFamilyMismatch` if the OS name is of another family than the one
    ///   given;
    /// - `OsVersionWithoutName` if an OS version is given without an OS name,
    ///   and `OsVersionOfOtherName` if it is not one of that name's;
    /// - `SharedIpOwnerRole` if `shared_ip_owner` is added or removed, and
    ///   `RoleAddedAndRemoved` if a role is both.
    ///
    /// Returns an error if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    /// [`DaiDeviceRole`]: crate::DaiDeviceRole
    pub fn set_dai_device_classification(
        &self,
        customer_id: u32,
        device: Uuid,
        expected_version: u64,
        classification: &DaiOperatorClassification,
    ) -> Result<u64> {
        self.dai().set_operator_classification(
            customer_id,
            device,
            expected_version,
            classification,
            &now_nanos,
        )
    }

    /// Changes the tags, owner, criticality and memo of `device`, and returns
    /// the device's version afterwards.
    ///
    /// Each value of `context` is left alone, cleared or set, the tags as the
    /// whole new set, which also takes the new spelling of a tag the device
    /// has already. The changes are one version step and one change entry of
    /// source operator with the paths `tags`, `owner`, `criticality` and
    /// `memo`. If nothing changes, nothing is written.
    ///
    /// `expected_version` is the device version the caller read. Any change
    /// of the device raises it, one an observation makes included.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError), checked in this order:
    ///
    /// - `UnknownDevice` if `device` names no device of the customer;
    /// - `StaleDeviceVersion`, with the stored version, if `expected_version`
    ///   is not the device's, even if the values would change nothing;
    /// - `TagTooLong`, `TooManyTags` or `OwnerTooLong` if a tag, the set of
    ///   tags or the owner is over its limit.
    ///
    /// Returns an error if the database operation fails.
    pub fn set_dai_device_context(
        &self,
        customer_id: u32,
        device: Uuid,
        expected_version: u64,
        context: &DaiDeviceContextEdit,
    ) -> Result<u64> {
        self.dai()
            .set_device_context(customer_id, device, expected_version, context, &now_nanos)
    }

    /// Adds and removes tags and changes the owner and the criticality of up
    /// to [`DAI_CONTEXT_EDIT_MAX_DEVICES`](crate::DAI_CONTEXT_EDIT_MAX_DEVICES)
    /// devices in one transaction: of all of them, or of none.
    ///
    /// Tags are compared ignoring case. A tag a device has already keeps its
    /// spelling when it is added. The memo cannot be changed here, and no
    /// device version is asked for. A device named more than once, by an old
    /// id included, is changed once. Each device whose values change gets one
    /// version and one change entry of source operator, as
    /// [`set_dai_device_context`](Self::set_dai_device_context) describes;
    /// the others get none.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError), checked in this order:
    ///
    /// - `TooManyContextDevices` if `devices` has more ids than the limit;
    /// - `TagTooLong` if a tag to add or to remove is over its limit, and
    ///   `OwnerTooLong` if the owner is;
    /// - `TagAddedAndRemoved` if a tag is both;
    /// - `UnknownDevices`, with every id that names no device of the
    ///   customer, and with those the next error would list;
    /// - `DevicesOverTagLimit`, with every id of a device that would have too
    ///   many tags after both the additions and the removals.
    ///
    /// Returns an error if the database operation fails.
    pub fn edit_dai_device_contexts(
        &self,
        customer_id: u32,
        devices: &[Uuid],
        edit: &DaiBulkContextEdit,
    ) -> Result<()> {
        self.dai()
            .edit_device_contexts(customer_id, devices, edit, &now_nanos)
    }

    /// Returns the tags the customer's devices have, each with the number of
    /// devices that have it, ordered by tag ignoring case, as one database
    /// snapshot holds them.
    ///
    /// Spellings that differ only in case are one entry, shown in the one
    /// most devices use. Devices of any verdict and activity count.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_device_tags(&self, customer_id: u32) -> Result<Vec<DaiDeviceTag>> {
        self.dai().device_tags(customer_id)
    }

    /// Returns, in id order, every customer with device identification on:
    /// those whose [`DaiSettings::device_account_identification`] is `true`.
    ///
    /// The list comes from the stored DAI settings alone. It depends on no
    /// classification pack being staged or applied, so it is the same before
    /// the first apply, and it includes a customer that has no node. A
    /// customer [`delete_dai_customer`](Self::delete_dai_customer) deleted
    /// has no settings left and is not listed.
    ///
    /// It relates to the two methods on the recompute, which read the same
    /// settings, as follows:
    ///
    /// - [`dai_recompute_state`](Self::dai_recompute_state) counts exactly
    ///   these customers in [`DaiRecomputeState::customers`], once a pack was
    ///   applied; before that it returns `None`.
    /// - [`dai_recompute_customers`](Self::dai_recompute_customers) lists
    ///   those of them whose recompute is not finished; before the first
    ///   apply it lists none.
    ///
    /// Each call reads its own snapshot, so the results of two calls can
    /// differ by a change of the settings between them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_identification_customers(&self) -> Result<Vec<u32>> {
        self.dai().identification_customers()
    }

    /// Returns how far bringing the devices to the applied classification
    /// pack has come, or `None` before the first apply.
    ///
    /// Every apply, a rollback included, starts a recompute to the version it
    /// applies and clears the progress of every customer. The state counts
    /// the customers with device identification on only, which
    /// [`dai_identification_customers`](Self::dai_identification_customers)
    /// lists.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_recompute_state(&self) -> Result<Option<DaiRecomputeState>> {
        self.dai().recompute_state()
    }

    /// Returns, in id order, the customers with device identification on
    /// whose devices are not all brought to the applied classification pack;
    /// none before the first apply.
    ///
    /// [`dai_identification_customers`](Self::dai_identification_customers)
    /// lists every customer with device identification on, the finished ones
    /// included, also before the first apply.
    ///
    /// A caller passes each to
    /// [`recompute_dai_customer`](Self::recompute_dai_customer) until it is
    /// finished. A customer is left again after another apply, and after its
    /// device identification was turned off and on.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_recompute_customers(&self) -> Result<Vec<u32>> {
        self.dai().recompute_customers()
    }

    /// Continues bringing the customer's devices to the applied
    /// classification pack by at most 100 devices, at the time `now`, and
    /// returns whether the customer is finished.
    ///
    /// The step goes on from the customer's stored progress in device id
    /// order and stores how far it came, so repeating it finishes the
    /// customer, also after the store was closed or a step was cut short. For
    /// a customer with device identification off, or before the first apply,
    /// nothing is to be done: the step does nothing and returns `true`.
    ///
    /// Each device is one transaction:
    ///
    /// - A device whose [`DaiDeviceClassification`] is of the applied version
    ///   already, as after an observation, is skipped and nothing is written.
    /// - Any other, one never computed included, is computed as on a change
    ///   of an input, and the result is stored even if it is the same.
    /// - A change of the value, grade or origin of a field gives the device
    ///   one version step and one change entry at `now`, of source
    ///   [`DaiChangeSource::RuleRecompute`](crate::DaiChangeSource::RuleRecompute).
    ///   So a write with the device version from before is then refused.
    /// - A device merged away before its turn is passed over.
    ///
    /// If another version is applied during the step, it stops at the next
    /// device, and the customer starts over for that version. It also stops
    /// when device identification is turned on for a customer meanwhile, and
    /// then stores no progress; the next step skips what this one computed.
    /// Steps can run at the same time, for one customer or several.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails, or if the in-memory
    /// tables of the applied pack could not be loaded by a restore. The
    /// devices computed before stay computed, and a later step goes over them
    /// again.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn recompute_dai_customer(&self, customer_id: u32, now: i64) -> Result<bool> {
        self.dai().recompute_step(customer_id, now)
    }

    /// Returns, in id order, the customer's devices whose stored classification
    /// was computed with an os or hardware table that is not usable at `now`, as
    /// one database snapshot holds them.
    ///
    /// A table stops being usable 30 days after it was last confirmed, and when
    /// the key of its endpoint begins to count as duplicated. Neither writes
    /// anything, so a caller looks for these devices once a day and passes them
    /// to [`recompute_dai_self_reports`](Self::recompute_dai_self_reports). A
    /// table replaced or confirmed since the computation counts as it is stored
    /// now.
    ///
    /// The devices are listed also while the customer has device identification
    /// off, when nothing computes them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_expired_self_reports(&self, customer_id: u32, now: i64) -> Result<Vec<Uuid>> {
        self.dai().expired_self_reports(customer_id, now)
    }

    /// Computes the classification of `devices`, devices of the customer, again
    /// at `now`, with the host state tables usable then.
    ///
    /// Each device is one transaction: its classification, version and change
    /// history change together or not at all. A change has the source
    /// `HostState`
    /// ([`DaiChangeSource::Observation`](crate::DaiChangeSource::Observation))
    /// and the time when the later one of the os and hardware tables used was
    /// confirmed, or `now` if none is used any more. Nothing is written to the
    /// change feed.
    ///
    /// Every device given is computed, whether or not a table of it stopped being
    /// usable, so one whose table was confirmed after
    /// [`dai_expired_self_reports`](Self::dai_expired_self_reports) listed it
    /// keeps its values. An id that is not that of a current device is passed
    /// over: the merge of a device computed the one it is now. For a customer
    /// with device identification off nothing is done.
    ///
    /// # Errors
    ///
    /// Returns an error, computing nothing, if `devices` has more than
    /// [`DAI_SELF_REPORT_MAX_DEVICES`](crate::DAI_SELF_REPORT_MAX_DEVICES)
    /// entries. Returns an error if a database operation fails; the devices
    /// computed before stay computed.
    pub fn recompute_dai_self_reports(
        &self,
        customer_id: u32,
        devices: &[Uuid],
        now: i64,
    ) -> Result<()> {
        self.dai().recompute_self_reports(customer_id, devices, now)
    }

    /// Returns, ordered by sensor name, every sensor with pending DAI
    /// observations and its earliest pending slot start, of any kind.
    ///
    /// Sensors that are not customer sensors are listed too. A caller uses
    /// it to find the (sensor, slot) to pass to
    /// [`apply_dai_slot`](Self::apply_dai_slot) next.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_pending_heads(&self) -> Result<Vec<DaiPendingHead>> {
        self.dai().pending_heads()
    }

    /// Resolves each of `items` for the customer at `now` to the subject
    /// its IP address names at its site, at its time or over its window,
    /// with an explanation if `with_explanation`.
    ///
    /// The whole call reads one database snapshot. Each item gets its own
    /// answer or [`DaiResolveItemError`]. An item gives at most one of a site
    /// token, sensors and channels: any two or all three give `SiteAndSensors`,
    /// where an empty list counts as not given. An unknown token gives
    /// `UnknownSite`. A window with equal endpoints is treated as that time;
    /// `from > to` gives `InvertedWindow`.
    ///
    /// **Device identification off.** What follows about devices, bindings,
    /// accounts and evidence gaps holds only for a customer whose
    /// [`DaiSettings::device_account_identification`] is on as the call is made,
    /// whatever time an item asks about. While it is off, every answer is a
    /// [`DaiSubjectKind::Ip`], never an evidence gap, with the IP subject id
    /// below. Its site is chosen, and an item refused, by the same rules,
    /// endpoint ids included, and `site`, `site_name` and `multi_site` are
    /// filled in the same way. No binding, fixed IP, shared IP, device, account,
    /// logon session or active query value is read. The certainty and all fields
    /// of devices and owners are `None` or empty, `shared_adapter` is `false`, and
    /// the accounts, past IPs and explanation are present exactly when `options`
    /// asks for them, and empty. Once it is on again, the stored data answers as
    /// before; the evidence gaps go by the cursors, which turning it on moves.
    ///
    /// **Sensors and channels.** With sensors or channels, the site is chosen
    /// from the site history of each sensor, or of the sensor of each channel:
    ///
    /// - a sensor gives its own site and those of its listed channels, so a
    ///   sensor with a channel in another site than its own gives several;
    /// - a channel gives its own site if a site listed exactly this one, else
    ///   that of its sensor, as [`dai_channel_site`](Self::dai_channel_site)
    ///   does. An empty input port matches no listed channel;
    /// - at a time, these are the sites of the history row in effect then, or the
    ///   default site if the sensor has no such row, as one with an unknown name.
    ///   Over `[from, to]`, they are those at `from` and those of every row that
    ///   took effect in `(from, to]`.
    ///
    /// A sensor or channel without a site at the start gives `NoSite`; two or
    /// more sites in all give `SiteAmbiguous`.
    ///
    /// **Endpoint ids.** An entry of the sensors that has the form of a UUID and
    /// is not a sensor of the customer, neither one it has now nor one with site
    /// history, is an endpoint id. An endpoint has no site, so for an IP in one
    /// of the customer's Intranet or Gateway networks it does not count as a
    /// sensor without history:
    ///
    /// - if the customer has one site in use (see below), the endpoint id gives
    ///   that site, even if the endpoint is unknown;
    /// - otherwise it gives the site of the row of the network-to-site table
    ///   ([`dai_network_sites`](Self::dai_network_sites)) with the longest
    ///   prefix matching the IP among those of the endpoint, or, only if none
    ///   matches, among those without a `server`. The table is the current one,
    ///   whatever time the item asks about;
    /// - if no row matches, or the endpoint is unknown or another customer's,
    ///   the item gets `NoSite`, whatever its other sensors give. It is never
    ///   answered from the default site, which could name the wrong device.
    ///
    /// If every entry has a site, and the sites of the sensors and endpoints
    /// differ, the item gets `SiteAmbiguous`. For any other IP an endpoint id
    /// counts as a sensor without history. The sensor of a channel is always
    /// taken as a sensor, never as an endpoint id.
    ///
    /// Without sensors and channels, the token chooses the site if supplied.
    /// Otherwise a multi-site customer gets `SiteRequired` (its sensors and the listed
    /// channels fall in two or more sites under the current site table, an
    /// unassigned sensor counting in the default site). A single-site customer
    /// uses its one site in use; see
    /// [`dai_sites_in_use`](Self::dai_sites_in_use).
    /// With no site at all it gets `NoSite`.
    ///
    /// The answer includes the resolved site's display name only for a
    /// multi-site customer at a stored non-default site, and the representative
    /// device name and the values of the [`DaiDeviceClassification`] whenever
    /// its subject is `dev:`, including an evidence gap. The classification is
    /// the device's current one, whatever the item's time, and empty if none
    /// was computed. All come from the same snapshot as the subject.
    ///
    /// A binding is in effect over `[start, effective end)`, its effective
    /// end the earlier of its stored end, when that is not estimated, and
    /// its last strong evidence time plus its inactivity time, whether or
    /// not retention has written the end. A device id a row holds is
    /// followed through `dai device aliases` to the current device.
    ///
    /// - **At a time** `t`: the device of the binding in effect at `t` at
    ///   the (site, IP); else the device `dai fixed ips` fixes there; else
    ///   the IP itself.
    /// - **In a window**: the devices of the bindings in effect anywhere in
    ///   the window, and, if some part of the window has no binding in
    ///   effect, the device fixed there. None is the IP, one a device, two
    ///   or more [`DaiSubjectKind::Ambiguous`].
    ///
    /// Verdicts and activities change no answer. Open and acknowledged
    /// identifier conflicts lower certainty without changing the subject. A
    /// device's subject id is `dev:<device id>`; any other is
    /// `ip:<site token>/<IP>` for a multi-site customer and the IP in one of
    /// its Intranet or Gateway networks, else `ip:<IP>`, the IP in canonical
    /// text form, whether device identification is on or off. The evidence
    /// sources are the distinct evidence kinds of the deciding bindings,
    /// `EndpointReport` for one a report of an endpoint opened, with [`DaiEvidenceSource::OperatorFixedIp`] when a fixed IP's device
    /// counted.
    ///
    /// **Lease expiry.** A binding stores `lease_end` from the latest O1 ACK
    /// or positive O31 Reply: time plus lease seconds converted to nanoseconds
    /// with saturation. A zero O1 lease expires at its ACK time, and an absent
    /// lease gives no expiry. O4, O20, O21, INFORM ACKs, O27, O37 and fixed IPs
    /// leave it unchanged; O20, O27 and O37 bindings start without it. Replay
    /// reproduces the same expiry.
    ///
    /// **Evidence gap.** An item is a [`DaiSubjectKind::EvidenceGap`], with
    /// the subject id the evidence so far gives, when either of these holds, or, if it
    /// would be answered with the IP address, when observations were left out (see
    /// below):
    ///
    /// - `t` (a window's `to`) is after its site's compared time at that
    ///   time. The *gap kinds* are O1 and O4, and each of O20, O27 and
    ///   O31 the customer has on; a kind it has off never makes or delays a
    ///   gap, and nor do O5 and O37, on or off, of which pending slots count below
    ///   as those of a kind that is off: an O5 can arrive hours late, but never
    ///   opens, extends or closes a binding. Slots are applied in their order
    ///   whatever their kind, though, so later O1 and O4 slots that wait behind
    ///   old O5 slots still make a gap. A sensor's compared time is the earliest of
    ///   the cursors of its
    ///   pairs of the gap kinds, its last received record time, its resolver
    ///   point and the earliest pending slots of its pairs of the gap kinds,
    ///   each pair whose first send has not finished since its cursor row
    ///   was created left out; with none of those pairs left in it has
    ///   none. A resolver point stored as caught up sets no limit; a
    ///   sensor with none stored (never applied) takes the earliest of its
    ///   earliest pending slots of the kinds the customer has on. A stored
    ///   resolver point that only earliest pending slots of kinds the
    ///   customer has off hold back (no kind on has one at or before it)
    ///   is replaced the same way. A resolver point or an earliest pending slot
    ///   from before the border of the sensor's last move to another customer
    ///   counts as the border. A site's compared time at a
    ///   time `u` is the earliest compared time among the sensors that belong
    ///   to the site at `u`, by their own site or by that of a listed channel,
    ///   and whose last received record time is within
    ///   24 hours before `now` (and not after it), or, if none is, that of
    ///   the one with the
    ///   latest last received record time. A site has none if that one is a sensor
    ///   the customer had at `u` and has lost since, by its last record time then. A
    ///   lost sensor whose last record time was within 24 hours before the loss also
    ///   goes before one whose last received record time is after `now`.
    /// - `t` (a part of the window) lies in a catch-up gap of the customer, of a
    ///   pair of a gap kind of a sensor that belonged at that time to
    ///   the item's site, by its own site or by a channel, even if a binding
    ///   was opened there later. A gap is what the catch-up limit skipped, and what
    ///   a sensor had not delivered when the customer lost it.
    ///
    /// The values of a sensor count only for the customer it belongs to now, and
    /// only at a time `u` since when it does, whatever the sites list. A customer that
    /// lost a sensor keeps its gaps, and they alone count, so an answer for a time
    /// before the loss is an evidence gap right after it if it was one right before
    /// it. See "Whose the state and the gaps of a sensor are" in the module
    /// documentation of `dai`.
    ///
    /// **Observations left out.** The agent can have left observations out of a slot
    /// because of a limit over many devices or the whole slot
    /// ([`left_out`](review_protocol::types::DaiObservationBatch::left_out) above 0). If
    /// `t` (a part of the window) lies in such a slot of the customer, of a pair of a gap
    /// kind of a sensor that belonged at that time to the item's site, by its own site or
    /// by a channel, then
    ///
    /// - a device stays the answer, but with low certainty whatever would make it high;
    /// - an ambiguous answer stays as it is;
    /// - an answer that is only the IP address, one declared shared included, becomes an
    ///   evidence gap with the same subject;
    /// - an evidence gap by one of the two rules above stays one.
    ///
    /// The slots are the customer's by the customer they were stored for alone, whoever
    /// has the sensor now. Slots with observations left out only because one device had
    /// too many change no answer. See "Observations left out" in the module
    /// documentation of `dai`.
    ///
    /// Storage sensors are left out of all three: neither their values, their
    /// catch-up gaps nor the observations left out of their slots change an answer,
    /// even if a site lists them. They
    /// still decide the site of an item that names them. A sensor name is one
    /// if every sensor agent that gives the customer this name has the role
    /// [`SensorRole::Storage`](crate::SensorRole::Storage), read by
    /// [`sensor_role`](crate::sensor_role) from the same snapshot.
    ///
    /// **Explanation.** Each deciding binding with its start, end, whether
    /// the end is estimated, its evidence kind and up to
    /// [`DAI_EXPLANATION_EVIDENCE_ROWS`] evidence rows at the address last
    /// seen within it and at or before `t` (within the window), newest
    /// first, as kind, last seen time and sensor only ("ARP exclusion end"
    /// rows record a close, not evidence, and are not listed, and nor are the
    /// reports of endpoints); and each cause of an evidence gap. The slots with
    /// observations left out are among the causes whatever the answer is, so also of a
    /// device or an ambiguous answer. Those of one sensor and kind that follow each
    /// other without a break are one cause, from the first to the last one that the time
    /// or window overlaps, with their numbers added. IP and evidence gap explanations also
    /// carry active query values valid at `t` (a window's `to`), in kind
    /// order. These values are display-only and do not affect the subject
    /// or evidence sources. No observation body is part of an answer. Account names appear only
    /// in the account list, only with `with_accounts`.
    ///
    /// Certainty is always computed. A device has high certainty only if its
    /// bindings cover the whole time or window, without an open or
    /// acknowledged conflict on any held identifier or observations left out as above,
    /// none of them was started by
    /// evidence whose MAC several devices shared without telling which was using it
    /// (see "MACs several devices share" in the module documentation of `dai`), and
    /// either
    ///
    /// - all of them are DHCP, `DHCPv6` or RADIUS bindings, before every lease
    ///   expiry and outside estimated tails after last strong evidence, and none is of
    ///   a `DHCPv6` lease whose device neighbor discovery showed
    ///   ([`device_by_ndp`](crate::DaiDecidingBinding::device_by_ndp)); or
    /// - confirmed reports of its endpoints cover the address from 1 hour before
    ///   to 1 hour after, or up to the last hour before `now` if that is not over,
    ///   without a gap of more than 1 hour, and in that period neither is sensor
    ///   evidence at the address of another device, by the holder of its MAC then or
    ///   the endpoint chosen for a shared one, or by what is stored of the device of a
    ///   `DHCPv6` lease, or of an undecided one, nor
    ///   does another device report it confirmed. The kind of the bindings does
    ///   not matter then. "Addresses endpoints report" in the module
    ///   documentation of `dai` has the rules and their limits.
    ///
    /// Either way the certainty is low if the answer rests on any other `DHCPv6` lease
    /// binding and one other device was seen with `Claimed` neighbor discovery at the
    /// address in two different slots within the hour up to a time asked about at which
    /// that binding was in effect. See "`DHCPv6` leases" in the module documentation of
    /// `dai`.
    ///
    /// **Shared adapters.** An answer whose subject is a device, evidence gaps
    /// included, has `shared_adapter` if at least one of its deciding bindings was
    /// started by such undecided evidence: the address is given to the device that
    /// held the MAC then, and another may have used it. It is set with and without an
    /// explanation, in which each such binding has it too. It is never set for a
    /// binding whose computer was found, although the MAC is shared, nor for an
    /// answer that only a fixed IP decided, an IP or ambiguous answer or an IP
    /// evidence gap.
    ///
    /// A dismissed conflict has no influence. All other device answers (including
    /// fixed IPs and device evidence gaps) have low certainty. IP and ambiguous
    /// answers and IP evidence gaps have no certainty.
    ///
    /// While the address is currently declared shared at `now`, all requested
    /// times and windows answer the IP subject, even before its declaration.
    /// Such answers carry the current owner id and representative name when
    /// an existing owner is assigned. They have no devices, device name,
    /// classification, evidence sources,
    /// deciding bindings, fixed-IP contribution or certainty. The existing gap
    /// rule still applies, and explanations retain active answers and gap causes.
    /// After undeclaration, resolution follows bindings again.
    ///
    /// An answer whose subject is a device, evidence gaps included, always
    /// carries the device's criticality, `None` if it is not set, and the
    /// checks it matches, as [`dai_devices`](Self::dai_devices) gives them:
    /// a check that is off is not among them. Like the classification, both
    /// are the values the device has now, whatever time the item asks about.
    /// Every other answer has no criticality and no checks, also one of an
    /// address declared shared whose owner has them.
    ///
    /// `options` applies to every item. `with_explanation` includes the
    /// explanation above. With `with_accounts`, `accounts` is present and
    /// contains at most 16 current accounts, with canonical names, whether they
    /// are local to an endpoint, kinds, effective privilege and distinct sources
    /// in enum order. Without it the field is absent and no session or account
    /// is read.
    ///
    /// An answer whose subject is a device, evidence gaps and fixed IPs included,
    /// starts with the accounts logged on to it: those of the logon sessions of
    /// all endpoints the device has now that were open at the time, or at any
    /// time of the window. A session is open from its start until its logoff or,
    /// if that is not known, until 10 hours after the start or its earlier
    /// estimated end, the end itself excluded. These accounts sort by the start of
    /// their latest such session descending, then current id ascending. No other
    /// answer has them, nor one of an address declared shared. The sessions of an
    /// endpoint that was detached from the device are missing. "Who was logged on"
    /// in the module documentation of `dai` has the rules.
    ///
    /// The other accounts come from RADIUS bindings at the address, RADIUS
    /// sessions of the answered device, and accepted Kerberos or successful NTLM
    /// account evidence at the address, and tickets in the logs of domain
    /// controllers for a client there
    /// ([`DcKerberos`](crate::DaiAccountEvidenceSource::DcKerberos)). Of the last
    /// account read, all sources at its latest time are given.
    /// RADIUS rows must overlap the time or closed window, using their
    /// exclusive effective end. Their evidence time is that end clipped to
    /// the item's end. The index is read backwards inclusively from `t` to
    /// `t - 10 hours`, or `to` to `from - 10 hours`, stopping at 16 distinct
    /// listable accounts after aliases. Device answers accept index rows only
    /// inside that device's bindings; fixed IPs do not count as bindings.
    /// IP subjects accept only times with no device binding. Every binding at
    /// the address participates in this check. Declared shared addresses use
    /// account bindings alone. Missing accounts are skipped, aliases are
    /// followed, and sources are combined: an account with an open session is
    /// listed once, among the first, with its other sources too, of the index as
    /// far as it is read. The accounts without a session sort by latest evidence
    /// time descending, then current id ascending, and the 16-account cut is that
    /// of the whole list. Repeated address/time ranges read the index once per
    /// call, and items about one device at one time or window its sessions.
    ///
    /// With `with_past_ips`, `past_ips` is present and lists at most 64 other
    /// bindings of the answered device, across all sites, overlapping
    /// `[t - 14 days, t)` or `[from - 14 days, from)`. Each entry is clipped
    /// using the binding's effective end, including inactivity for open rows.
    /// The asked (site, IP) and addresses declared shared at `now` are omitted.
    /// Entries sort by end and start descending, then site and IP ascending.
    /// Without the flag the field is absent and no history is read.
    /// Ambiguous answers have empty requested lists; IP subjects have empty
    /// past IP lists and no device account sessions. Evidence gap answers use
    /// their underlying subject's rules. Neither flag changes other fields.
    /// `multi_site` always reports the customer's multi-site determination used
    /// by the IP subject id, regardless of options.
    ///
    /// # Errors
    ///
    /// Returns, inside the error,
    /// [`DaiResolveError::TooManyItems`] if there are more than
    /// [`DAI_RESOLVE_MAX_ITEMS`] items. Returns an error if the database
    /// operation fails.
    ///
    /// [`DaiResolveItemError`]: crate::DaiResolveItemError
    /// [`DaiSubjectKind::Ip`]: crate::DaiSubjectKind::Ip
    /// [`DaiSubjectKind::Ambiguous`]: crate::DaiSubjectKind::Ambiguous
    /// [`DaiSubjectKind::EvidenceGap`]: crate::DaiSubjectKind::EvidenceGap
    /// [`DaiEvidenceSource::OperatorFixedIp`]: crate::DaiEvidenceSource::OperatorFixedIp
    /// [`DAI_EXPLANATION_EVIDENCE_ROWS`]: crate::DAI_EXPLANATION_EVIDENCE_ROWS
    /// [`DaiResolveError::TooManyItems`]: crate::DaiResolveError::TooManyItems
    /// [`DAI_RESOLVE_MAX_ITEMS`]: crate::DAI_RESOLVE_MAX_ITEMS
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn dai_resolve(
        &self,
        customer_id: u32,
        items: &[DaiResolveItem],
        options: DaiResolveOptions,
        now: i64,
    ) -> Result<Vec<Result<DaiResolveAnswer, DaiResolveItemError>>> {
        self.dai().resolve(customer_id, items, options, now)
    }

    /// Resolves each of `items`, an endpoint id at a time or over a closed window, for
    /// the customer at `now` to the device the endpoint was on, with the accounts
    /// logged on to it if `with_accounts`.
    ///
    /// The whole call reads one database snapshot, and each item gets its own result, in
    /// the order given. A window with equal ends is that time, and one that starts after
    /// its end gives [`DaiResolveItemError::InvertedWindow`], the only error an item can
    /// have. Turning device identification off changes nothing about what is read.
    /// "Resolving an endpoint" in the module documentation of `dai` has all rules.
    ///
    /// The device is the one that held the endpoint id at the time, or at the end of the
    /// window, followed to the current one if it was merged away. A time before the
    /// endpoint first got a device gives that one. An operator's split moves past
    /// ownership, so past times give the new device, and an automatic detachment does
    /// not. An endpoint for which no device is found is unknown: it does not exist, is
    /// another customer's or has no device, which the answer does not tell apart.
    ///
    /// - There is no evidence gap and no ambiguous answer, whatever the state of the
    ///   sensors.
    /// - The site is that of the bindings of the device that are the endpoint's at a time
    ///   asked about: those that go with it, that a MAC it had then started, unless
    ///   several devices shared that and another endpoint or none was chosen, or whose
    ///   address it reported in the 60 minutes before. Without one, or with some at two
    ///   sites, there is no site, and never the default one instead. The site name is that
    ///   [`dai_resolve`](Self::dai_resolve) gives.
    /// - The certainty is high, unless the key of the endpoint counts as duplicated at
    ///   `now`, a time asked about lies in the last 24 hours before that ended, or an open
    ///   or acknowledged conflict exists on a hardware identifier the endpoint has now or
    ///   on the machine account its usable os table gives, whichever device holds it. Of a
    ///   mark that is over, more than its last 24 hours cannot be told, because its start
    ///   is not stored.
    /// - The name, classification, criticality and checks are those the device has now,
    ///   as [`dai_resolve`](Self::dai_resolve) gives them.
    /// - The accounts are at most 16. First come those of the logon sessions open at a
    ///   time asked about, of all endpoints the device has now and of this one, by the
    ///   rules and in the order of [`dai_resolve`](Self::dai_resolve). Those of the RADIUS
    ///   sessions of the device follow. Evidence that only names an address, such as
    ///   RADIUS account bindings and authentications seen there, is not used. Without
    ///   `with_accounts` no session or account is read.
    ///
    /// # Errors
    ///
    /// Returns, inside the error, [`DaiResolveError::TooManyItems`] if there are more
    /// than [`DAI_RESOLVE_MAX_ITEMS`] items. Returns an error if the database operation
    /// fails.
    ///
    /// [`DaiResolveItemError::InvertedWindow`]: crate::DaiResolveItemError::InvertedWindow
    /// [`DaiResolveError::TooManyItems`]: crate::DaiResolveError::TooManyItems
    /// [`DAI_RESOLVE_MAX_ITEMS`]: crate::DAI_RESOLVE_MAX_ITEMS
    pub fn dai_resolve_endpoints(
        &self,
        customer_id: u32,
        items: &[DaiEndpointResolveItem],
        with_accounts: bool,
        now: i64,
    ) -> Result<Vec<Result<DaiEndpointResolveAnswer, DaiResolveItemError>>> {
        self.dai()
            .resolve_endpoints(customer_id, items, with_accounts, now)
    }

    /// Returns which device used which IP when, for the IPs of one window of a time
    /// series generation policy of the customer, at `now`.
    ///
    /// Everything is read from one database snapshot, and nothing is written. The same
    /// state, request and `now` give an equal answer.
    ///
    /// The answer has an entry for each device that used an asked IP inside the window,
    /// with every IP the device used from the start of the history to the end of the
    /// window. At each time only the site the policy had then counts. "Which device used
    /// an IP when" in the module documentation of `dai` has the rules and describes the
    /// answer.
    ///
    /// Unlike [`dai_resolve`](Self::dai_resolve), which tells who has an IP at a time and
    /// leaves the time between bindings open, this divides that time among the devices
    /// by fixed rules. An occupancy tells with `bound` where the two agree.
    ///
    /// While the customer has device identification off, `enabled` is false and there is
    /// no device.
    ///
    /// # Errors
    ///
    /// Returns, inside the error, the first of these that applies:
    ///
    /// - [`DaiDeviceOccupancyError::PolicyNotFound`] if no policy has the ID;
    /// - [`DaiDeviceOccupancyError::PolicyOfOtherCustomer`] if the policy belongs to
    ///   another customer;
    /// - [`DaiDeviceOccupancyError::TooManyIps`] if there are more than
    ///   [`MAX_OCCUPANCY_IPS`] IPs;
    /// - [`DaiDeviceOccupancyError::HistoryTooLong`] if the history starts more than
    ///   [`MAX_OCCUPANCY_HISTORY_NANOS`] before the window;
    /// - [`DaiDeviceOccupancyError::InvalidTimes`] if the window does not end after its
    ///   start, or the history starts after the window does.
    ///
    /// Returns an error if the database operation fails.
    ///
    /// [`DaiDeviceOccupancyError::PolicyNotFound`]: crate::DaiDeviceOccupancyError::PolicyNotFound
    /// [`DaiDeviceOccupancyError::PolicyOfOtherCustomer`]: crate::DaiDeviceOccupancyError::PolicyOfOtherCustomer
    /// [`DaiDeviceOccupancyError::TooManyIps`]: crate::DaiDeviceOccupancyError::TooManyIps
    /// [`DaiDeviceOccupancyError::HistoryTooLong`]: crate::DaiDeviceOccupancyError::HistoryTooLong
    /// [`DaiDeviceOccupancyError::InvalidTimes`]: crate::DaiDeviceOccupancyError::InvalidTimes
    /// [`MAX_OCCUPANCY_IPS`]: review_protocol::types::MAX_OCCUPANCY_IPS
    /// [`MAX_OCCUPANCY_HISTORY_NANOS`]: review_protocol::types::MAX_OCCUPANCY_HISTORY_NANOS
    pub fn dai_device_occupancies(
        &self,
        customer_id: u32,
        request: &DeviceOccupancyRequest,
        now: i64,
    ) -> Result<DeviceOccupancyAnswer> {
        self.dai().device_occupancies(customer_id, request, now)
    }

    /// Returns the page `page` selects of the customer's devices that match
    /// `filter`, ordered by device id, with the number of matching devices,
    /// as one database snapshot holds them at `now`.
    ///
    /// Each row lists every old id aliased to the device, ordered by alias
    /// time and then id. It carries the device's current IPs, the bindings
    /// in effect at `now`; a device with none carries its binding with the latest start
    /// instead, and one with no binding neither. The site and network
    /// filters match a device one of whose current IPs (or, with none, whose
    /// latest binding) is at a listed site and in the network. The seen
    /// range matches a device whose first-to-last seen range overlaps it; a
    /// device never observed never matches it.
    ///
    /// Each row carries the values of the device's
    /// [`DaiDeviceClassification`], those an operator set included, empty if
    /// none was computed, and whether a field is in conflict. The device type,
    /// OS family and vendor filters match the value; a field that is empty or
    /// in conflict matches none of them. The vendor filter is a
    /// case-insensitive part of the vendor, with surrounding whitespace
    /// trimmed, an empty one matching every device.
    /// `type_unknown` selects the devices whose type is empty or in conflict
    /// if `true`, the others if `false`.
    ///
    /// `open_conflict` selects, if `true`, the devices named in at least one
    /// identifier conflict in the state open (see
    /// [`dai_conflicts`](Self::dai_conflicts)), whether they hold the
    /// identifier or claimed it, and the others if `false`.
    ///
    /// Each row also carries the tags, the owner and the criticality an
    /// operator set; the memo is in [`dai_device`](Self::dai_device) only.
    /// The tag filter matches a device with at least one of the tags,
    /// ignoring case, and the criticality filter one with a listed value,
    /// where normal also matches a device without a criticality. The owner
    /// filter takes a part of the owner by the rules of the vendor filter,
    /// and `without_owner` selects the devices without an owner if `true`,
    /// the others if `false`.
    ///
    /// Each row also carries the checks the device matched when they were
    /// last evaluated, and the check filter matches a device with at least
    /// one of the checks given. Both agree with
    /// [`dai_check_matches`](Self::dai_check_matches), and a check that is
    /// off is in no row and matches no device.
    ///
    /// A starting device id in `page` that is an old id is followed through
    /// its alias, so the page starts at the current device's place.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn dai_devices(
        &self,
        customer_id: u32,
        filter: &DaiDeviceFilter,
        page: &DaiPageRequest<Uuid>,
        now: i64,
    ) -> Result<DaiPage<DaiDeviceListRow>> {
        self.dai().device_list(customer_id, filter, page, now)
    }

    /// Returns each asked id paired with its device list row at `now`, or
    /// `None` when it names no device of the customer, from one snapshot.
    ///
    /// The result preserves input order and duplicates. Old ids follow their
    /// aliases to current devices. Rows have the same fields as [`Self::dai_devices`],
    /// including every old id leading to the current device in `alias_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`DaiDevicesByIdError::TooManyIds`](crate::DaiDevicesByIdError::TooManyIds)
    /// inside the error when more than [`DAI_DEVICES_BY_ID_MAX_IDS`](crate::DAI_DEVICES_BY_ID_MAX_IDS)
    /// ids are supplied, or an error if a database operation fails.
    pub fn dai_devices_by_id(
        &self,
        customer_id: u32,
        ids: &[Uuid],
        now: i64,
    ) -> Result<Vec<(Uuid, Option<DaiDeviceListRow>)>> {
        self.dai().devices_by_id(customer_id, ids, now)
    }

    /// Returns one page of the customer's change feed: the changes
    /// observations made across its devices and to which devices its accounts
    /// use, the coverage alerts of its sites, the devices and members of privileged
    /// groups that came to match a check and the observations agents left out, by
    /// sequence number.
    ///
    /// The page has up to `request.limit` changes in `request.order`, of the
    /// kinds and recorded times asked for. It starts after `request.from`,
    /// which is excluded and need not be the number of a stored change, or,
    /// without it, at the end the order names.
    ///
    /// To read on, pass
    /// [`next_number`](crate::DaiFeedPage::next_number) as `from`; the
    /// reading has ended when it is `None`. One call examines at most
    /// [`DAI_CHANGE_FEED_MAX_EXAMINED`](crate::DAI_CHANGE_FEED_MAX_EXAMINED)
    /// rows, so a page may hold fewer changes than the limit, or none, and
    /// still have a next number. To follow the feed, read oldest first from
    /// the last number seen: every later change has a larger number.
    ///
    /// A change stays as it is until retention deletes it, with one exception. If
    /// the logon session of an endpoint that was the first use of a device turns out
    /// to be part of another session, its change is deleted, or is given the time of
    /// what is the first use now, under the same number.
    ///
    /// Whether a detection covers a new service is no part of the stored change: each
    /// read decides it by the detections stored by then and the endpoints that were or
    /// are on the device. See "The change feed" in the module documentation of `dai`.
    ///
    /// Each device of a change is given as it is at `now`: its current id,
    /// following the alias of an id merged away, its representative name and
    /// the addresses [`dai_devices`](Self::dai_devices) gives as its current
    /// IPs, or only the id if no row is left of it. Each account is given
    /// likewise: its current id, following the alias of an id merged away,
    /// and its canonical name, or only the id if no row is left of it. The
    /// whole page, the last number included, comes from one database
    /// snapshot. A customer with no change has an empty page and
    /// the last number 0.
    ///
    /// # Errors
    ///
    /// Returns [`DaiFeedError::InvalidLimit`](crate::DaiFeedError::InvalidLimit)
    /// inside the error if the limit is not 1 to
    /// [`DAI_CHANGE_FEED_MAX_LIMIT`](crate::DAI_CHANGE_FEED_MAX_LIMIT), or an
    /// error if the database operation fails.
    pub fn dai_change_feed(
        &self,
        customer_id: u32,
        request: &DaiFeedRequest,
        now: i64,
    ) -> Result<DaiFeedPage> {
        self.dai().read_change_feed(customer_id, request, now)
    }

    /// Counts the coverage of each of the customer's sites at `now`, stores
    /// it for the UTC date of `now` and moves the sites' coverage alerts.
    ///
    /// The store starts no timer: a caller runs this about once an hour for
    /// each customer. For a customer with device identification off it does
    /// nothing.
    ///
    /// Each active IP of a site, one last seen within the 24 hours up to
    /// `now`, counts in one group of
    /// [`DaiCoverageCounts`](crate::DaiCoverageCounts), the first that applies
    /// of: declared shared; with a device binding in effect at its last seen
    /// time, by the kind of evidence that opened it (DHCP, `DHCPv6`, ARP,
    /// neighbor discovery, RADIUS or a report of an endpoint); fixed to a device; with
    /// an account binding in effect at its
    /// last seen time; and unresolved. The coverage is the share of the base,
    /// the resolved and unresolved IPs, that is resolved, a whole percent
    /// rounded down. Shared and account-only IPs are left out of it.
    ///
    /// So are the `IPv6` addresses of each /64 of the site that is not
    /// [`Visible`](crate::DaiIpv6Visibility::Visible) at `now`: one where sensors see
    /// `DHCPv6` or neighbor discovery of fewer than half of the addresses, or of none;
    /// see "Coverage" in the module documentation of `dai` for the rule. Resolved or
    /// not, they count in
    /// [`ipv6_not_visible`](crate::DaiCoverageCounts::ipv6_not_visible) instead, but
    /// for the shared and account-only ones, and take no part in the alert.
    ///
    /// The counts replace those stored for the date, so the last evaluation
    /// of a date is the one kept. A site without active IPs gets zeros.
    ///
    /// The alert of a site then moves with the threshold,
    /// [`DaiSettings::coverage_alert_percent`]:
    ///
    /// - closed, it opens at the third evaluation in a row that finds the
    ///   coverage below the threshold, and `CoverageLow` is written to the
    ///   change feed (see [`dai_change_feed`](Self::dai_change_feed)). A
    ///   coverage at or above the threshold starts the three over;
    /// - open, it closes when the coverage is at least the threshold plus 5,
    ///   or 100 if that is more, and `CoverageRecovered` is written. Until
    ///   then nothing is written;
    /// - an evaluation that finds a base below 20 leaves it as it is, the
    ///   number of evaluations in a row included.
    ///
    /// No alert moves while the threshold is 0 or `now` is earlier than 7
    /// days after the customer's last-enabled time. A change has the site,
    /// its coverage and the threshold, with `now` as its recorded and its
    /// observed time.
    ///
    /// Everything is one transaction, retried from the start on a commit
    /// conflict. It increments the customer's `dai site policy guard` row, so
    /// it and a settings save, a site removal or a customer deletion at the
    /// same time leave the result of one before the other.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn evaluate_dai_coverage(&self, customer_id: u32, now: i64) -> Result<()> {
        self.dai().evaluate_coverage(customer_id, now)
    }

    /// Returns the coverage of the customer's sites at `now`: its threshold
    /// and, for each site it has, in token order, the counts at `now`, since
    /// when its alert is open, and the stored counts of the last 30 UTC
    /// dates.
    ///
    /// The counts at `now` are counted by this call, as
    /// [`evaluate_dai_coverage`](Self::evaluate_dai_coverage) counts them,
    /// whether or not device identification is on.
    /// [`DaiCoverageCounts::percent`](crate::DaiCoverageCounts::percent) gives
    /// the coverage, without the shared and account-only IPs and the `IPv6`
    /// addresses in networks that are not visible, or `None` with
    /// no other active IP. The dates run up to that of `now`, oldest first,
    /// and one without an evaluation is left out. All of it comes from one
    /// database snapshot, and nothing is written.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_coverage(&self, customer_id: u32, now: i64) -> Result<DaiCoverage> {
        self.dai().coverage(customer_id, now)
    }

    /// Returns the coverage of the /24 `IPv4` and /64 `IPv6` subnets of the
    /// customer's site `site` at `now`.
    ///
    /// It counts the site's active IPs per subnet, as
    /// [`evaluate_dai_coverage`](Self::evaluate_dai_coverage) counts them for
    /// the site, in one database snapshot, and stores nothing. Every `IPv4` subnet
    /// with an active IP is included, and every `IPv6` one that is
    /// [`Visible`](crate::DaiIpv6Visibility::Visible).
    /// [`dai_ipv6_networks`](Self::dai_ipv6_networks) returns the others.
    /// The lowest coverage, in whole percent,
    /// comes first, then the larger base, then the network, `IPv4` before
    /// `IPv6`. A subnet whose active IPs are all shared or account only has a
    /// base of 0 and so no coverage percentage; such subnets come after all
    /// the others, by network. At most the first
    /// [`DAI_COVERAGE_MAX_SUBNETS`](crate::DAI_COVERAGE_MAX_SUBNETS) in this
    /// order are returned, so those without a percentage are cut first. A site
    /// the customer does not have gives an empty list.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_coverage_subnets(
        &self,
        customer_id: u32,
        site: &str,
        now: i64,
    ) -> Result<Vec<DaiSubnetCoverage>> {
        self.dai().coverage_subnets(customer_id, site, now)
    }

    /// Returns the /64 `IPv6` networks of the customer's site `site` that have an
    /// active IP at `now` and are not
    /// [`Visible`](crate::DaiIpv6Visibility::Visible): those where sensors see the
    /// evidence of fewer than half of the addresses, or of none, whose addresses
    /// the coverage leaves out.
    ///
    /// Each comes with its visibility and the two counts that decide it, as
    /// [`DaiIpv6Network`] describes them; "Coverage" in the module documentation of
    /// `dai` has the rule. The one with the most addresses that are not bound,
    /// `active_count` minus `bound_count`, comes first, then the lower network. At
    /// most the first [`DAI_IPV6_NETWORKS_MAX`](crate::DAI_IPV6_NETWORKS_MAX) in this
    /// order are returned. A network whose active IPs are all shared, account only, or
    /// resolved by reports or only by fixed IPs has counts of 0. A site the customer
    /// does not have gives an empty list.
    ///
    /// Everything comes from one database snapshot, whether or not device
    /// identification is on, and nothing is written.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_ipv6_networks(
        &self,
        customer_id: u32,
        site: &str,
        now: i64,
    ) -> Result<Vec<DaiIpv6Network>> {
        self.dai().ipv6_networks(customer_id, site, now)
    }

    /// Returns the customer's checks at `now`: the settings with their
    /// revision and, for each check, whether it is on, whether it has a
    /// source now, and what its last finished evaluation found.
    ///
    /// A customer that never saved any settings has the
    /// [`DaiChecks::default`](crate::DaiChecks) with revision 0. A check that
    /// is off has no last evaluation from the save that turned it off on, and
    /// one whose source is gone has none from the next evaluation on. The
    /// matches and the devices not judged are counted as of the last
    /// evaluation, not as of `now`. Everything comes from one database
    /// snapshot.
    ///
    /// [`DaiDeviceCheck`] describes the checks.
    /// `EndpointMissing` can miss a device whose private address was also
    /// reported elsewhere, such as at home, by an endpoint that has no device because
    /// its interface table never arrived.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_checks(&self, customer_id: u32, now: i64) -> Result<DaiCustomerChecks> {
        self.dai().customer_checks(customer_id, now)
    }

    /// Replaces the settings of all six checks of the customer, given the
    /// expected revision, and returns the stored ones.
    ///
    /// Every save raises the revision by one, also one that changes nothing.
    /// A check whose on/off or thresholds it changes starts over: its next
    /// evaluation is a baseline, which reports no match (see
    /// [`evaluate_dai_checks`](Self::evaluate_dai_checks)). The others go on
    /// as they are. Ranges in another order, repeated ranges and the host
    /// bits of a network are no change, and the stored ranges have none of
    /// them.
    ///
    /// A check turned off is in no read from the save on. Its matches are
    /// deleted by the next evaluation; if the check is turned on again before
    /// that, those that still hold keep their first time.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiCheckError`](crate::DaiCheckError): `StaleRevision`, with the
    /// stored one, if `expected_revision` is not the stored revision;
    /// `DaysOutOfRange`, naming the check, if the days of `EndpointMissing` or of
    /// `PrivilegedGroupAdded` are not 1 to 30;
    /// `HoursOutOfRange` if the hours of `DeviceSilent` are not 1 to 720;
    /// `TooManyRanges` if there are more than 100 distinct ranges;
    /// `UnknownRangeSite` if the customer has no site of a range that is not
    /// stored yet; and `NoSource`, naming the check, if a check that is off
    /// is turned on without a source. A stored range whose site was removed
    /// may stay, and matches nothing. A check that is on without a source,
    /// as `EolOs` is by default before a pack is applied and `PrivilegedGroupAdded`
    /// before a domain controller is confirmed, may stay on.
    /// Returns an error if the database operation fails.
    pub fn set_dai_check_settings(
        &self,
        customer_id: u32,
        expected_revision: u64,
        checks: &DaiChecks,
    ) -> Result<DaiCheckSettings> {
        self.dai()
            .set_check_settings(customer_id, expected_revision, checks, &now_nanos)
    }

    /// Evaluates the checks of the customer at `now`: stores the devices, and the
    /// members of privileged groups, that match, and appends each new match to the
    /// customer's change feed.
    ///
    /// It does nothing for a customer with device identification off. The
    /// caller decides when to call it; the store starts no thread and no
    /// timer. [`DaiDeviceCheck`] says what each check matches, and that
    /// `EndpointMissing` can miss a device whose private address was also reported
    /// elsewhere, such as at home, by an endpoint without a device.
    ///
    /// All devices are judged from one database snapshot, by the stored
    /// classification, even one the recompute after a pack change has not
    /// reached yet. Only differences are written, at most 100 devices per
    /// transaction:
    ///
    /// - A device that did not match gets a match with `now` as its first
    ///   time, and in the same transaction a `CheckMatched` change with `now`
    ///   as both of its times, whatever caused the match.
    /// - A match that still holds keeps its first time. Its reason is
    ///   replaced, without a change in the feed, when it is another
    ///   end-of-support row or date, when the address or the range no
    ///   longer matches and another one does, or when the time a silent device was last
    ///   heard has moved.
    /// - A match that no longer holds is deleted, without a change in the
    ///   feed. If the device matches again later, that is a new match. A match of
    ///   `DeviceSilent` stays while the device can't be judged and was not heard since.
    ///
    /// The members that match `PrivilegedGroupAdded` are written likewise, at most 100
    /// per transaction, with an `AccountCheckMatched` change in place of the
    /// `CheckMatched` one. A later time of addition than that of the stored match tells
    /// that the member was removed and added again: that is a new match with `now` as
    /// its first time. If the account, who made the change or an earlier time of
    /// addition differs, the match is updated without a change in the feed. What is
    /// stored and reported agrees with the member and its account when it is
    /// committed.
    ///
    /// An evaluation of a check is a *baseline*, which adds matches without
    /// appending changes, if the check was never evaluated or lost its
    /// source since, if a save changed it since its last finished evaluation,
    /// or if `now` is within 7 days after device identification was last
    /// turned on. A baseline of one check does not make one of another.
    ///
    /// The matches and the last evaluation of a check that is off, or has no
    /// source, are deleted.
    ///
    /// The last evaluation of a check is stored when it has finished, so
    /// after an evaluation that failed halfway the next one completes the
    /// matches, reporting each new match once, or none if the failed one was
    /// a baseline, also if another evaluation finished while the failed one
    /// was running. Any number of evaluations of one customer may run at the
    /// same time. One starts over if another has meanwhile finished the
    /// baseline it was making, deleted the matches of a check, or begun a
    /// baseline of a check it was to report. If the check settings are saved,
    /// or device identification is turned off and on again, during an
    /// evaluation, it starts over with the new settings; if device
    /// identification is turned off, or the customer deleted, it stops. A
    /// device changed meanwhile is judged again before anything is written
    /// for it, and one merged away is skipped.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn evaluate_dai_checks(&self, customer_id: u32, now: i64) -> Result<()> {
        self.dai().evaluate_checks(customer_id, now)
    }

    /// Returns the page `page` selects of the customer's devices that match
    /// `check` as of its last evaluation, with their number.
    ///
    /// The latest first match comes first, and devices of an equal first
    /// match time are ordered by id. Each device is given as
    /// [`dai_change_feed`](Self::dai_change_feed) gives it at `now`, with the
    /// time an evaluation first found the match and the reason. The page
    /// comes from one database snapshot. It is empty for a check that is off, and for
    /// `PrivilegedGroupAdded`, which no device matches: see
    /// [`dai_account_check_matches`](Self::dai_account_check_matches).
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_check_matches(
        &self,
        customer_id: u32,
        check: DaiDeviceCheck,
        page: &DaiPageRequest<DaiCheckMatchKey>,
        now: i64,
    ) -> Result<DaiPage<DaiCheckMatch>> {
        self.dai().check_match_list(customer_id, check, page, now)
    }

    /// Returns the page `page` selects of the members of privileged groups that match
    /// [`DaiDeviceCheck::PrivilegedGroupAdded`] as of its last evaluation, one entry
    /// for each member and group, with their number.
    ///
    /// The latest first match comes first, and entries of an equal first match time are
    /// ordered by the SIDs of the domain and the group and then by a hash of that of
    /// the member. To read on, pass the [`key`](crate::DaiAccountMatch::key) of the
    /// last entry. Each account is given as [`dai_change_feed`](Self::dai_change_feed)
    /// gives it. Neither an entry nor its key holds the SID of the member, also if the
    /// account is not known. The page comes from one database snapshot. It is empty
    /// while the check is off.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_account_check_matches(
        &self,
        customer_id: u32,
        page: &DaiPageRequest<DaiAccountMatchKey>,
    ) -> Result<DaiPage<DaiAccountMatch>> {
        self.dai().account_match_list(customer_id, page)
    }

    /// Finds the pairs of the customer's devices that may be the same one, the
    /// duplicate candidates, at `now`, and stores them for an operator.
    ///
    /// A caller runs it about once a day. For a customer with device
    /// identification off it does nothing.
    ///
    /// Two devices are a candidate, with the evidence
    /// [`SameName`](crate::DaiDuplicateEvidence::SameName), if all of these
    /// hold:
    ///
    /// - neither is ignored or hidden; one that is "not seen" may be in a pair;
    /// - they share a name that at most three devices of the customer have,
    ///   ignored and hidden ones included. Only names from DHCP, mDNS and NBNS
    ///   count, compared by Unicode case folding, an mDNS name without a
    ///   trailing `.local`; a name that is then empty is ignored;
    /// - their OS families are equal, or at least one has none. A family in
    ///   conflict counts as none, and the grade does not matter.
    ///
    /// Such a pair has the evidence
    /// [`SameFingerprint`](crate::DaiDuplicateEvidence::SameFingerprint) too
    /// if the devices share a DHCP fingerprint, by the requested parameters
    /// and the vendor class as
    /// [`dai_unknown_fingerprints`](Self::dai_unknown_fingerprints) tells them
    /// apart, whatever the MACs.
    ///
    /// A pair with the evidence
    /// [`SameEndpoint`](crate::DaiDuplicateEvidence::SameEndpoint), which
    /// [`process_dai_endpoints`](Self::process_dai_endpoints) stored because an
    /// endpoint on one of the devices reported a MAC the other one holds, stays a
    /// candidate whatever the names and OS families are, as long as neither device
    /// is ignored or hidden and one of them holds a MAC that an endpoint of the
    /// other, and by condition 1 of "Endpoints and MACs" in the module
    /// documentation of `dai` no endpoint of a third one, reported in the 30 days
    /// before `now`. After that it loses this evidence, and is deleted if it has no
    /// other: if the two neither share a name as above nor have the evidence
    /// [`SameDhcpv6Lease`](crate::DaiDuplicateEvidence::SameDhcpv6Lease) below. One that
    /// meets all conditions there by now is no candidate any more: the run first queues
    /// each such pair for
    /// [`merge_dai_queued_devices`](Self::merge_dai_queued_devices).
    ///
    /// Two devices, neither ignored or hidden, are a candidate with the evidence
    /// [`SameDhcpv6Lease`](crate::DaiDuplicateEvidence::SameDhcpv6Lease) if the `DHCPv6`
    /// leases of one client id (DUID) showed both in the 30 days before `now`, whatever
    /// their names and OS families are. "Leases of one DUID" in the module documentation
    /// of `dai` has the rules, and what is left out so that neither machines installed
    /// from one image nor those that use one docking station are paired. The run finds
    /// these pairs itself, by what was recorded when evidence was applied. This evidence
    /// never queues a pair to be merged. A pair that has it no longer loses it, and is
    /// deleted if it has no other.
    ///
    /// A new pair is stored as open, first raised at `now`. An open pair that
    /// still is a candidate keeps that time and gets the current evidence, and
    /// one that no longer is, is deleted. At most 1,000 open pairs are left:
    /// those whose more recently seen device was seen last, ties decided by
    /// the smaller and then the larger id. A dismissed pair stays as it is as
    /// long as its row exists, whatever the devices look like, and takes none
    /// of these places.
    ///
    /// A run queues each pair in a transaction of its own and then writes the
    /// candidates in one, or nothing if it changes none, so the next run does all
    /// that an interrupted one left. A run and a dismissal, a merge or a customer deletion
    /// at the same time have the result of one after the other. No device,
    /// change history or change feed changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn find_dai_duplicate_candidates(&self, customer_id: u32, now: i64) -> Result<()> {
        self.dai().find_duplicate_candidates(customer_id, now)
    }

    /// Dismisses the duplicate candidate of the devices `first` and `second`,
    /// in either order, at `now`: an operator judged them two devices.
    ///
    /// An old id is followed to the current device. Dismissing a dismissed
    /// pair changes nothing, its time included. No run raises the pair again
    /// until [`apply_dai_retention_step`](Self::apply_dai_retention_step)
    /// deletes it, more than 365 days after its dismissal.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDuplicateCandidateError`](crate::DaiDuplicateCandidateError):
    /// `SameDevice` if both ids name one device of the customer, and
    /// `NotFound` if an id names none or no such pair is stored. Returns an
    /// error if the database operation fails.
    pub fn dismiss_dai_duplicate_candidate(
        &self,
        customer_id: u32,
        first: Uuid,
        second: Uuid,
        now: i64,
    ) -> Result<()> {
        self.dai()
            .dismiss_duplicate_candidate(customer_id, first, second, now)
    }

    /// Returns the page `page` selects of the customer's duplicate candidates
    /// with their number, the open ones, or with `include_dismissed` the
    /// dismissed ones too, as one database snapshot holds them at `now`.
    ///
    /// The order is latest raised first, then the smaller and the larger
    /// device id, which together are the key a page starts from.
    ///
    /// Each pair has its evidence, times and state as stored, and both devices
    /// as [`dai_change_feed`](Self::dai_change_feed) gives them. What the two
    /// share (names, common ones included, and DHCP fingerprints) and how they
    /// differ (their strong identifiers, and whether both were seen together
    /// within the last 30 days) is computed by this call, as
    /// [`DaiDuplicateCandidate`] describes. A pair the last run stored may
    /// therefore have nothing in common any more; it is returned until the
    /// next run deletes it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_duplicate_candidates(
        &self,
        customer_id: u32,
        include_dismissed: bool,
        page: &DaiPageRequest<DaiDuplicateCandidatePageKey>,
        now: i64,
    ) -> Result<DaiPage<DaiDuplicateCandidate>> {
        self.dai()
            .duplicate_candidate_list(customer_id, include_dismissed, page, now)
    }

    /// Returns the page `page` selects of the customer's IP device rows that
    /// match `filter`, ordered by (site, IP), with their number, as one
    /// database snapshot holds them at `now`.
    ///
    /// An IP device row is a `dai ip activity` row last seen within the 30
    /// days up to `now`, not after it, at whose last seen time no binding of
    /// its (site, IP) is in effect. It is not a device. Each row also carries
    /// active query answers valid at `now`, last-round results and query status;
    /// stored results remain visible when queries are off or the IP is excluded.
    ///
    /// [`DaiIpDeviceFilter::family`] limits the rows to `IPv4` or `IPv6`
    /// addresses. Without it, the rows of both are returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_ip_only_devices(
        &self,
        customer_id: u32,
        filter: &DaiIpDeviceFilter,
        page: &DaiPageRequest<(String, IpAddr)>,
        now: i64,
    ) -> Result<DaiPage<DaiIpDeviceRow>> {
        self.dai().ip_device_list(customer_id, filter, page, now)
    }

    /// Returns the page `page` selects of the /64 `IPv6` networks of the
    /// customer's IP device rows that match `filter`, ordered by (site, network),
    /// with their number, as one database snapshot holds them at `now`.
    ///
    /// The rows grouped are the `IPv6` ones that
    /// [`dai_ip_only_devices`](Self::dai_ip_only_devices) returns for `filter`, on
    /// all its pages. Every network with one is returned, whatever its visibility,
    /// with the number of rows and the earliest first seen and the latest last seen
    /// time of them. The network is always the /64, also if the filter names a
    /// smaller one; only the rows in the smaller one are then grouped. A filter for
    /// `IPv4` gives no network.
    ///
    /// The visibility is that of the /64 at `now` from all its active IPs, not only
    /// from the rows grouped; see "Coverage" in the module documentation of `dai`.
    /// It is `None` if no IP of the /64 was last seen in the 24 hours up to `now`.
    ///
    /// It answers whether or not device identification is on, and writes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_ip_only_networks(
        &self,
        customer_id: u32,
        filter: &DaiIpDeviceFilter,
        page: &DaiPageRequest<(String, IpNet)>,
        now: i64,
    ) -> Result<DaiPage<DaiIpOnlyNetwork>> {
        self.dai().ip_only_networks(customer_id, filter, page, now)
    }

    /// Returns the device `device` names, in detail, as one database
    /// snapshot holds it at `now`, or `None` if it names no device of the
    /// customer, directly or through an alias.
    ///
    /// An old id is followed to the current device. The detail holds its
    /// identifiers, machine accounts included, its names, states and seen
    /// times, the tags, owner, criticality and memo an operator set, its
    /// fixed IPs, every binding newest first with its end as
    /// [`dai_resolve`](Self::dai_resolve) reports it, its services (each
    /// "not seen" when last seen more than 30 days before `now`), software
    /// strings and the old ids aliased to it. Its change history is read with
    /// [`dai_device_changes`](Self::dai_device_changes).
    ///
    /// Each identifier has its earlier owners with the time it left each, and
    /// the detail has the identifiers the device held before and does not
    /// hold now with the time each last left it, both latest first. They are
    /// the ownership history as it is stored, with current device ids: after
    /// a merge, what the absorbed devices held counts as held by the
    /// survivor, and a move between the merged devices is no longer visible;
    /// a split moves an identifier together with its history, so it adds
    /// neither an earlier owner nor an earlier identifier; and owners that
    /// [retention](Self::apply_dai_retention_step) deleted are gone.
    ///
    /// Each binding of the IP history has `shared_adapter` if it was started by
    /// evidence whose MAC several devices shared without telling which was using
    /// it, so that another device may have used the address. A MAC among the
    /// identifiers has it if endpoints of two or more devices reported it in the 30
    /// days before `now`, by the rule of [`dai_shared_macs`](Self::dai_shared_macs),
    /// also if this device has no endpoint. "What the reads show" under "MACs
    /// several devices share" in the module documentation of `dai` has the rules.
    ///
    /// The detail includes DHCP fingerprints of every MAC identifier held
    /// by the device, newest last seen first, and its observed attributes,
    /// by kind number then newest last seen first. Both include the body and
    /// first and last seen times; fingerprints include MAC, attributes include
    /// kind and attachment site token and IP. It also holds the device's
    /// whole [`DaiDeviceClassification`], with the evidence of each value,
    /// empty if none was computed, and the [`DaiOperatorClassification`] as
    /// it is stored, with the family of a set OS name.
    ///
    /// It also has the checks the device matched when they were last
    /// evaluated, without those that are off.
    ///
    /// Software products come only from the applied pack: client HTTP user
    /// agent families mapped by `uap-core` product rows, and matching SSH
    /// rules with a product on either side (after removing `SSH-<version>-`).
    /// UA version parts are joined up to the first missing or empty part;
    /// SSH versions use the rule's optional capture group. Missing versions
    /// are represented by `None`. No other software source yields products.
    /// All current strings count, without an age window.
    ///
    /// The software installed on the hosts of the device yields none either, but
    /// a product the device has also gives the versions the hosts report for it
    /// ([`host_versions`](crate::DaiSoftwareProduct::host_versions)): those of
    /// the rows whose name equals the display name the applied pack gives the
    /// product, ignoring case, in the software tables that are usable at `now`.
    /// They are read with the detail and stored nowhere.
    ///
    /// Storage holds one row per device and canonical product. Each distinct
    /// version, including no version, occurs once; equal product/version
    /// results from multiple software strings coalesce. Each version retains
    /// every distinct source identity `(side, source, text)` of the software
    /// string rows that yielded it. Each product row stores the pack version
    /// used for the device computation, matching that computation's
    /// classification pack version. Source identities and pack version are
    /// stored information, not fields exposed by [`crate::DaiSoftwareProduct`]
    /// or [`crate::DaiSoftwareProductVersion`].
    ///
    /// Products are ordered by canonical name, with the applied pack's display
    /// name or the canonical name as fallback. Versions are ordered by last
    /// seen descending, then text ascending with absent text last. Product rows
    /// do not store seen times. Each version's earliest first and latest last
    /// seen times come from source strings in the same snapshot as the rest of
    /// the detail. Sightings that only widen times are reflected without
    /// rebuilding products.
    ///
    /// Products rebuild transactionally with device classification, including
    /// retention, merges and pack recomputation. Splits retain the original
    /// device's strings and products. Without an applied pack there are none.
    /// Product changes alone do not change device versions, history or preview
    /// counts; previews write nothing. Existing devices receive products at
    /// their next computation. Customer deletion removes products; backups
    /// and online restores preserve them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    ///
    /// [`DaiDeviceClassification`]: crate::DaiDeviceClassification
    pub fn dai_device(
        &self,
        customer_id: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Option<DaiDeviceDetail>> {
        self.dai().device_detail(customer_id, device, now)
    }

    /// Returns the hosts of the device `device` names, the endpoints on it in id
    /// order, each with its host name and the rows of its os and hardware tables
    /// as it reported them, or `None` if `device` names no device of the
    /// customer.
    ///
    /// An old id is followed to the current device. Everything is read from one
    /// database snapshot and is what is stored, however old: each table comes
    /// with the time it was confirmed and whether it is partial, and one that was
    /// never received is `None`. A host also says whether its self-report is the
    /// one the stored classification of the device was computed with.
    ///
    /// # Errors
    ///
    /// Returns an error, which holds no text of a table, if the database
    /// operation fails.
    pub fn dai_device_hosts(
        &self,
        customer_id: u32,
        device: Uuid,
    ) -> Result<Option<Vec<DaiDeviceHost>>> {
        self.dai().device_hosts(customer_id, device)
    }

    /// Returns the page `page` selects of the software installed on the hosts of
    /// the device `device` names, or `None` if it names no device of the
    /// customer.
    ///
    /// An old id is followed to the current device. The rows are those of the
    /// stored software tables of the endpoints on the device, usable or not, read
    /// from one database snapshot; with `name_part` only those whose name
    /// contains it, ignoring case. They are ordered by name ignoring case, then as
    /// [`DaiHostSoftware`] says. Equal rows of one endpoint are returned once,
    /// and the total counts them once.
    ///
    /// The place to continue from is a row, which is excluded. To read on, pass
    /// the last row of a page. The place is the content of the row and stays valid
    /// when a table is replaced between two pages, also if it no longer has the
    /// row.
    ///
    /// Each page also lists every endpoint of the device whose software table is
    /// stored, with the time it was confirmed and whether it is partial, also if
    /// the table has no rows or none that match.
    ///
    /// # Errors
    ///
    /// Returns
    /// [`DaiHostReadError::InvalidLimit`](crate::DaiHostReadError::InvalidLimit)
    /// inside the error if the limit is not 1 to
    /// [`DAI_HOST_READ_MAX_LIMIT`](crate::DAI_HOST_READ_MAX_LIMIT), or an error,
    /// which holds no text of a table, if the database operation fails.
    pub fn dai_device_software(
        &self,
        customer_id: u32,
        device: Uuid,
        name_part: Option<&str>,
        page: &DaiPageRequest<DaiHostSoftware>,
    ) -> Result<Option<DaiHostPage<DaiHostSoftware>>> {
        self.dai()
            .device_software(customer_id, device, name_part, page)
    }

    /// Returns the page `page` selects of the ports the hosts of the device
    /// `device` names listen on, or `None` if it names no device of the customer.
    ///
    /// The rows are those of the stored listening port tables, ordered by port,
    /// then as [`DaiHostPort`] says. For the rest it is as
    /// [`dai_device_software`](Self::dai_device_software).
    ///
    /// # Errors
    ///
    /// The same as those of [`dai_device_software`](Self::dai_device_software).
    pub fn dai_device_ports(
        &self,
        customer_id: u32,
        device: Uuid,
        page: &DaiPageRequest<DaiHostPort>,
    ) -> Result<Option<DaiHostPage<DaiHostPort>>> {
        self.dai().device_ports(customer_id, device, page)
    }

    /// Returns the page `page` selects of the change history of the device
    /// `device` names, with the number of its entries, as one database
    /// snapshot holds them.
    ///
    /// The history holds the entries of the device and of every old id
    /// aliased to it, so that of a merge's survivor includes those of the
    /// devices merged into it, in any number of steps. Each entry has the id
    /// of the device it was recorded under and the version of that device.
    /// An old id is followed to the current device; an id that names no
    /// device of the customer has no entry.
    ///
    /// Entries are ordered by time, the newest first, which can differ from
    /// the version order, since a late observation makes an entry of its own
    /// time. Those of one time are ordered by the id they were recorded under
    /// and then by version, the highest first. To read on, pass the
    /// [`key`](crate::DaiDeviceChange::key) of the last entry of the page (of
    /// the first, backward). It stays valid when the device is merged into
    /// another between two pages, with either id as `device`.
    ///
    /// Retention deletes an entry the customer's history period
    /// ([`DaiSettings::history_retention_days`]) after its time.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_device_changes(
        &self,
        customer_id: u32,
        device: Uuid,
        page: &DaiPageRequest<DaiDeviceChangeKey>,
    ) -> Result<DaiPage<DaiDeviceChange>> {
        self.dai().device_changes(customer_id, device, page)
    }

    /// Returns the page `page` selects of the customer's identifier
    /// conflicts, only those in one of `states` if given, with the number of
    /// matching conflicts, as one database snapshot holds them at `now`.
    ///
    /// The latest last time comes first, and conflicts of one last time are
    /// ordered by id. To read on, pass the [`key`](crate::DaiConflict::key)
    /// of the last conflict of the page (of the first, backward).
    ///
    /// The devices of a conflict are given as
    /// [`dai_change_feed`](Self::dai_change_feed) gives those of a change:
    /// the current id, the representative name and the current IPs at `now`.
    ///
    /// Conflicts stored by the releases from 0.69.0 on that had no conflict
    /// id and state are not converted. While the customer has one, this
    /// function fails, and so do merges of the customer's devices and the
    /// application of an observation that clashes over the same account;
    /// [`apply_dai_retention_step`](Self::apply_dai_retention_step) fails
    /// whichever customer has it. Deleting those rows of the `dai conflicts`
    /// table once, when updating, resolves this.
    ///
    /// # Errors
    ///
    /// Returns an error if a conflict of the customer is stored in the
    /// earlier form, or if the database operation fails.
    pub fn dai_conflicts(
        &self,
        customer_id: u32,
        states: Option<&[DaiConflictState]>,
        page: &DaiPageRequest<DaiConflictKey>,
        now: i64,
    ) -> Result<DaiPage<DaiConflict>> {
        self.dai().conflict_list(customer_id, states, page, now)
    }

    /// Sets the state of the customer's identifier conflict of the id
    /// `conflict`, in one transaction, and returns its version afterwards.
    ///
    /// `expected_version` is the version the caller read. An observation that
    /// adds a device to the conflict raises it, so a conflict is never
    /// dismissed with a device the caller did not see. Any of the three
    /// states can be set from any other, which raises the version. Setting
    /// the state the conflict has changes nothing, the time the state was set
    /// included. Setting the state writes nothing to the change feed and
    /// changes no device.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and changing nothing, a
    /// [`DaiDeviceError`](crate::DaiDeviceError): `UnknownConflict` if the id
    /// names no conflict of the customer, as that of a deleted one or of
    /// another customer's does not; `StaleConflictVersion`, with the stored
    /// version, if `expected_version` is not it. Returns an error if the
    /// database operation fails.
    pub fn set_dai_conflict_state(
        &self,
        customer_id: u32,
        conflict: Uuid,
        expected_version: u64,
        state: DaiConflictState,
    ) -> Result<u64> {
        self.dai()
            .set_conflict_state(customer_id, conflict, expected_version, state, &now_nanos)
    }

    /// Searches the customer's devices and IP device rows for `text`, as one
    /// database snapshot holds them at `now`.
    ///
    /// `text` matches by each rule it fits, each match once; every rule but
    /// the operator asset id takes it with surrounding whitespace trimmed:
    ///
    /// - an IP address: every device with a stored binding or a fixed IP at
    ///   it in any site, and its IP device rows (as
    ///   [`dai_ip_only_devices`](Self::dai_ip_only_devices) lists them);
    /// - a MAC as `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or
    ///   `aabb.ccdd.eeff`, in any case: the device holding it now;
    /// - an operator asset id, exactly as given (an asset id is stored as
    ///   imported, spaces included): the device holding it;
    /// - a device id: the device with that current id, or the current
    ///   device of that old id;
    /// - a case-insensitive substring of any of a device's names;
    /// - a case-insensitive substring of a PTR name, NBNS computer name or mDNS
    ///   host name valid at `now` for an IP device row, once per row.
    ///
    /// Each match that names a device has the device's representative name,
    /// whatever the text matched, or none if the device has no name.
    ///
    /// With `include_accounts`, trimmed text of at least two characters also
    /// matches canonical account names and forms, ignoring case. Exact matches
    /// precede substrings ordered by canonical name. An account local to an
    /// endpoint is matched by NAME and its forms, not by the endpoint id. Up to
    /// 20 accounts follow device matches, displacing devices to preserve the
    /// total limit.
    /// With false the device-only behavior is preserved. At most
    /// [`DAI_SEARCH_MAX_MATCHES`] matches are returned, with `truncated` set
    /// if there were more. An empty text, or one of whitespace alone that
    /// no asset id equals, matches nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    ///
    /// [`DAI_SEARCH_MAX_MATCHES`]: crate::DAI_SEARCH_MAX_MATCHES
    pub fn dai_search(
        &self,
        customer_id: u32,
        text: &str,
        include_accounts: bool,
        now: i64,
    ) -> Result<DaiSearchResult> {
        self.dai().search(customer_id, text, include_accounts, now)
    }

    /// Returns the customer's collection status at `now`, as one database
    /// snapshot holds it.
    ///
    /// It lists, per stored site, for each gap kind (see
    /// [`dai_resolve`](Self::dai_resolve)) and O5 (so O1, O4 and O5, then each
    /// of O20, O27 and O31 the customer has on, in kind number order) the latest
    /// time a send carrying observations of it finished for one of its current sensors, with that
    /// sensor, active query enable state, DNS availability, last query, daily
    /// and thirty-day counts and up to 10,000 waiting targets, the current
    /// sensors the evidence gap's 24-hour rule leaves out of the site's
    /// compared time, and the pairs of the gap kinds left out because their
    /// first send has not finished, so none of O5. The current sensors of a site
    /// are those whose own site it is and those with a listed channel in it, so a sensor
    /// can be in the lists of several sites. Per sensor of the customer it
    /// lists its own current site, not those of its channels, last received
    /// record time, and the cursor and lag (`now` minus the cursor) of each
    /// kind the customer has on, O5 included; the customer's catch-up gaps still
    /// stored; the slots started within the last 30 days of which observations were left out, of any
    /// kind and because of any limit, newest first and joined where they follow each
    /// other, at most
    /// [`DAI_CUT_SLOTS_MAX_ENTRIES`](crate::DAI_CUT_SLOTS_MAX_ENTRIES) entries, with
    /// whether there are more; the daily
    /// counts of slots skipped by the catch-up limit, relay DHCP whose site
    /// could not be determined, observations filtered at receipt, observations
    /// not applied and devices O20 (ARP) and O37 (neighbor discovery) did not
    /// create because the per-site hourly creation cap they share was reached; the
    /// daily counts of account creations
    /// refused by the per-server daily cap, per date and responding server, in
    /// date and then server IP order (see
    /// [`apply_dai_slot`](Self::apply_dai_slot)); and the number of candidate
    /// ranges, those from router advertisements and host evidence included, as
    /// [`dai_range_candidates`](Self::dai_range_candidates) computes them.
    ///
    /// A sensor that has moved to another customer has no last received record
    /// time, no receipt and no catch-up gap from before the move for that customer, as
    /// a new one. A receipt counts only for the customer it was stored for, as for
    /// [`dai_sensor_kind_receipts`](Self::dai_sensor_kind_receipts), so a sensor that
    /// returned has its earlier one of each kind that no other customer received
    /// meanwhile. For the earlier customer it is no sensor any more, whether or not a
    /// site still lists it or a channel of it: nothing here shows it but the catch-up
    /// gaps, which are the customer's own up to the move, with what the sensor had not
    /// delivered by then, and the slots with observations left out that were stored for
    /// the customer. Its state holds back no waiting target.
    ///
    /// Storage sensors, as [`dai_resolve`](Self::dai_resolve) tells them, are
    /// left out of the sensors, the catch-up gaps, the slots with observations left out
    /// and each site's receipts, quiet sensors and unsent pairs, even if a site lists
    /// them, and the waiting targets are chosen without them. The daily counts and the
    /// candidate ranges still include what such a sensor added.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_collection_status(&self, customer_id: u32, now: i64) -> Result<DaiCollectionStatus> {
        self.dai().collection_status(customer_id, now)
    }

    /// Returns when observations of each kind were last stored for the customer
    /// from each of its sensors, in the order of the sensor name and the kind
    /// number, as one database snapshot holds it.
    ///
    /// The sensors are those the node table gives this customer, and no other one,
    /// now, storage sensors included. One that only a site still lists, for example
    /// because it has moved to another customer, is left out. Every kind received is
    /// returned, also one the customer has off by now, and also neighbor discovery
    /// (O37), which [`dai_collection_status`](Self::dai_collection_status) lists no
    /// receipt of. A sensor and kind without a receipt has no entry, and nothing here
    /// tells whether one was to be expected.
    ///
    /// The time is that at which a send with at least one observation of the kind was
    /// stored. It is kept with the customer it was stored for, and the last one
    /// replaces any before it:
    ///
    /// - right after a sensor has moved to this customer, it has no entry from the
    ///   network of the earlier one;
    /// - when a kind is received for this customer, the earlier customer's time of
    ///   that kind is gone. If the sensor returns there, it has no entry for the kind
    ///   until it is received again;
    /// - a kind not received for this customer meanwhile has the earlier customer's
    ///   time again once the sensor returns there.
    ///
    /// It answers whether or not device identification is on, and writes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_sensor_kind_receipts(&self, customer_id: u32) -> Result<Vec<DaiSensorKindReceipt>> {
        self.dai().kind_receipts(customer_id)
    }
}

impl Store {
    /// Stores one part of a batch of host observations received at `now`, in
    /// one optimistic transaction, and returns how many of its observations it
    /// refused.
    ///
    /// Each part is stored on its own, whether or not the others arrive. An
    /// observation is stored as unapplied under its customer, kind, slot
    /// start, endpoint, body and `send_id`. One that is already stored under
    /// them stays as it is, in every state, and is not refused, even if the
    /// customer's settings or the endpoint have changed since. So a repeated
    /// part changes nothing, while equal observations of two sends are two
    /// rows.
    ///
    /// These observations are refused, one at a time:
    ///
    /// - one whose body does not belong to the batch's kind;
    /// - one whose first or last seen time, or the time in its body, is
    ///   outside the slot;
    /// - one with a string longer than 512 bytes;
    /// - every one while the customer has device identification or the batch's
    ///   kind off;
    /// - one of an endpoint that is unknown or belongs to another customer.
    ///
    /// The warnings logged for them name the customer, the kind number, the
    /// slot and the endpoint, never a value of a body. They are in no counter
    /// of [`dai_collection_status`](Self::dai_collection_status).
    ///
    /// The method reads the customer's `dai site policy guard` row and its
    /// settings for update, so a store racing a settings write or the deletion
    /// of the customer conflicts with it and is checked again.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and writing nothing, a
    /// [`DaiBatchError`](crate::DaiBatchError) if the batch's kind is not
    /// `DcLog`, `WindowsLogon` or `LinuxLogon`, `slot_start` is not a multiple
    /// of 300 seconds, `part_count` is 0, or `part` is not below `part_count`.
    /// Returns an error if the database operation fails.
    pub fn store_dai_host_observations(
        &self,
        batch: &DaiHostObservationBatch,
        now: i64,
    ) -> Result<u32> {
        self.dai().store_host_observations(batch, now)
    }

    /// Applies up to `max_count` of the customer's unapplied host
    /// observations at `now`, in one optimistic transaction, and returns
    /// whether any are left.
    ///
    /// [`DAI_HOST_APPLY_DEFAULT_MAX_COUNT`](crate::DAI_HOST_APPLY_DEFAULT_MAX_COUNT)
    /// is the default `max_count`. The observations are applied in the order
    /// of slot start, then kind number, endpoint, body hash and `send_id`; one
    /// that arrives later for an earlier slot is among the next. A waiting
    /// observation is not applied.
    ///
    /// Applying one marks it as applied. A `Logon` whose phase is `Start` or
    /// whose way is `Network` also finds the account it names, local to the
    /// endpoint or of a domain, or creates it: the account gets the reported
    /// name, trimmed and without the domain, as a form, up to 16, and its first
    /// and last seen times widen by those of the observation. Any other
    /// observation of a logon or `sudo` changes no account, and none changes a device
    /// or a binding.
    ///
    /// A record of a domain controller log (`DcLog`) goes by the rules of "Domain
    /// controllers" in the documentation of the DAI module. In short, it has no effect
    /// if an operator denied the endpoint or its usable os table gives it another role
    /// than `domain_controller`; it *waits*, unmarked, as long as `HostState` is on and
    /// there is no usable os table; and otherwise a ticket finds or creates its
    /// account, counts logons on the device of the domain controller, is evidence of
    /// the account at the client's address, and, for a machine account, does to the
    /// bindings there what a verified O4 does. Only a confirmed domain controller also
    /// tells the account of a SID and changes the members of the privileged groups of its
    /// domain, by the rules of "Privileged accounts" there; such a change can wait for its
    /// group table too. [`process_dai_endpoints`](Self::process_dai_endpoints)
    /// makes the records that wait unapplied again.
    ///
    /// A start makes a *session*, an end closes one or waits, and logons and `sudo`
    /// are counted. The rules are those of "Logon sessions" in the documentation of
    /// the DAI module, which also has the numbers of the protocols and the limits.
    /// In short:
    ///
    /// - **Sessions.** A session ends at the earliest of its logoff, the next
    ///   reboot, the reuse of its number and 30 days, whatever arrives first. The
    ///   call reads the sessions of an endpoint once, and only those that started
    ///   within 30 days of the starts and ends it applies; the 30 days count from
    ///   the later start of a logon that made two sessions, whose starts are up to a
    ///   minute apart.
    /// - **Waiting.** An `end` that closes no session, also one displaced by an
    ///   earlier end, waits for 24 hours from `now`. A later call that applies a
    ///   start or an end of the endpoint uses it, and drops it once it waited longer.
    /// - **Counts.** A new session, a Windows logon over the network and a `sudo`
    ///   of a known account are counted in `dai logons` on the current device of the
    ///   endpoint, or, if it has none, only in
    ///   [`dai_host_collection_status`](Self::dai_host_collection_status).
    /// - **First use.** A new session of a domain account on an endpoint with a
    ///   device records that in `dai account devices`, and the first writes
    ///   `AccountFirstDevice`, or `PrivilegedAccountFirstDevice` for a privileged
    ///   account, to the change feed, unless the start is within 7 days of the first
    ///   seen time of the account or of when device identification was last turned
    ///   on. If a start that arrives late makes the start of a session the second one
    ///   of another, its logon, its use of the device and its change are taken back.
    /// - **Remote subject.** A remote IP is given the site of an address in a
    ///   server's record and the device bound there. One whose site is unknown is
    ///   recorded for
    ///   [`dai_host_collection_status`](Self::dai_host_collection_status).
    ///
    /// The client of a ticket that has an effect, and the remote IP of a remote
    /// session or an SSH one that starts or of a logon over the network, is also
    /// counted as evidence of its range if it is in none of the customer's registered
    /// networks, whether or not the endpoint has a device and an account is found; see
    /// [`dai_range_candidates`](Self::dai_range_candidates).
    ///
    /// About the accounts:
    ///
    /// - **Which account.** The rules are those of "The accounts of endpoints"
    ///   in the documentation of the DAI module. In short, a SID of a known domain
    ///   gives the domain account by its DNS name. Else, for Windows a domain
    ///   `AzureAD` or `MicrosoftAccount` and a domain controller give a domain
    ///   account; no domain, or one that equals a host name of the endpoint, a
    ///   local one; any other a domain account. For Linux a domain or a
    ///   separator (`\` or `@`) in the name gives a domain account; a name
    ///   missing from a usable, complete user table the domain account an O6
    ///   with this name would count on, if there is one; any other a local one.
    ///   The canonical name of a domain account is that of an O5, the
    ///   `NetBIOS` realm mapping included. A name without one gives no account.
    ///   What is stored of an endpoint is read once per call.
    /// - **Daily cap.** The observations of one endpoint create at most 200
    ///   accounts per UTC day of `now`, or 10,000 while it is a confirmed domain
    ///   controller. Past that, one that would create an
    ///   account creates none and adds 1 to the endpoint's refused count of the
    ///   date, which
    ///   [`dai_host_collection_status`](Self::dai_host_collection_status) gives;
    ///   accounts that exist are still found. From the customer's
    ///   `first_enabled_time` until 7 days after it there is no cap and nothing
    ///   is counted.
    /// - **Limits.** After a PC is renamed, its local accounts can be taken for
    ///   accounts of a domain with the new name until the endpoint sends a whole
    ///   table again, up to a day. A Linux user created since the last user
    ///   table, or left out of it as disabled, is taken for a domain account if
    ///   an O6 with that name would count on one. A domain user of a Linux host
    ///   whose name comes without a domain is local as long as no domain account
    ///   with that name is known, and an account created that way stays when the
    ///   domain account is found later.
    ///
    /// What is stored is applied after its kind or device identification is
    /// turned off, too. Only without any settings, as while the customer is
    /// being deleted, no account is found or created, no session made and nothing
    /// counted. The method reads the
    /// customer's `dai site policy guard` row and its settings for update, so a
    /// call racing the replacement of the `NetBIOS` realm table or the deletion
    /// of the customer conflicts with it, as does one racing the storage of an os
    /// table of an endpoint it applies an observation of, the denial that one is a
    /// domain controller, or a processing that changes the device or the sessions of
    /// one. Of two calls at the same time
    /// for one customer the later conflicts with the earlier and applies what
    /// follows. An observation stored during the call may be left without the
    /// answer telling so; [`dai_host_backlog`](Self::dai_host_backlog) then
    /// lists it.
    ///
    /// # Errors
    ///
    /// Returns an error, writing nothing, if `max_count` is 0, and an error if
    /// the database operation fails.
    pub fn apply_dai_host_observations(
        &self,
        customer_id: u32,
        max_count: usize,
        now: i64,
    ) -> Result<bool> {
        self.dai()
            .apply_host_observations(customer_id, max_count, now)
    }

    /// Returns, in customer order, every customer with unapplied host
    /// observations and the earliest slot start among them.
    ///
    /// A waiting observation is not counted. Customers with device
    /// identification off are listed too. A caller uses it to find the
    /// customer to pass to
    /// [`apply_dai_host_observations`](Self::apply_dai_host_observations)
    /// next.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_host_backlog(&self) -> Result<Vec<DaiHostBacklog>> {
        self.dai().host_backlog()
    }

    /// Records `agent` as the extractor of the customer's host evidence,
    /// leaving the stored status as it is.
    ///
    /// `agent` is any name by which the caller knows the agent again. The
    /// caller reads it back with
    /// [`dai_host_collection_status`](Self::dai_host_collection_status) after
    /// a restart, to give the role to the same agent. For a customer that has
    /// device identification or all four host kinds off it writes nothing,
    /// which is not an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_dai_host_extractor(&self, customer_id: u32, agent: &str) -> Result<()> {
        self.dai().record_host_extractor(customer_id, agent)
    }

    /// Stores `status`, received at `now` from `agent`, the extractor of the
    /// customer the status names, and adds the gaps it shows, in one
    /// optimistic transaction.
    ///
    /// The status replaces the stored one, and `agent` the stored extractor,
    /// except that:
    ///
    /// - a host kind without a last record time in the status keeps the stored
    ///   one. An entry of a kind that is no host kind is ignored;
    /// - a status without `extracting_since` leaves the stored `stored_until`
    ///   as it is.
    ///
    /// The gaps added are:
    ///
    /// - *interrupted*, from the stored `stored_until` to the status's
    ///   `extracting_since`, if the latter is later and is not the last
    ///   `extracting_since` stored, whichever agent sent it and however many
    ///   statuses without one came in between. A status without
    ///   `extracting_since`, or for a customer without a stored
    ///   `stored_until`, adds none;
    /// - *dropped*, each range `status.dropped` lists, whatever else the
    ///   status says. A range that ends before it starts is ignored.
    ///
    /// Of two gaps with the same start the one with the later end stays, and a
    /// dropped one before an interrupted one that ends at the same time. So
    /// storing the same status again adds nothing.
    ///
    /// For a customer that has device identification or all four host kinds
    /// off it writes nothing, neither the status nor a gap, which is not an
    /// error. The settings write that turns them off deletes the status row
    /// (see [`set_dai_settings`](Self::set_dai_settings)), so the first status
    /// after they are on again adds no interrupted gap.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn store_dai_host_status(
        &self,
        agent: &str,
        status: &DaiHostStatus,
        now: i64,
    ) -> Result<()> {
        self.dai().store_host_status(agent, status, now)
    }

    /// Returns the collection status of the customer's host evidence at `now`,
    /// as one database snapshot holds it.
    ///
    /// It holds the extractor with its last status, the earliest slot start of
    /// the customer's unapplied observations, and, for each of `DcLog`,
    /// `WindowsLogon` and `LinuxLogon`, the number of distinct endpoints whose
    /// stored observations were received in the 24 hours up to `now`, in any
    /// state. For `HostState` it is the number of distinct endpoints with a
    /// stored table whose `confirmed_at` is within the 24 hours before `now` or
    /// later, however many tables of an endpoint are.
    ///
    /// It also holds the addresses whose site was unknown by the rules of
    /// [`dai_network_sites`](Self::dai_network_sites), apart for the endpoints'
    /// own addresses and for those in the records of servers: the number of
    /// distinct addresses recorded in the 24 hours up to `now` in each /24,
    /// or /64 for `IPv6`, those with the most addresses first and then in
    /// network order, for at most
    /// [`DAI_UNKNOWN_SITE_MAX_NETWORKS`](crate::DAI_UNKNOWN_SITE_MAX_NETWORKS)
    /// networks each. An operator gives them a site with
    /// [`replace_dai_network_sites`](Self::replace_dai_network_sites), which
    /// removes none of them: they leave the counts after 24 hours.
    /// The status also holds the number of Windows endpoints whose latest status
    /// report ([`store_dai_endpoint_report`](Self::store_dai_endpoint_report))
    /// was received in the 24 hours up to `now` and says that the audit policy
    /// is off, the account creations refused by the daily cap of an endpoint
    /// ([`apply_dai_host_observations`](Self::apply_dai_host_observations)), per
    /// date and endpoint, in date and then endpoint id order, for the dates
    /// retention keeps, the logons that are in no logon count because their
    /// endpoint had no device when they were applied, per date of the application,
    /// for the same dates, the number of pairs of devices queued for
    /// [`merge_dai_queued_devices`](Self::merge_dai_queued_devices), and the number
    /// of endpoints whose latest status report was received in the 24 hours up to
    /// `now` and that have no device because they never sent an interface table,
    /// and, per date, the reports of endpoints that were not used because a
    /// sensor's binding gave the address to another device
    /// ([`process_dai_endpoints`](Self::process_dai_endpoints)).
    ///
    /// Last, it lists the endpoints that are or once were a confirmed domain
    /// controller, that an operator denied to be one
    /// ([`set_dai_domain_controller_denied`](Self::set_dai_domain_controller_denied)),
    /// or whose ticket records were used while `HostState` was off, in id order: see
    /// [`DaiDomainController`](crate::DaiDomainController).
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_host_collection_status(
        &self,
        customer_id: u32,
        now: i64,
    ) -> Result<DaiHostCollectionStatus> {
        self.dai().host_collection_status(customer_id, now)
    }

    /// Returns, in the order of their start, the customer's stored gaps that
    /// overlap `range`: the time ranges whose host records may be missing.
    ///
    /// Both `range` and a gap include their ends, so a gap that only touches
    /// `range` is returned, and so is one that starts before it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_host_gaps(&self, customer_id: u32, range: DaiTimeRange) -> Result<Vec<DaiHostGap>> {
        self.dai().host_gaps(customer_id, range)
    }

    /// Stores one part of a snapshot of a host state table received at `now`,
    /// in one optimistic transaction.
    ///
    /// It answers:
    ///
    /// - `Refused`, writing nothing, if the customer has device identification
    ///   or `HostState` off, if the endpoint is unknown or belongs to another
    ///   customer, or if `taken_at` is earlier than that of the stored table;
    /// - `Stored`, writing nothing, if the stored table has the same `taken_at`
    ///   and the same content hash: the snapshot was sent again;
    /// - `Staged` if other parts are still missing. The part is held, and the
    ///   stored table stays as it is;
    /// - `Stored` if this was the last missing part. The table is replaced in
    ///   the same transaction.
    ///
    /// Parts belong together if they agree on the customer, the endpoint, the
    /// table and `taken_at`; they can come in any order, and the store can be
    /// reopened between them. A repeated part replaces the held one. A part
    /// whose host name, content hash, `partial` or part count differs from that
    /// of the held ones discards them and is the first of a new set. So is one
    /// that arrives more than 10 minutes after the first part of its set.
    ///
    /// A snapshot sent with `partial` false replaces all rows of the table. One
    /// sent with `partial` true replaces the stored rows whose row key it
    /// contains, adds its other rows, keeps the stored rows whose key it does
    /// not contain, and leaves the table partial. The row keys are:
    ///
    /// - os and hardware: the single row;
    /// - interface: `name` and `address`;
    /// - listening port: `protocol`, `address` and `port`;
    /// - software: `name` and `publisher`;
    /// - user: `sid`, else `uid`, else `name`;
    /// - group: `sid`, else `gid`, else `name`.
    ///
    /// An absent key column equals only an absent one, and rows of one snapshot
    /// with the same key are all stored.
    ///
    /// The table keeps at most 5,000 rows, those of the snapshot before those
    /// kept from earlier ones, and at most 512 bytes of each text, the host
    /// name included and the content hash excepted. A longer text is cut at a
    /// character boundary, before row keys are compared. A table that lost rows
    /// or text to these limits is stored as partial. Whether a snapshot keeps
    /// earlier rows depends only on the `partial` it was sent with.
    ///
    /// `confirmed_at` becomes `taken_at`, but does not go back if the content
    /// hash is the stored one. A later snapshot is stored even if its content
    /// hash is the stored one, since the hash leaves out `last_boot` of the os
    /// table.
    ///
    /// Storing an interface table also records its MACs in `dai host macs`, and the
    /// first usable one that it was received at `now`; see "Endpoints and MACs" in
    /// the module documentation of `dai`. What the table means for the endpoint's
    /// device is decided by [`process_dai_endpoints`](Self::process_dai_endpoints).
    ///
    /// Storing an os or group table of a confirmed domain controller also records that
    /// it is one, if it is the first time, and updates the DNS name of the domain the
    /// two tables state in `dai domains`; see "Domain controllers" there. It also brings
    /// the members of the privileged groups of the domain, and the accounts they are, in
    /// line with the tables of its domain controllers; see "Privileged accounts" there.
    ///
    /// Storing an interface table of a server, or an os table that makes a server of
    /// its endpoint, also counts the addresses in the interface table that are in no
    /// registered network as evidence of their ranges; see
    /// [`dai_range_candidates`](Self::dai_range_candidates).
    ///
    /// The warnings logged for a refusal and for a table over a limit name the
    /// customer, the endpoint and the table, never a value of a row or the host
    /// name.
    ///
    /// The method reads the customer's `dai site policy guard` row and its
    /// settings for update, so a store racing a settings write or the deletion
    /// of the customer conflicts with it and is checked again.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and writing nothing, a
    /// [`DaiBatchError`](crate::DaiBatchError) if `part_count` is 0 or `part`
    /// is not below `part_count`. Returns an error if the database operation
    /// fails.
    pub fn store_dai_host_snapshot(
        &self,
        snapshot: &DaiHostSnapshot,
        now: i64,
    ) -> Result<DaiHostSnapshotOutcome> {
        self.dai().store_host_snapshot(snapshot, now)
    }

    /// Compares the snapshots `confirmation`, received at `now`, lists, whose
    /// tables their endpoints say have not changed, with the stored tables, in one
    /// optimistic transaction, and returns the tables that must be sent in
    /// full, each once, in the order they are first listed.
    ///
    /// For each entry, in the order given:
    ///
    /// - one of an endpoint that is unknown or belongs to another customer is
    ///   ignored, as is every entry while the customer has device
    ///   identification or `HostState` off: the snapshot would be refused;
    /// - one whose table is not stored is returned;
    /// - one whose `taken_at` is earlier than that of the stored table is
    ///   ignored;
    /// - one whose content hash is not the stored one is returned;
    /// - one whose content hash is the stored one confirms the table:
    ///   `confirmed_at` moves to the entry's `taken_at`, but only if that is
    ///   more than 1 hour later than the stored value.
    ///
    /// A complete table confirmed this way counts as a complete table received
    /// at that time. A partial one stays partial. A confirmed interface table also
    /// has the last times of its MACs in `dai host macs` moved and, if it is the
    /// first usable one of its endpoint, `now` recorded as when it was received. A
    /// confirmed os or group table does what storing it does to `dai domains` and to the
    /// members of the privileged groups, and a confirmed interface or os table counts
    /// the addresses of a server as storing it does.
    ///
    /// The method reads the customer's `dai site policy guard` row and its
    /// settings for update, so a confirmation racing a settings write or the
    /// deletion of the customer conflicts with it and is checked again.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn confirm_dai_host_snapshots(
        &self,
        confirmation: &DaiHostConfirmation,
        now: i64,
    ) -> Result<Vec<DaiHostTableId>> {
        self.dai().confirm_host_snapshots(confirmation, now)
    }

    /// Returns the stored `table` of the customer's `endpoint`, as one database
    /// snapshot holds it, or `None` if it was never received.
    ///
    /// A complete table without rows is returned as such. The table is returned
    /// however old it is, also while the customer has device identification or
    /// `HostState` off: the caller decides from
    /// [`confirmed_at`](DaiHostState::confirmed_at) whether it is recent
    /// enough.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_host_state(
        &self,
        customer_id: u32,
        endpoint: Uuid,
        table: DaiHostTable,
    ) -> Result<Option<DaiHostState>> {
        self.dai().host_state(customer_id, endpoint, table)
    }
}

impl Store {
    /// Stores what device identification takes from a status report of an
    /// endpoint, in one optimistic transaction.
    ///
    /// The caller passes every status report. This only stores it, as the
    /// endpoint's latest one, and, for each of its addresses, extends the
    /// latest period in which the endpoint reported it if the report was
    /// received at most 15 minutes after that, or else begins a new one, as
    /// [`SentaEndpointIpHistoryTable::record`](crate::SentaEndpointIpHistoryTable::record)
    /// does. [`process_dai_endpoints`](Self::process_dai_endpoints) does the
    /// rest later. It reads and writes no device, identifier or binding.
    ///
    /// The customer is the endpoint's. If the endpoint has no row, or its
    /// customer has device identification off, nothing is written, which is not
    /// an error. A store racing a settings write or the deletion of the
    /// customer conflicts with it and is checked again.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn store_dai_endpoint_report(&self, report: &DaiEndpointReport) -> Result<()> {
        self.dai().store_endpoint_report(report)
    }

    /// Records at `now` that a `DuplicateKey` event of `endpoint` happened at
    /// `happened_at`: two machines may be using one endpoint id.
    ///
    /// The key of the endpoint counts as duplicated until 24 hours after
    /// `happened_at`. A mark is never shortened, so an older event after a newer
    /// one changes nothing, and an event whose 24 hours are over at `now` is
    /// ignored. [`process_dai_endpoints`](Self::process_dai_endpoints) says what
    /// the mark does. If the endpoint has no row, or its customer has device
    /// identification off, nothing is written, which is not an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_dai_duplicate_key(
        &self,
        endpoint: Uuid,
        happened_at: i64,
        now: i64,
    ) -> Result<()> {
        self.dai().record_duplicate_key(endpoint, happened_at, now)
    }

    /// Marks `endpoint` of the customer as no domain controller at `now`, or, if not
    /// `denied`, takes that mark back, in one optimistic transaction.
    ///
    /// From then on the endpoint is no confirmed domain controller, and none of its
    /// `DcLog` observations has an effect when it is applied. What they did before
    /// stays: the accounts, their SIDs and the names of domains. Only the members and the
    /// baseline of the privileged groups of a domain are deleted, in the same transaction,
    /// if every endpoint that is or once was a confirmed domain controller of it is denied
    /// now; see "Privileged accounts" in the module documentation of `dai`. If the endpoint
    /// is a confirmed domain controller once the mark is taken back, its tables count again
    /// at once, unless device identification is off. A mark releases no
    /// observation that waits; one released later has no effect while the mark is
    /// there. Once it is taken back, the observations applied from then on count
    /// again, and those applied meanwhile do not. The mark can be set whatever the
    /// settings of the customer are. Setting it again changes nothing. See "Domain
    /// controllers" there.
    ///
    /// A call that races the application of observations, the storage of a table, a
    /// processing of the endpoint or a settings write has the result of one after
    /// the other.
    ///
    /// # Errors
    ///
    /// Returns, inside the error and writing nothing,
    /// [`DaiConfigError::UnknownEndpoint`](crate::DaiConfigError::UnknownEndpoint)
    /// if the endpoint is unknown or belongs to another customer. Returns an error
    /// if the database operation fails.
    pub fn set_dai_domain_controller_denied(
        &self,
        customer_id: u32,
        endpoint: Uuid,
        denied: bool,
        now: i64,
    ) -> Result<()> {
        self.dai().set_dc_denied(customer_id, endpoint, denied, now)
    }

    /// Returns the customer's endpoints with a stored report, in id order, with
    /// the time of the latest report of each.
    ///
    /// A caller compares the times with those of the reports it has processed
    /// to find what to pass to
    /// [`process_dai_endpoints`](Self::process_dai_endpoints). The reports are
    /// kept, and listed, when device identification is turned off.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_reported_endpoints(&self, customer_id: u32) -> Result<Vec<DaiReportedEndpoint>> {
        self.dai().reported_endpoints(customer_id)
    }

    /// Processes the latest reports of `endpoints`, endpoints of the customer,
    /// at `now`, in one optimistic transaction, and then releases the records of
    /// their domain controller logs that wait, in further ones.
    ///
    /// A caller runs this about once a minute for the endpoints whose latest
    /// report it has not processed or whose interface, os or hardware table it
    /// stored or confirmed meanwhile, and for every endpoint once after a restart
    /// and at least once an hour. `times` is one record the caller keeps for all of these
    /// calls; losing it delays finding that two endpoints are alive at the same time,
    /// can have step 10 link a DUID that it would not otherwise, as described below, and
    /// undoes nothing found before.
    ///
    /// Each report is processed once. For an endpoint whose latest report was
    /// processed before, only the time of that is added to `times`, and the report
    /// has nothing written, whatever changed meanwhile about other endpoints,
    /// devices and conflicts, and whether `times` was kept or is empty. Its next report is
    /// processed in full, also if it reports the same hardware. A report is told
    /// from the others of its endpoint by the time it was received.
    ///
    /// The exception is a re-approval that changed whether the endpoint itself
    /// is a VDI
    /// ([`reapprove_senta_endpoint_enrollment`](Self::reapprove_senta_endpoint_enrollment)):
    /// the first call with the endpoint after it processes the latest report
    /// once more, by the new state. A caller that does not pass the endpoint
    /// then has the change count from its next report on.
    ///
    /// The module documentation of `dai` states the rules; in this order, for
    /// all of `endpoints` with a report to process one step after the other, it:
    ///
    /// 1. takes over the time of the first report, the audit policy, the OS
    ///    family and the hardware, and moves the hardware identifiers of the
    ///    endpoint's device if the hardware changed;
    /// 2. puts an endpoint without a device on the device of another endpoint
    ///    with the same hardware, as a reinstalled one;
    /// 3. detaches the endpoint enrolled later of two that have the same
    ///    hardware, are alive at the same time and are on one device, and
    ///    records a conflict over the identifier they share;
    /// 4. moves the last seen time of the endpoint's device to the time of the
    ///    report, at most once a day, and makes one that is "not seen" active.
    ///
    /// Then, for those of `endpoints` with a stored report whose interface, os or
    /// hardware table was stored or confirmed since `times` last had it, that are
    /// on another device since, whose wait for a device is over, or that `times` does not
    /// know, as after a restart, it goes by these tables, by the rules of
    /// "Endpoints and MACs" in the module documentation of `dai`:
    ///
    /// 5. puts an endpoint without a device on its first one, an existing or a new
    ///    one, or has it wait for up to 24 hours, and computes the classification
    ///    of the device again if an os or hardware table of its endpoints was
    ///    stored or became usable since the last computation, an endpoint with a
    ///    stored os or hardware table came, or any endpoint left; see
    ///    "Classification" in the module documentation of `dai`;
    /// 6. gives the device the MACs and the machine account of the endpoint that no
    ///    device holds, and its host name, and records a conflict over an account
    ///    another device holds;
    /// 7. for each other device that holds a MAC of the endpoint, queues the pair
    ///    for [`merge_dai_queued_devices`](Self::merge_dai_queued_devices), makes
    ///    it a duplicate candidate, or leaves it alone. It merges nothing itself.
    ///
    /// Then, for those of `endpoints` whose os table was stored or confirmed since
    /// `times` last had it, or that `times` does not know, with or without a stored
    /// report:
    ///
    /// 8. ends the logon sessions that started more than 2 minutes before the
    ///    `last_boot` of the table, if it is usable, at that time, unless they ended
    ///    earlier, by the rules of "Logon sessions" in the module documentation of
    ///    `dai`. The `end` of a logon this displaces waits for 24 hours from `now`.
    ///
    /// Going by the same tables again changes nothing, and so `times` may be lost
    /// here too.
    ///
    /// Then, for those of `endpoints` with a stored report and something new since
    /// `times` last had them, by the rules of "MACs several devices share" in the module
    /// documentation of `dai`:
    ///
    /// 9. chooses again which endpoint was using a MAC that several devices share, for
    ///    the evidence of the last hour at the addresses the endpoint reported in it,
    ///    and has the bindings and RADIUS accounts derived again where that changed. The
    ///    `DHCPv6` Replies of that hour whose device such evidence of neighbor discovery
    ///    showed change with it.
    ///
    /// Then, for those of `endpoints` with a stored report and a device, by the rules of
    /// "DUIDs of endpoints" in the module documentation of `dai`:
    ///
    /// 10. links the `DHCPv6` client ids (DUIDs) whose leases gave the endpoint an
    ///     address it reported to the endpoint, by its reports up to 15 minutes before
    ///     `now` that `times` does not have as handled, or by all of them at an address
    ///     for which a Reply arrived late since.
    ///
    /// Last, for all of `endpoints` with a stored report, by the rules of
    /// "Addresses endpoints report" in the module documentation of `dai`:
    ///
    /// 11. stores and applies the reports of the addresses that count, 15 minutes
    ///     late, at the site each has now, which opens, extends or closes bindings
    ///     there, and records the addresses whose site is unknown. For an endpoint
    ///     whose reports do not change it writes at most every 15 minutes per
    ///     address. A report that is not used because a sensor's binding gives the
    ///     address to another device is counted for the date of `now`, unless it is the
    ///     end of a period that had ended before the reports are applied.
    ///
    /// Processing an endpoint again at the same `now`, with nothing else written in
    /// between, changes nothing in steps 9 and 11 either, whether `times` was kept or is
    /// empty, nor in step 10 if it was kept. What `times` holds mostly saves looking again
    /// at reports handled and periods that ended long ago, and has step 9 look at evidence
    /// that a MAC or a period first seen more than an hour ago could decide.
    ///
    /// With an empty one, step 10 looks at all stored reports again, by what is stored
    /// now. The links there were already stay, but a DUID that a second endpoint is found
    /// to support then overlaps. Whether that gives the same links depends on whether the
    /// address periods and the evidence are still stored, the interface table still says
    /// the same of the address, and no device got the MAC in the DUID since the reports
    /// were handled. An empty one can have step 10 link a DUID that it does not with the
    /// one kept, for example:
    ///
    /// - if the endpoints that reported an address at the same time came to be on one
    ///   device after their reports were handled, as by a merge; see "When the time of
    ///   processing matters" there;
    /// - if a report was handled and rejected by the interface table, as one that lists
    ///   the address on an interface that does not count, and a table taken after the
    ///   report replaced that one, which has neither the address nor one that counts in
    ///   its /64. The new table decides nothing about the report, which then links the
    ///   DUID if no endpoint of another device, or of none, reported the address at that
    ///   time.
    ///
    /// After that transaction, for each of `endpoints` that has a usable os table, or if
    /// `HostState` is off, it makes the records of its domain controller log that wait
    /// unapplied again, by the rules of "Domain controllers" there. It does so in
    /// transactions of at most 1,000 records, until it has looked at all, whatever made the
    /// endpoint known and whenever that was. Those that wait for the group table of a
    /// domain controller stay as they are until it is there. So a call that fails in
    /// between leaves
    /// only records that the next call with the endpoint releases.
    ///
    /// What step 5 and 6 change of the type, the OS family and the roles of a
    /// device goes to the change feed as after an observation, except a change
    /// that only comes from an endpoint starting or ceasing to report; see "The
    /// change feed" there.
    ///
    /// Step 1 leaves the hardware as it is, and step 2 is left out, for a report
    /// received while the key of the endpoint counted as duplicated
    /// ([`record_dai_duplicate_key`](Self::record_dai_duplicate_key)). Steps 2
    /// and 3 never move an endpoint an operator placed on its device, and step 7
    /// queues nothing for it. Steps 5 to 7 go by no table confirmed before the end
    /// of the time the key counted as duplicated, step 9 chooses the endpoint for no
    /// evidence from before that, and steps 10 and 11 use neither such a table nor a
    /// report from before that.
    ///
    /// An endpoint without a stored report of the customer goes through step 8 and
    /// what concerns domain controllers only, and one given twice is processed once.
    /// For a customer with device identification off it only releases the records that
    /// wait, by the same rules, and forgets the times of its reports in `times`.
    /// A call that races a merge, a split, an import, a dismissal, an observation
    /// of a MAC, an address or a DUID it decides from, a declaration of shared addresses, a
    /// re-approval, a settings write or the deletion of the customer conflicts with
    /// it and is run again.
    ///
    /// # Errors
    ///
    /// Returns an error, writing nothing, if `endpoints` has more than
    /// [`DAI_PROCESS_MAX_ENDPOINTS`](crate::DAI_PROCESS_MAX_ENDPOINTS) entries,
    /// and an error if the database operation fails. If that is one after the first
    /// transaction, what that did stays.
    pub fn process_dai_endpoints(
        &self,
        customer_id: u32,
        endpoints: &[Uuid],
        times: &mut DaiEndpointReportTimes,
        now: i64,
    ) -> Result<()> {
        self.dai()
            .process_endpoints(customer_id, endpoints, times, now)
    }

    /// Merges up to `max_count` of the customer's queued pairs of devices at
    /// `now`, those queued first first, each in its own optimistic transaction,
    /// and returns how many it merged and how many are left.
    ///
    /// [`process_dai_endpoints`](Self::process_dai_endpoints) queues the pairs an
    /// endpoint tells are one machine, and so does
    /// [`find_dai_duplicate_candidates`](Self::find_dai_duplicate_candidates). A
    /// caller runs this about once a minute, with
    /// [`DAI_MERGE_DEFAULT_MAX_COUNT`](crate::DAI_MERGE_DEFAULT_MAX_COUNT) unless
    /// it has reason for another number: a merge reads all identifiers of the
    /// customer. For a customer with device identification off it merges and
    /// changes nothing.
    ///
    /// The transaction of a merge checks all conditions of "Endpoints and MACs" in
    /// the module documentation of `dai` again. If one no longer holds, the pair
    /// leaves the queue without being merged, and becomes a duplicate candidate or
    /// not as described there. It counts towards `max_count`.
    ///
    /// The device created first survives. Everything else is as in
    /// [`merge_dai_devices`](Self::merge_dai_devices) without choices, except that
    /// the endpoints do not count as placed by an operator, and that the change
    /// entries of both devices have the source
    /// [`Automatic`](crate::DaiChangeSource::Automatic) and a
    /// [`reason`](crate::DaiDeviceChange::reason), the endpoint and the MAC.
    /// Nothing is written to the change feed. The merge is recorded for the
    /// endpoint, as at most 4 within 30 days are done for the endpoints of one
    /// device.
    ///
    /// A call that races an operator's merge, split, import or dismissal, an
    /// observation of the MAC or the deletion of the customer has the result of
    /// one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails. The pairs merged before
    /// stay merged.
    pub fn merge_dai_queued_devices(
        &self,
        customer_id: u32,
        max_count: usize,
        now: i64,
    ) -> Result<DaiMergeRun> {
        self.dai().merge_queued(customer_id, max_count, now)
    }

    /// Returns the MAC addresses that endpoints of the device `device` names
    /// reported in the 30 days before `now` and endpoints of other devices did
    /// too, in order, each with the endpoints of both, as one database snapshot
    /// holds them.
    ///
    /// They are those of adapters several machines use, such as that of a docking
    /// station, and no device is merged by one of them without an operator. An
    /// endpoint without a device is not among the others. An old device id is
    /// followed to the current device, and an id that names no device of the
    /// customer has no such MAC.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_shared_macs(
        &self,
        customer_id: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Vec<DaiSharedMac>> {
        self.dai().shared_macs(customer_id, device, now)
    }

    /// Returns the endpoints on the device `device` names, in id order, as one
    /// database snapshot holds them, each with the host name it gave when it last
    /// connected.
    ///
    /// An old device id is followed to the current device. An id that names no
    /// device of the customer has no endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_device_endpoints(
        &self,
        customer_id: u32,
        device: Uuid,
    ) -> Result<Vec<DaiDeviceEndpoint>> {
        self.dai().device_endpoints(customer_id, device)
    }

    /// Returns the current device of the customer's endpoint `endpoint`, or
    /// `None` if it has none. [`dai_resolve_endpoints`](Self::dai_resolve_endpoints)
    /// gives the one it was on at a time.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_endpoint_device(&self, customer_id: u32, endpoint: Uuid) -> Result<Option<Uuid>> {
        self.dai().endpoint_device(customer_id, endpoint)
    }

    /// Returns the periods in which the customer's endpoint `endpoint` reported
    /// each IP address, in the order of the address, `IPv4` before `IPv6`, and
    /// then of the start.
    ///
    /// They are the periods of the endpoint IP history
    /// ([`SentaEndpointIpHistoryTable`](crate::SentaEndpointIpHistoryTable)),
    /// for the reports since device identification was turned on, read by the
    /// endpoint alone.
    /// [`apply_dai_retention_step`](Self::apply_dai_retention_step) deletes a
    /// period 30 days after its last time.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_endpoint_addresses(
        &self,
        customer_id: u32,
        endpoint: Uuid,
    ) -> Result<Vec<DaiEndpointAddress>> {
        self.dai().endpoint_address_periods(customer_id, endpoint)
    }
}

impl Store {
    /// Returns every stored active answer row for the address from one snapshot.
    ///
    /// Includes no-name and no-response rows, even for a removed site, ordered
    /// newest first by first seen, then PTR, NBNS, mDNS and SSDP.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_answers(
        &self,
        customer_id: u32,
        site: &str,
        ip: IpAddr,
    ) -> Result<Vec<crate::DaiActiveAnswer>> {
        self.dai().active_answers(customer_id, site, ip)
    }

    /// Returns the customer's active query settings, disabled at revision zero if absent.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_query_settings(
        &self,
        customer: u32,
    ) -> Result<crate::DaiActiveQuerySettings> {
        self.dai().active_query_settings(customer)
    }

    /// Sets the customer's active query settings and increments their revision.
    ///
    /// # Errors
    /// Returns a [`crate::DaiActiveQueryError`] for a stale revision or invalid excluded ranges,
    /// or an error if the database operation fails. A refusal changes nothing.
    pub fn set_dai_active_query_settings(
        &self,
        customer: u32,
        expected_revision: u64,
        enabled: bool,
        excluded_ranges: &[ipnet::IpNet],
    ) -> Result<crate::DaiActiveQuerySettings> {
        self.dai()
            .set_active_query_settings(customer, expected_revision, enabled, excluded_ranges)
    }

    /// Returns active query settings for each stored site, in token order.
    ///
    /// A site without settings has empty ranges and DNS servers, rate 20 and revision zero.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_query_sites(&self, customer: u32) -> Result<Vec<crate::DaiActiveQuerySite>> {
        self.dai().active_query_sites(customer)
    }

    /// Sets a site's active query settings, checking globally for overlapping ranges.
    ///
    /// Normalizes and deduplicates networks, and preserves DNS server order while removing
    /// duplicates. Overlap errors reveal only the overlapping networks.
    ///
    /// # Errors
    /// Returns a [`crate::DaiActiveQueryError`] for an unknown site, stale revision, invalid
    /// field or overlapping ranges, or an error if the database operation fails.
    pub fn set_dai_active_query_site(
        &self,
        customer: u32,
        token: &str,
        expected_revision: u64,
        query_ranges: &[ipnet::IpNet],
        dns_servers: &[IpAddr],
        rate: u32,
    ) -> Result<crate::DaiActiveQuerySite> {
        self.dai().set_active_query_site(
            customer,
            token,
            expected_revision,
            query_ranges,
            dns_servers,
            rate,
        )
    }

    /// Returns enabled active query sites in customer and site token order.
    ///
    /// Requires DAI and active queries enabled, nonempty query ranges and no unfinished
    /// customer deletion job, including failed jobs.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_query_sites_enabled(&self) -> Result<Vec<crate::DaiActiveQueryEnabledSite>> {
        self.dai().active_query_sites_enabled()
    }

    /// Selects at most `max` IP device addresses eligible for querying at `now`.
    ///
    /// Uses one snapshot, applying internal and query ranges, exclusions, current bindings,
    /// fixed IPs, resolution progress and the one-day or seven-day re-query windows. The
    /// progress is that of the sensors that belong to the site, by their own site or by a
    /// listed channel, without the storage sensors, as [`dai_resolve`](Self::dai_resolve)
    /// tells them, and without a sensor that counts only for the time before its node
    /// was removed.
    /// Orders never-queried addresses first, then oldest query, latest activity and IP.
    /// Writes no selection state. Times are UTC nanoseconds since the UNIX epoch.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_query_targets(
        &self,
        customer: u32,
        token: &str,
        now: i64,
        max: usize,
    ) -> Result<Vec<IpAddr>> {
        self.dai().active_query_targets(customer, token, now, max)
    }

    /// Checks current configuration in one snapshot just before sending a packet.
    ///
    /// Passes a DNS server only for PTR packets. Requires both enable flags, no unfinished
    /// deletion job, an internal target in the site's query ranges and outside excluded ranges,
    /// and a supplied DNS server listed at the site and inside its query ranges.
    ///
    /// # Errors
    /// Returns an error if the database operation fails.
    pub fn dai_active_query_send_allowed(
        &self,
        customer: u32,
        token: &str,
        target: IpAddr,
        dns_server: Option<IpAddr>,
    ) -> Result<bool> {
        self.dai()
            .active_query_send_allowed(customer, token, target, dns_server)
    }

    /// Stores a query round's display-only answers, IP state and daily counts atomically.
    ///
    /// Drops results outside the site's current ranges, and an IP's results when the query
    /// time is at or before the last query time stored for that IP.
    /// All-not-sent IPs change nothing. Consecutive equal answers within 48 hours extend
    /// an interval; other sent results open an interval. Query times are UTC nanoseconds.
    ///
    /// # Errors
    /// Returns a [`crate::DaiActiveQueryError`] if any answer exceeds its list cap, or an
    /// error if the database operation fails. An invalid round changes nothing.
    pub fn store_dai_active_round(
        &self,
        customer: u32,
        token: &str,
        query_time: i64,
        results: &[crate::DaiActiveQueryRound],
    ) -> Result<()> {
        self.dai()
            .store_active_query_round(customer, token, query_time, results)
    }
}

impl Store {
    /// Replaces a customer's fingerprint label using the vocabulary applied at commit.
    ///
    /// At least one classification field is required. A name fixes its family;
    /// versions require that name. Stored labels survive later vocabulary changes.
    /// Equal labels do nothing; memo-only edits keep the time and compute nothing.
    /// Unchanged classification fields retain their original vocabulary validation
    /// and name's family, including when only the memo changes after a pack update.
    /// Other changes compute every indexed device atomically, with source operator.
    /// Interruption commits either all results or none. Labels survive loss of all
    /// devices. Override fields win; labels precede pack candidates, ordered DHCP,
    /// SYN, later set time, then smaller hash. Type and vendor decide independently;
    /// exactly one operator layer decides OS, with open fields filled only from
    /// matching family/name pack candidates. Label values have `fingerprint_operator`
    /// origin, without grade, evidence or conflict candidates.
    ///
    /// # Errors
    /// Returns a typed unknown-fingerprint or empty-label refusal, the same typed
    /// vocabulary errors as device overrides, or a database error. Refusals write nothing.
    pub fn set_dai_fingerprint_label(
        &self,
        customer: u32,
        kind: crate::DaiFingerprintKind,
        hash: &str,
        fields: &crate::DaiFingerprintLabelFields,
        memo: &str,
    ) -> Result<()> {
        self.dai().change_fingerprint_label(
            customer,
            kind,
            hash,
            Some((fields, memo)),
            now_nanos()?,
        )
    }

    /// Removes a label and atomically computes all indexed devices with source operator.
    /// Removing an absent label changes nothing. An unlabelled fingerprint matched
    /// by the pack leaves the index and list during that computation.
    ///
    /// # Errors
    /// Returns a typed unknown-fingerprint refusal or a database error.
    pub fn remove_dai_fingerprint_label(
        &self,
        customer: u32,
        kind: crate::DaiFingerprintKind,
        hash: &str,
    ) -> Result<()> {
        self.dai()
            .change_fingerprint_label(customer, kind, hash, None, now_nanos()?)
    }

    /// Returns a snapshot page ordered by device count descending, kind and hash.
    /// Filters optionally select one kind and labelled or unlabelled rows. Rows
    /// exist while indexed or labelled; matched fingerprints stay only if labelled.
    /// First and last seen are UTC dates of source rows held by indexed devices;
    /// orphan MAC sightings contribute only after a device acquires that MAC.
    /// Sightings update these dates without computing devices. There is no additional
    /// age limit beyond source input retention.
    ///
    /// # Errors
    /// Returns an error if stored rows cannot be read or decoded.
    pub fn dai_unknown_fingerprints(
        &self,
        customer: u32,
        kind: Option<crate::DaiFingerprintKind>,
        labelled: Option<bool>,
        request: &DaiPageRequest<crate::DaiFingerprintPageKey>,
    ) -> Result<DaiPage<crate::DaiUnknownFingerprint>> {
        Ok(self
            .dai()
            .unknown_fingerprint_list(customer, kind, labelled, request)?
            .1)
    }

    /// Returns all fingerprint export rows and the applied pack version in one snapshot.
    /// Rows use list order and serialize only kind, fingerprint, `fingerprint_hash`,
    /// devices, `first_seen`, `last_seen` and, when present, the set label fields.
    /// No installation identifiers, addresses, memo or label time leave the store.
    /// Fingerprint hashes are lowercase SHA-256 of RFC 8785 JSON: DHCP option 55
    /// in order and option 60 as UTF-8 or lowercase hex (empty is null); SYN TTL
    /// raised to 64/128/255, DF, window, scale, MSS and ordered options. Missing
    /// optional values are null, empty lists are arrays, and other inputs are ignored.
    /// DHCP pack coverage ignores client id type, architecture and IP TTL.
    ///
    /// # Errors
    /// Returns an error if stored rows cannot be read or decoded.
    pub fn export_dai_unknown_fingerprints(
        &self,
        customer: u32,
    ) -> Result<crate::DaiFingerprintExport> {
        let request = DaiPageRequest {
            from: None,
            direction: crate::DaiPageDirection::Forward,
            limit: usize::MAX,
        };
        let (pack_version, page) = self
            .dai()
            .unknown_fingerprint_list(customer, None, None, &request)?;
        let rows = page.rows.into_iter().map(|row| crate::DaiFingerprintExportRow { kind: row.kind, fingerprint: row.fingerprint, fingerprint_hash: row.fingerprint_hash, devices: row.devices, first_seen: row.first_seen, last_seen: row.last_seen, label: row.label.map(|label| {
            let fields = label.fields;
            let mut value = serde_json::json!({"device_type": fields.device_type, "os_family": fields.os_family, "os_name": fields.os_name, "os_version": fields.os_version, "vendor": fields.vendor});
            if let Some(object) = value.as_object_mut() { object.retain(|_, value| !value.is_null()); }
            value
        }) }).collect();
        Ok(crate::DaiFingerprintExport { pack_version, rows })
    }
}

impl Store {
    /// Returns accounts ordered by id from one snapshot at `now`, with a matching total.
    /// Filters are combined; name substrings match trimmed NAME only, ignoring case.
    /// Starting ids follow aliases, and alias ids are ordered by change time then id.
    /// The row of an account local to an endpoint has NAME as its name, and gives the endpoint
    /// and the device that is on now, if any; so do the other reads and the edit of accounts.
    /// `privileged`, in the filter too, is the effective privilege. Each privileged group of an
    /// account is given with its name and when a table last had the member; "Privileged
    /// accounts" in the documentation of the DAI module tells where the groups come from.
    /// # Errors
    /// Returns an error if reading the database fails.
    pub fn dai_accounts(
        &self,
        customer_id: u32,
        filter: &DaiAccountFilter,
        page: &DaiPageRequest<Uuid>,
        now: i64,
    ) -> Result<DaiPage<DaiAccountListRow>> {
        self.dai().account_list(customer_id, filter, page, now)
    }
    /// Returns account detail from one snapshot, following aliases, or none for an unknown id.
    /// Includes stored forms and the latest 50 bindings and device sessions, newest first.
    /// Stored ends keep their flag; an unstored inactivity end at or before `now` is estimated,
    /// and an inactivity end after `now` is open. Rows are found by scanning the customer's families.
    /// # Errors
    /// Returns an error if reading the database fails.
    pub fn dai_account(
        &self,
        customer_id: u32,
        account: Uuid,
        now: i64,
    ) -> Result<Option<DaiAccountDetail>> {
        self.dai().account_detail(customer_id, account, now)
    }
    /// Returns logons for the 30 UTC days ending today from one snapshot, following aliases.
    /// Returns none for an unknown account. Pages hold at most 100 rows, newest date first,
    /// then source, target and protocol ascending; the cursor is exclusive.
    /// The logons are those sensors saw and those endpoints reported; "Logon counts" in the
    /// documentation of the DAI module has their protocol numbers.
    /// # Errors
    /// Returns an error if the timestamp or database read fails.
    pub fn dai_account_logons(
        &self,
        customer_id: u32,
        account: Uuid,
        page: &DaiPageRequest<DaiLogonKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogon>>> {
        self.dai().account_logons(customer_id, account, page, now)
    }
    /// Returns the logon sessions of the account `account` names that overlap the
    /// closed range `range`, as one database snapshot holds them at `now`, or
    /// `None` if it names no account of the customer.
    ///
    /// They are those that started at or before the end of `range` and are open
    /// or ended at or after its start, on whatever endpoint, newest start first
    /// and then by endpoint and session. A page holds at most
    /// [`DAI_LOGON_SESSION_MAX_ROWS`](crate::DAI_LOGON_SESSION_MAX_ROWS) rows; the
    /// cursor is exclusive. `total` counts the sessions of all pages.
    ///
    /// "Logon sessions" in the documentation of the DAI module tells what a
    /// session is and how it ends. One that nothing ended is given as expired from
    /// 30 days after its start on, and as open before. An old account id is
    /// followed to the current account, and an old device id, in the remote
    /// subject too, to the current device. Whether the account is an administrator of the
    /// host is told by the tables the endpoint has now, as
    /// [`dai_device_administrators`](Self::dai_device_administrators) reads them, each once
    /// per call.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_account_sessions(
        &self,
        customer_id: u32,
        account: Uuid,
        range: DaiTimeRange,
        page: &DaiPageRequest<DaiLogonSessionKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogonSession>>> {
        self.dai()
            .account_sessions(customer_id, account, range, page, now)
    }

    /// Returns the logon sessions of the device `device` names that overlap the
    /// closed range `range`, as [`dai_account_sessions`](Self::dai_account_sessions)
    /// does those of an account, or `None` if it names no device of the customer.
    ///
    /// They are the sessions of the endpoints that are on the device now, whatever
    /// device those were on when somebody logged on.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_device_sessions(
        &self,
        customer_id: u32,
        device: Uuid,
        range: DaiTimeRange,
        page: &DaiPageRequest<DaiLogonSessionKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogonSession>>> {
        self.dai()
            .device_sessions(customer_id, device, range, page, now)
    }

    /// Returns the logons over the network (`WindowsNetwork`, 8) to the device
    /// `device` names for the 30 UTC days ending today, each with its account, as
    /// one database snapshot holds them, or `None` if it names no device of the
    /// customer.
    ///
    /// They are those counted on the device or on one that was merged into it
    /// since. Unlike the sessions, they stay with the device they were counted on
    /// when an endpoint leaves it. A page holds at most 100 rows, newest date
    /// first, then source, target, protocol and account ascending; the cursor is
    /// exclusive. Subjects are given as they were counted. The method reads the
    /// logons of every account of the customer on these days.
    ///
    /// # Errors
    ///
    /// Returns an error if the date of `now` is out of range or the database
    /// operation fails.
    pub fn dai_device_network_logons(
        &self,
        customer_id: u32,
        device: Uuid,
        page: &DaiPageRequest<DaiDeviceLogonKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiDeviceLogon>>> {
        self.dai()
            .device_network_logons(customer_id, device, page, now)
    }

    /// Returns accounts from one snapshot, preserving input order and duplicates and following aliases.
    /// Unknown ids return none; at most 1,000 ids are accepted.
    /// # Errors
    /// Returns `DaiAccountsByIdError::TooManyIds` inside the error above the limit, or a database error.
    pub fn dai_accounts_by_id(
        &self,
        customer_id: u32,
        ids: &[Uuid],
        now: i64,
    ) -> Result<Vec<(Uuid, Option<DaiAccountListRow>)>> {
        self.dai().accounts_by_id(customer_id, ids, now)
    }
    /// Returns the current id and the name of each of the customer's devices
    /// `devices` and accounts `accounts`, from one database snapshot: the
    /// representative name of a device, the canonical name of an account, which
    /// for one local to an endpoint is NAME alone.
    ///
    /// Each list has one entry per id given, in the same order, repeated ids
    /// included; either may be empty. An id that was merged away is followed
    /// to the current device or account. An id that names nothing of the
    /// customer, as one of another customer, has neither a current id nor a
    /// name, and a device without a name has a current id and no name.
    ///
    /// # Errors
    ///
    /// Returns, inside the error,
    /// [`DaiNamesByIdError::TooManyDevices`](crate::DaiNamesByIdError::TooManyDevices)
    /// or
    /// [`DaiNamesByIdError::TooManyAccounts`](crate::DaiNamesByIdError::TooManyAccounts)
    /// if a list has more than
    /// [`DAI_NAMES_BY_ID_MAX_IDS`](crate::DAI_NAMES_BY_ID_MAX_IDS) ids.
    /// Returns an error if the database operation fails.
    pub fn dai_names_by_id(
        &self,
        customer_id: u32,
        devices: &[Uuid],
        accounts: &[Uuid],
    ) -> Result<DaiNames> {
        self.dai().names_by_id(customer_id, devices, accounts)
    }
    /// Edits kind and operator privilege atomically, following aliases, without changing any
    /// device version. Leaving one out keeps it, so an edit of the kind alone never changes the
    /// privilege. With [`DaiOperatorPrivilege::NotSet`] the groups of the account decide again.
    /// Giving a kind sets its source to Operator. Only a change to kind, source or operator
    /// privilege increments revision; equal edits write nothing. Privilege-only edits preserve
    /// kind source. A change of the kind and one of the operator privilege are each in the
    /// change history of the account
    /// ([`dai_account_changes`](Self::dai_account_changes)), at the time of the write.
    /// An edit of an account local to an endpoint changes no account of another endpoint.
    /// # Errors
    /// Returns `DaiAccountError` for unknown ids, stale revisions (including stored revision),
    /// assigning Machine or editing a machine kind. Machine privilege remains editable.
    /// Database failures also return errors; refusals write nothing.
    pub fn update_dai_account(
        &self,
        customer_id: u32,
        account: Uuid,
        expected_revision: u64,
        kind: Option<DaiAccountKind>,
        privilege: Option<DaiOperatorPrivilege>,
    ) -> Result<DaiAccountListRow> {
        self.dai().update_account(
            customer_id,
            account,
            expected_revision,
            kind,
            privilege,
            &now_nanos,
        )
    }
    /// Returns the changes of the account `account` names, or `None` if it names no
    /// account of the customer, from one snapshot, following aliases.
    ///
    /// They are those of its privilege, its kind and its name, and the merges of others into
    /// it; see "Privileged accounts" in the documentation of the DAI module. Those of the
    /// accounts merged into it are included, each with the account it was recorded under. The
    /// newest come first, those of one time by sequence number descending and then by that
    /// account ascending. A page holds at most
    /// [`DAI_ACCOUNT_CHANGE_MAX_ROWS`](crate::DAI_ACCOUNT_CHANGE_MAX_ROWS) rows; the cursor
    /// is exclusive. `total` counts the changes of all pages.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_account_changes(
        &self,
        customer_id: u32,
        account: Uuid,
        page: &DaiPageRequest<DaiAccountChangeKey>,
    ) -> Result<Option<DaiPage<DaiAccountChange>>> {
        self.dai().account_changes_of(customer_id, account, page)
    }

    /// Returns the directory domains of the customer whose privileged groups are known, by
    /// SID, from one snapshot: those with a baseline or a member, also a removed one.
    ///
    /// Each has the numbers of its current members and of those of them that are groups,
    /// each member counted once however many groups have it. The five privileged groups of
    /// the domain are in neither. A member counts as a group if no account has its SID, and
    /// the SID is that of a group in a group table of a domain controller that is not
    /// denied, or one that every domain uses for a group.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_privileged_domains(&self, customer_id: u32) -> Result<Vec<DaiPrivilegedDomain>> {
        self.dai().privileged_domains(customer_id)
    }

    /// Returns the administrators of the hosts of the device `device` names, one entry per
    /// endpoint now on it in id order, from one snapshot, or `None` if it names no device of
    /// the customer. An old device id is followed to the current device.
    ///
    /// They are read from the user and group tables of each endpoint that are usable at
    /// `now`, by the rules of "The administrators of a host" in the documentation of the DAI
    /// module. An endpoint without such a table has an entry without it, whose
    /// administrators may be missing.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn dai_device_administrators(
        &self,
        customer_id: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Option<Vec<DaiHostAdministrators>>> {
        self.dai().device_administrators(customer_id, device, now)
    }

    /// Sets the device's only machine account, following device aliases.
    /// Trims and ASCII-uppercases NAME$@REALM: exactly one @, a nonempty realm,
    /// and a single NAME component of at least two characters without slash or backslash.
    /// A changed mark records confirmation time, one operator version and change entry,
    /// and links an existing account with an equal canonical name regardless of kind or
    /// name form, without creating one. An identical sole mark
    /// writes nothing, including confirmation time, except that conflicts are
    /// deleted as follows. No bindings or recomputation change.
    /// The operator decides who holds the accounts, so the conflicts over every
    /// account the device held and over the account set are deleted, also when
    /// the device held only that account already.
    /// # Errors
    /// Returns `DaiDeviceError` for unknown device, stale version, invalid form or another
    /// holder (device id only), or a database error. Refusals write nothing.
    pub fn set_dai_device_machine_account(
        &self,
        customer_id: u32,
        device: Uuid,
        expected_version: u64,
        account: &str,
    ) -> Result<()> {
        self.dai().change_machine_account(
            customer_id,
            device,
            expected_version,
            Some(account),
            &now_nanos,
        )
    }
    /// Removes all device machine accounts, following aliases, retaining their earlier owner.
    /// Clears existing matching accounts' machine device. A change writes one operator version
    /// and change entry; no marks means no write. No bindings or recomputation change.
    /// The conflicts over the accounts removed are deleted.
    /// # Errors
    /// Returns `DaiDeviceError` for unknown devices or stale versions, or a database error.
    /// Refusals write nothing.
    pub fn remove_dai_device_machine_account(
        &self,
        customer_id: u32,
        device: Uuid,
        expected_version: u64,
    ) -> Result<()> {
        self.dai()
            .change_machine_account(customer_id, device, expected_version, None, &now_nanos)
    }
}

//! The read against a plain model of the rules on random bindings: the model
//! knows all bindings, decides the device of each hour for itself, and asks
//! `dai_resolve` for `bound`.

use std::collections::HashSet;

use super::*;

/// The hours the model covers. No binding starts outside them, and what is inherited
/// from the beginning starts with them.
const FIRST: i64 = -240;
const PAST: i64 = 170;
const IPS: [&str; 5] = [X, Y, Z, V, U];
const DEVICES: std::ops::RangeInclusive<u128> = 1..=3;

/// How often random bindings are compared.
const ROUNDS: usize = 150;

/// A small generator, so that a failure can be repeated.
struct Random(u64);

impl Random {
    /// Returns a number in `[from, to)`.
    fn pick(&mut self, from: i64, to: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        from + i64::try_from(self.0 % u64::try_from(to - from).unwrap()).unwrap()
    }

    /// Returns true `percent` times of a hundred.
    fn chance(&mut self, percent: i64) -> bool {
        self.pick(0, 100) < percent
    }

    fn device(&mut self) -> u128 {
        u128::try_from(self.pick(1, 4)).unwrap()
    }

    /// Returns bindings of one address that do not overlap.
    fn bindings(&mut self) -> Vec<Stored> {
        let mut bindings: Vec<Stored> = Vec::new();
        let mut free = FIRST + 10;
        for _ in 0..self.pick(0, 7) {
            let start = free + if self.chance(30) { 0 } else { self.pick(0, 90) };
            if start >= PAST - 45 {
                break;
            }
            let last = start + if self.chance(30) { 0 } else { self.pick(0, 50) };
            let mut stored = seen(self.device(), start, last).inactive_after(self.pick(1, 45));
            stored.shared = self.chance(30);
            if self.chance(50) {
                stored.lease = Some(last + self.pick(0, 45));
            }
            free = last + stored.inactive;
            if self.chance(60) {
                // Closed, sometimes by the next binding, sometimes too late.
                let end = (last + self.pick(0, 50)).max(start + 1);
                stored.end = Some(end);
                stored.estimated = end >= free && self.chance(50);
                free = free.min(end);
            }
            bindings.push(stored);
        }
        bindings
    }

    /// Returns what is stored of an address at a site.
    fn address(&mut self) -> Address {
        let bindings = self.bindings();
        let fixed = self.chance(15).then(|| self.device());
        let shared = match self.pick(0, 20) {
            0 => vec![(self.pick(-150, 20), None)],
            1 | 2 => {
                let from = self.pick(-150, 20);
                vec![(from, Some(from + self.pick(1, 60)))]
            }
            _ => Vec::new(),
        };
        Address {
            bindings,
            fixed,
            shared,
        }
    }
}

/// What is stored of one address at one site.
#[derive(Clone, Debug, Default)]
struct Address {
    bindings: Vec<Stored>,
    fixed: Option<u128>,
    shared: Vec<(i64, Option<i64>)>,
}

/// A claim as the model sees it, in hours.
#[derive(Clone, Debug)]
struct Model {
    start: i64,
    end: i64,
    device: u128,
    shared_adapter: bool,
    is_observed: bool,
    last: i64,
    /// The lease end, and whether it is where the lease ended.
    lease: Option<(i64, bool)>,
}

fn day(hour: i64) -> i64 {
    hour.div_euclid(24)
}

/// Returns the day of the end of what lasts from `start` to `end`.
fn end_day(start: i64, end: i64) -> i64 {
    if end > start {
        day(end - 1)
    } else {
        day(start)
    }
}

impl Model {
    /// Returns the end of the certain time and whether the lease ended it.
    fn certain(&self, next: Option<&Self>) -> (i64, bool) {
        if self.is_observed && next.is_none_or(|next| next.start > self.end) {
            return (self.end, false);
        }
        let (end, by_lease) = match self.lease {
            Some((lease, is_end)) if lease > self.last => (lease, is_end),
            _ => (self.last, false),
        };
        let limit = next.map_or(self.end, |next| self.end.min(next.start));
        (end.min(limit), by_lease && end <= limit)
    }
}

/// Returns the claims of an address in the periods `periods`, each from an hour to
/// an hour at the site with what is stored there.
fn claims(periods: &[(i64, i64, &Address)]) -> Vec<Model> {
    let mut claims = Vec::new();
    for (from, to, address) in periods {
        let (from, to) = (*from, *to);
        let mut of_period = Vec::new();
        for stored in &address.bindings {
            let inactive = stored.last + stored.inactive;
            let end = match stored.end {
                Some(end) if !stored.estimated => end.min(inactive),
                _ => inactive,
            };
            if stored.start >= to || end <= from {
                continue;
            }
            of_period.push(Model {
                start: stored.start.max(from),
                end: end.min(to),
                device: stored.device,
                shared_adapter: stored.shared,
                is_observed: stored.end == Some(end) && !stored.estimated && end <= to,
                last: stored.last.clamp(from, to),
                lease: stored
                    .lease
                    .map(|lease| (lease.clamp(from, to), (from..=to).contains(&lease))),
            });
        }
        if let Some(fixed) = address.fixed {
            // The device of each hour, one claim for each run of hours of one binding
            // or of none.
            let mut hour = from;
            while hour < to {
                let binding = of_period
                    .iter()
                    .find(|claim| claim.start <= hour && hour < claim.end);
                let end = match binding {
                    Some(claim) => claim.end,
                    None => of_period
                        .iter()
                        .map(|claim| claim.start)
                        .find(|start| *start > hour)
                        .unwrap_or(to),
                };
                claims.push(Model {
                    start: hour,
                    end,
                    device: binding.map_or(fixed, |claim| claim.device),
                    shared_adapter: binding.is_some_and(|claim| claim.shared_adapter),
                    is_observed: false,
                    last: end,
                    lease: None,
                });
                hour = end;
            }
        } else {
            claims.extend(of_period);
        }
    }
    claims
}

/// Returns the index of the claim that has the address at `hour` by rules 3 to 7.
fn holder(claims: &[Model], hour: i64) -> Option<usize> {
    let after = claims.partition_point(|claim| claim.start <= hour);
    let next = claims.get(after);
    let Some(at) = after.checked_sub(1) else {
        return next.map(|_| 0);
    };
    let claim = &claims[at];
    let Some(next) = next else {
        return (day(hour) <= end_day(claim.start, claim.end)).then_some(at);
    };
    if claim.device == next.device {
        return Some(at);
    }
    let (end, by_lease) = claim.certain(Some(next));
    let last_day = end_day(claim.start, end);
    let is_next = if day(next.start) == last_day {
        let was_gone = by_lease && claim.last + end < 2 * 24 * last_day;
        hour >= if was_gone { 24 * last_day } else { end }
    } else {
        day(hour) > last_day
    };
    Some(if is_next { after } else { at })
}

/// The hours of each claim of an address, with rule 1 applied.
fn divide(claims: &[Model], periods: &[(i64, i64, &Address)]) -> Vec<HashSet<i64>> {
    let mut held = vec![HashSet::new(); claims.len()];
    for hour in FIRST..PAST {
        let is_shared = periods.iter().any(|(from, to, address)| {
            (*from..*to).contains(&hour)
                && address.shared.iter().any(|(from, to)| match to {
                    Some(to) => (*from..*to).contains(&hour),
                    None => true,
                })
        });
        if !is_shared && let Some(at) = holder(claims, hour) {
            held[at].insert(hour);
        }
    }
    held
}

/// Applies rule 8 to `held`, the hours of the claims of each of [`IPS`].
fn take_out(lines: &[Vec<Model>], held: &mut [Vec<HashSet<i64>>]) {
    for device in DEVICES {
        let mut all: Vec<(i64, usize, usize)> = Vec::new();
        for (line, claims) in lines.iter().enumerate() {
            for (at, claim) in claims.iter().enumerate() {
                if claim.device == device {
                    all.push((claim.start, line, at));
                }
            }
        }
        all.sort_unstable();
        for (start, line, at) in all {
            for (other, claims) in lines.iter().enumerate() {
                if other == line || ip(IPS[other]).is_ipv4() != ip(IPS[line]).is_ipv4() {
                    continue;
                }
                let earlier: Vec<usize> = (0..claims.len())
                    .filter(|at| claims[*at].device == device && claims[*at].start < start)
                    .collect();
                let Some(last) = earlier.last() else {
                    continue;
                };
                let end = claims[*last].certain(claims.get(last + 1)).0;
                if day(claims[*last].start) == day(start) || end >= start {
                    continue;
                }
                for earlier in earlier {
                    let had = held[other][earlier].clone();
                    held[line][at].retain(|hour| day(*hour) >= day(start) || !had.contains(hour));
                }
            }
        }
    }
}

/// Each hour of an address a device has, with whether it is bound and the adapter
/// shared.
type Used = BTreeMap<(IpAddr, i64), (bool, bool)>;

/// Returns the device `dai_resolve` gives for each of [`IPS`] at each hour of the
/// window, at `site`.
fn resolved(w: &World, site: &str) -> BTreeMap<(IpAddr, i64), String> {
    let items: Vec<DaiResolveItem> = IPS
        .iter()
        .flat_map(|addr| (0..24).map(|hour| at(Some(site), addr, h(hour))))
        .collect();
    let answers = w
        .store
        .dai_resolve(CUSTOMER, &items, crate::DaiResolveOptions::default(), LATER)
        .unwrap();
    items
        .iter()
        .zip(answers)
        .map(|(item, answer)| {
            let DaiResolveWhen::At(time) = item.when else {
                unreachable!("every item is a time");
            };
            ((item.ip, hours(time)), answer.unwrap().subject)
        })
        .collect()
}

/// Returns the hours of the entry of a device, and the days of each address that are
/// mixed.
fn of_entry(entry: &DeviceOccupancies) -> (Used, BTreeSet<(IpAddr, i64)>) {
    let mut used = Used::new();
    let mut mixed = BTreeSet::new();
    let mut before: Option<&Occupancy> = None;
    for occupancy in &entry.occupancies {
        assert!(occupancy.start < occupancy.end);
        if let Some(before) = before {
            assert!((before.ip, before.end) <= (occupancy.ip, occupancy.start));
            // They are split only where something changes.
            assert!(
                (before.ip, before.end) != (occupancy.ip, occupancy.start)
                    || (before.bound, before.shared_adapter)
                        != (occupancy.bound, occupancy.shared_adapter)
            );
        }
        for hour in hours(occupancy.start)..hours(occupancy.end) {
            let value = (occupancy.bound, occupancy.shared_adapter);
            assert_eq!(used.insert((occupancy.ip, hour), value), None);
        }
        for start in &occupancy.mixed {
            assert!(*start < occupancy.end && occupancy.start < start + DAY);
            mixed.insert((occupancy.ip, hours(*start)));
        }
        before = Some(occupancy);
    }
    (used, mixed)
}

/// Stores what is at `addresses`, by site and address, in place of all before.
fn store(w: &World, sites: &[String; 2], addresses: &[Vec<Address>]) {
    w.clear();
    let mut fixed: BTreeMap<u128, Vec<(&str, &str)>> = BTreeMap::new();
    for (site, addresses) in sites.iter().zip(addresses) {
        for (addr, address) in IPS.iter().zip(addresses) {
            w.bind_at(site, addr, &address.bindings);
            if !address.shared.is_empty() {
                w.share(site, addr, &address.shared);
            }
            if let Some(device) = address.fixed {
                fixed.entry(device).or_default().push((site, addr));
            }
        }
    }
    for device in DEVICES {
        w.put_device(device, fixed.get(&device).map_or(&[], Vec::as_slice));
    }
}

#[test]
fn random_bindings_are_divided_as_the_model_does() {
    let w = world();
    let sites = [w.site.clone(), w.create_site("other")];
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let mut entries = 0;
    for round in 0..ROUNDS {
        let addresses: Vec<Vec<Address>> = (0..2)
            .map(|_| (0..IPS.len()).map(|_| random.address()).collect())
            .collect();
        store(&w, &sites, &addresses);

        // The hours at which the policy moves between the two sites.
        let mut moves: Vec<i64> = (0..random.pick(0, 4))
            .map(|_| random.pick(-150, 60))
            .collect();
        moves.sort_unstable();
        moves.dedup();
        let history: Vec<(i64, &str)> = moves
            .iter()
            .enumerate()
            .map(|(n, hour)| (*hour, sites[(n + 1) % 2].as_str()))
            .collect();
        w.move_policy(&history);
        let starts: Vec<i64> = std::iter::once(FIRST)
            .chain(moves.iter().copied())
            .collect();
        let end_site = (starts.partition_point(|start| *start < 24) - 1) % 2;

        let mut lines = Vec::new();
        let mut held = Vec::new();
        for addr in 0..IPS.len() {
            let periods: Vec<(i64, i64, &Address)> = starts
                .iter()
                .enumerate()
                .map(|(n, from)| {
                    let to = starts.get(n + 1).copied().unwrap_or(PAST + 1_000);
                    let at_site = &addresses[n % 2];
                    (*from, to, &at_site[addr])
                })
                .collect();
            let claims = claims(&periods);
            held.push(divide(&claims, &periods));
            lines.push(claims);
        }
        let mut days = BTreeMap::<(usize, i64), BTreeSet<u128>>::new();
        for (addr, claims) in lines.iter().enumerate() {
            for (claim, hours) in claims.iter().zip(&held[addr]) {
                for hour in hours {
                    days.entry((addr, day(*hour)))
                        .or_default()
                        .insert(claim.device);
                }
            }
        }
        take_out(&lines, &mut held);

        let mut request = w.request(&[]);
        let asked: Vec<&str> = IPS.into_iter().filter(|_| random.chance(40)).collect();
        request.ips = asked.iter().map(|addr| ip(addr)).collect();
        let from = random.pick(FROM, 1);
        request.history_from = h(from);
        let answer = w.answer(&request);
        assert_eq!(answer, w.answer(&request));
        let subjects = resolved(&w, &sites[end_site]);

        let context =
            || format!("round {round}: from {from}, {moves:?}, {asked:?}, {addresses:#?}");
        let mut expected_devices = Vec::new();
        for device in DEVICES {
            let mut used = Used::new();
            let mut mixed = BTreeSet::new();
            let mut is_asked = false;
            for (addr, claims) in lines.iter().enumerate() {
                for (claim, hours) in claims.iter().zip(&held[addr]) {
                    if claim.device != device {
                        continue;
                    }
                    for hour in hours.iter().filter(|hour| (from..24).contains(*hour)) {
                        let key = (ip(IPS[addr]), *hour);
                        let bound = subjects
                            .get(&key)
                            .is_some_and(|subject| *subject == format!("dev:{}", dev(device)));
                        used.insert(key, (bound, claim.shared_adapter));
                        if days[&(addr, day(*hour))].len() > 1 {
                            mixed.insert((key.0, 24 * day(*hour)));
                        }
                        is_asked |= *hour >= 0 && asked.contains(&IPS[addr]);
                    }
                }
            }
            if !is_asked {
                continue;
            }
            entries += 1;
            expected_devices.push(dev(device));
            let entry = entry(&answer, device).unwrap_or_else(|| panic!("{}", context()));
            let found = of_entry(entry);
            assert_eq!(found.0, used, "device {device}, {}", context());
            assert_eq!(found.1, mixed, "device {device}, {}", context());
        }
        let devices: Vec<Uuid> = answer.devices.iter().map(|of| of.device).collect();
        assert_eq!(devices, expected_devices, "{}", context());
    }
    // The rounds are not empty.
    assert!(entries > ROUNDS / 2, "{entries}");
}

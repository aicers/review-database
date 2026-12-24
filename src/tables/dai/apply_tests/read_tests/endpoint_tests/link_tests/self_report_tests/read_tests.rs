//! Tests of the reads of what the hosts of a device report, and of the versions
//! they have of its products.

use super::*;
use crate::{
    DAI_HOST_READ_MAX_LIMIT, DaiHostPage, DaiHostPort, DaiHostReadError, DaiHostSoftware,
    DaiHostTableSource,
};

fn page_from<T>(from: Option<T>, limit: usize) -> DaiPageRequest<T> {
    DaiPageRequest {
        from,
        direction: DaiPageDirection::Forward,
        limit,
    }
}

fn program(name: &str, version: &str, publisher: &str) -> DaiHostSoftwareRow {
    let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
    DaiHostSoftwareRow {
        name: name.to_string(),
        version: some(version),
        publisher: some(publisher),
    }
}

fn port(port: u16, protocol: &str, address: &str, process: &str) -> DaiHostListeningPortRow {
    DaiHostListeningPortRow {
        protocol: protocol.to_string(),
        address: ip(address),
        port,
        process_name: (!process.is_empty()).then(|| process.to_string()),
    }
}

fn source(n: u128, confirmed_at: i64, partial: bool) -> DaiHostTableSource {
    DaiHostTableSource {
        endpoint: id(n),
        confirmed_at,
        partial,
    }
}

impl World {
    /// Creates a device with the endpoints 1 and 2.
    fn with_two(&mut self) -> Uuid {
        let device = self.with_endpoint();
        self.reported(2, own_hw(2), m(1));
        self.put_on(2, device, m(1));
        device
    }

    fn software(
        &self,
        device: Uuid,
        part: Option<&str>,
        from: Option<DaiHostSoftware>,
        limit: usize,
    ) -> DaiHostPage<DaiHostSoftware> {
        self.store
            .dai_device_software(CUSTOMER, device, part, &page_from(from, limit))
            .unwrap()
            .unwrap()
    }

    /// Returns every row of the software of `device`, read `limit` at a time.
    fn all_software(&self, device: Uuid, limit: usize) -> Vec<DaiHostSoftware> {
        let mut rows: Vec<DaiHostSoftware> = Vec::new();
        loop {
            let found = self.software(device, None, rows.last().cloned(), limit);
            assert!(found.page.rows.len() <= limit);
            rows.extend(found.page.rows);
            assert_eq!(found.page.has_more, rows.len() < found.page.total);
            if !found.page.has_more {
                return rows;
            }
        }
    }
}

#[test]
fn the_hosts_of_a_device_are_read_as_they_were_reported() {
    let mut w = ruled();
    assert_eq!(w.store.dai_device_hosts(CUSTOMER, id(88)).unwrap(), None);
    let bare = w.device_of_mac(3);
    let none = w.store.dai_device_hosts(CUSTOMER, bare).unwrap();
    assert_eq!(none, Some(Vec::new()));

    let device = w.with_two();
    let os = windows_10("server");
    let vendor = made_by("Nobody Knows Ltd.");
    store_table(&w.dai(), &table_of(1, os.clone(), "old", m(2)), m(2));
    let partial = DaiHostSnapshot {
        partial: true,
        ..table_of(1, vendor.clone(), "pc.corp.example", m(3))
    };
    store_table(&w.dai(), &partial, m(3));
    w.process(&[1, 2], m(4));
    let hosts = w.store.dai_device_hosts(CUSTOMER, device).unwrap().unwrap();
    let [first, second] = &hosts[..] else {
        panic!("{hosts:?}");
    };
    assert_eq!((first.endpoint, second.endpoint), (id(1), id(2)));
    assert_eq!(first.host_name.as_deref(), Some("pc.corp.example"));
    assert_eq!((first.is_self_report, second.is_self_report), (true, false));
    let read = first.os.as_ref().unwrap();
    assert_eq!(DaiHostRows::Os(read.rows.clone()), os);
    assert_eq!((read.confirmed_at, read.partial), (m(2), false));
    let read = first.hardware.as_ref().unwrap();
    assert_eq!(DaiHostRows::Hardware(read.rows.clone()), vendor);
    assert_eq!((read.confirmed_at, read.partial), (m(3), true));
    assert_eq!((&second.host_name, &second.os), (&None, &None));
    assert_eq!(second.hardware, None);

    // Tables that are not usable any more are read too, by an old id as well.
    w.duplicate_key(1, m(5));
    w.recompute(&[device], m(6));
    let old = w.device_of_mac(4);
    merge_in(&w.dai(), device, &[old]).unwrap();
    let found = w.store.dai_device_hosts(CUSTOMER, old).unwrap().unwrap();
    assert_eq!((&found[0].os, found[0].is_self_report), (&first.os, false));
}

#[test]
fn installed_software_is_paged_by_name_ignoring_case() {
    let mut w = ruled();
    let device = w.with_two();
    let none = w.software(device, None, None, 10);
    assert_eq!((none.tables, none.page.total), (vec![], 0));

    let rows = vec![
        program("zlib", "1.3", ""),
        program("Alpha", "2", "B"),
        program("alpha", "1", "B"),
        program("Alpha", "2", "A"),
        program("Alpha", "", "A"),
        // Equal rows of one endpoint count once.
        program("zlib", "1.3", ""),
    ];
    w.store_rows(1, DaiHostRows::Software(rows), m(2));
    let partial = DaiHostSnapshot {
        partial: true,
        ..table_of(
            2,
            DaiHostRows::Software(vec![program("zlib", "1.3", "")]),
            "",
            m(3),
        )
    };
    store_table(&w.dai(), &partial, m(3));
    let row = |n, name: &str, version: &str, publisher: &str| {
        let program = program(name, version, publisher);
        DaiHostSoftware {
            endpoint: id(n),
            name: program.name,
            version: program.version,
            publisher: program.publisher,
        }
    };
    let expected = [
        row(1, "Alpha", "", "A"),
        row(1, "Alpha", "2", "A"),
        row(1, "Alpha", "2", "B"),
        row(1, "alpha", "1", "B"),
        row(1, "zlib", "1.3", ""),
        row(2, "zlib", "1.3", ""),
    ];
    for limit in [1, 2, 4, 5, 6, 500] {
        assert_eq!(w.all_software(device, limit), expected, "{limit}");
    }
    let tables = [source(1, m(2), false), source(2, m(3), true)];
    let last = w.software(device, None, Some(expected[5].clone()), 1);
    assert_eq!((&last.tables[..], last.page.total), (&tables[..], 6));
    assert_eq!((last.page.rows, last.page.has_more), (vec![], false));
    // Backward, as the other lists.
    let back = DaiPageRequest {
        direction: DaiPageDirection::Backward,
        ..page_from(Some(expected[4].clone()), 2)
    };
    let back = w.store.dai_device_software(CUSTOMER, device, None, &back);
    assert_eq!(back.unwrap().unwrap().page.rows, expected[2..4]);

    // The filter, and tables without a row that matches.
    let found = w.software(device, Some("LPH"), None, 3);
    assert_eq!(found.page.rows, expected[..3]);
    assert_eq!((found.page.total, found.page.has_more), (4, true));
    let found = w.software(device, Some("lphax"), None, 3);
    assert_eq!((found.page.total, &found.tables[..]), (0, &tables[..]));
    assert_eq!(w.software(device, Some(""), None, 9).page.total, 6);
    // A table without rows is there, and one that is not usable is read.
    w.store_rows(2, DaiHostRows::Software(Vec::new()), m(4));
    w.duplicate_key(1, m(5));
    let found = w.software(device, None, None, 9);
    let tables = [source(1, m(2), false), source(2, m(4), false)];
    assert_eq!((found.page.total, &found.tables[..]), (5, &tables[..]));
}

#[test]
fn open_ports_are_ordered_by_port() {
    let mut w = ruled();
    let device = w.with_two();
    let rows = vec![
        port(443, "tcp", "0.0.0.0", "nginx"),
        port(53, "udp", "0.0.0.0", ""),
        port(53, "tcp", "::", "named"),
        port(53, "tcp", "10.0.0.1", "named"),
        port(443, "tcp", "0.0.0.0", "nginx"),
        port(443, "tcp", "0.0.0.0", ""),
    ];
    w.store_rows(1, DaiHostRows::ListeningPort(rows), m(2));
    let rows = vec![port(80, "tcp", "0.0.0.0", "httpd")];
    w.store_rows(2, DaiHostRows::ListeningPort(rows), m(3));
    let mut rows: Vec<DaiHostPort> = Vec::new();
    loop {
        let found = w
            .store
            .dai_device_ports(CUSTOMER, device, &page_from(rows.last().cloned(), 2))
            .unwrap()
            .unwrap();
        assert_eq!(
            found.tables,
            [source(1, m(2), false), source(2, m(3), false)]
        );
        assert_eq!(found.page.total, 6);
        rows.extend(found.page.rows);
        if !found.page.has_more {
            break;
        }
    }
    let found: Vec<_> = rows
        .iter()
        .map(|row| {
            let process = row.process_name.as_deref().unwrap_or("-");
            format!("{} {} {} {process}", row.port, row.protocol, row.address)
        })
        .collect();
    let expected = [
        "53 tcp 10.0.0.1 named",
        "53 tcp :: named",
        "53 udp 0.0.0.0 -",
        "80 tcp 0.0.0.0 httpd",
        "443 tcp 0.0.0.0 -",
        "443 tcp 0.0.0.0 nginx",
    ];
    assert_eq!(found, expected);
    assert_eq!(rows[3].endpoint, id(2));
}

#[test]
fn a_page_of_host_rows_has_one_to_five_hundred() {
    let mut w = ruled();
    let device = w.with_two();
    for limit in [0, 1, 500, 501] {
        let software = w
            .store
            .dai_device_software(CUSTOMER, device, None, &page_from(None, limit))
            .map(|_| ());
        let ports = w
            .store
            .dai_device_ports(CUSTOMER, device, &page_from(None, limit))
            .map(|_| ());
        for result in [software, ports] {
            if (1..=DAI_HOST_READ_MAX_LIMIT).contains(&limit) {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                let refused = DaiHostReadError::InvalidLimit { limit };
                assert_eq!(error.downcast_ref(), Some(&refused));
            }
        }
    }
    // A device that is not there, and an old id of one that is.
    let missing = w
        .store
        .dai_device_software(CUSTOMER, id(88), None, &page_from(None, 1));
    assert_eq!(missing.unwrap(), None);
    let missing = w
        .store
        .dai_device_ports(CUSTOMER, id(88), &page_from(None, 1));
    assert_eq!(missing.unwrap(), None);
    let rows = vec![program("a", "1", "")];
    w.store_rows(1, DaiHostRows::Software(rows), m(2));
    let old = w.device_of_mac(4);
    merge_in(&w.dai(), device, &[old]).unwrap();
    assert_eq!(w.software(old, None, None, 1).page.total, 1);
}

#[test]
fn all_pages_of_a_full_table_have_each_distinct_row_once() {
    let mut w = ruled();
    let device = w.with_two();
    // 5,000 rows of which every tenth repeats the one before it.
    let rows: Vec<_> = (0..5_000)
        .map(|n| {
            let n = if n % 10 == 9 { n - 1 } else { n };
            program(&format!("Program {}", n % 1_000), &n.to_string(), "")
        })
        .collect();
    w.store_rows(1, DaiHostRows::Software(rows), m(2));
    let found = w.all_software(device, 500);
    assert_eq!(found.len(), 4_500);
    let versions: BTreeSet<_> = found.iter().map(|row| row.version.clone()).collect();
    assert_eq!(versions.len(), 4_500);
    assert!(found.is_sorted_by_key(|row| row.name.to_lowercase()));
}

#[test]
fn a_page_goes_on_after_the_table_was_replaced() {
    let mut w = ruled();
    let device = w.with_two();
    let table = |names: &[&str]| {
        DaiHostRows::Software(names.iter().map(|name| program(name, "1", "")).collect())
    };
    w.store_rows(1, table(&["a", "b", "c", "d"]), m(2));
    let first = w.software(device, None, None, 2).page.rows;
    let names = |rows: &[DaiHostSoftware]| -> Vec<String> {
        rows.iter().map(|row| row.name.clone()).collect()
    };
    assert_eq!(names(&first), ["a", "b"]);
    // Without the row the page ended at, and with new ones on both sides.
    w.store_rows(1, table(&["A0", "bb", "d", "e"]), m(3));
    let found = w.software(device, None, first.last().cloned(), 9);
    assert_eq!(names(&found.page.rows), ["bb", "d", "e"]);
    assert_eq!(found.page.total, 4);

    // One page is of one state, whatever is stored while it is read.
    let one = w.software(device, None, None, 9);
    assert_eq!(names(&one.page.rows), ["A0", "bb", "d", "e"]);
}

#[test]
fn a_product_has_the_versions_the_hosts_report_for_it() {
    let mut w = ruled();
    let device = w.with_two();
    for banner in ["SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", "SSH-2.0-dropbear_2022.83"] {
        w.observed(A, &software(ADDRS[0], banner), m(1), m(1));
    }
    let rows = vec![
        program("OPENSSH", "9.8", ""),
        program("OpenSSH", "9.10", "x"),
        program("OpenSSH", "", ""),
        program("OpenSSH Client", "1", ""),
        // The pack gives this product no display name.
        program("dropbear", "2024.1", ""),
        // A product the device does not have.
        program("nginx", "1", ""),
    ];
    w.store_rows(1, DaiHostRows::Software(rows), m(2));
    let rows = vec![program("openssh", "9.8", ""), program("openssh", "7", "")];
    w.store_rows(2, DaiHostRows::Software(rows), m(3));
    let products = |now| -> Vec<(String, Vec<String>, usize)> {
        w.store
            .dai_device(CUSTOMER, device, now)
            .unwrap()
            .unwrap()
            .software_products
            .into_iter()
            .map(|product| {
                (
                    product.display,
                    product.host_versions,
                    product.versions.len(),
                )
            })
            .collect()
    };
    let expected = |versions: &[&str]| {
        let versions = versions.iter().map(|text| (*text).to_string()).collect();
        [
            ("dropbear".to_string(), Vec::new(), 1),
            ("OpenSSH".to_string(), versions, 1),
        ]
    };
    assert_eq!(products(m(4)), expected(&["7", "9.10", "9.8"]));
    // Only those of usable tables.
    assert_eq!(products(m(2) + AGE + 1), expected(&["7", "9.8"]));
    assert_eq!(products(m(3) + AGE + 1), expected(&[]));
}

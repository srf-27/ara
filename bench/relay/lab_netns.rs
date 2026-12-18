//! The ignored mixed-load binaries may bind only the lab's two fixed veth links.
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    process::Command,
};

fn namespace(path: &str, kind: &str) -> io::Result<(u64, u64)> {
    let link = fs::read_link(path)?;
    let meta = fs::metadata(path)?;
    if !meta.is_file()
        || meta.uid() != 0
        || link.as_os_str() != format!("{kind}:[{}]", meta.ino()).as_str()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid namespace reference",
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn check_namespaces() {
    let mut header = [0; 16];
    io::stdin()
        .read_exact(&mut header)
        .expect("private namespace references required");
    let references: [u32; 4] =
        std::array::from_fn(|i| u32::from_be_bytes(header[i * 4..][..4].try_into().unwrap()));
    assert!(
        references.iter().all(|&fd| fd > 2),
        "invalid namespace descriptor"
    );
    for (i, kind) in ["net", "mnt"].into_iter().enumerate() {
        let current = namespace(&format!("/proc/self/ns/{kind}"), kind).expect("current namespace");
        let inherited =
            |fd| namespace(&format!("/proc/self/fd/{fd}"), kind).expect("inherited namespace");
        let host = inherited(references[i]);
        let target = inherited(references[i + 2]);
        // The privileged coordinator opens PID 1's references before dropping the UID.
        match namespace(&format!("/proc/1/ns/{kind}"), kind) {
            Ok(expected) => assert_eq!(host, expected, "incorrect host namespace"),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(e) => panic!("inspect host namespace: {e}"),
        }
        assert!(
            current == target && current != host && current.0 == host.0,
            "not in the selected private namespace"
        );
    }
}

pub(super) fn ip(side: usize, path: usize) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, path as u8, side as u8 + 1)
}

fn inspect(args: &[&str]) -> String {
    let output = Command::new("ip")
        .args(args)
        .output()
        .expect("inspect lab topology");
    assert!(output.status.success(), "inspect lab topology");
    String::from_utf8(output.stdout).expect("decode lab topology")
}

fn interface(word: &str) -> &str {
    word.trim_end_matches(':').split('@').next().unwrap()
}

fn interfaces(links: &str) -> Vec<&str> {
    let mut names: Vec<_> = links
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(interface)
        .collect();
    names.sort_unstable();
    names
}

pub(super) fn check(side: usize) {
    let names = [["g2a0", "g2a1"], ["g2b0", "g2b1"]][side];
    let links = inspect(&["-o", "link", "show"]);
    assert_eq!(
        interfaces(&links),
        [names[0], names[1], "lo"],
        "unexpected lab interfaces"
    );
    let veths = inspect(&["-o", "link", "show", "type", "veth"]);
    assert_eq!(interfaces(&veths), names, "lab interfaces must be veth");
    let addresses = inspect(&["-o", "-4", "addr", "show", "scope", "global"]);
    let routes = inspect(&["-o", "-4", "route", "show", "table", "main"]);
    assert_eq!(addresses.lines().count(), 2, "unexpected lab addresses");
    assert_eq!(routes.lines().count(), 2, "unexpected lab routes");
    for (path, name) in names.into_iter().enumerate() {
        let address = format!("{}/30", ip(side, path));
        assert!(
            addresses.lines().any(|line| {
                let mut words = line.split_whitespace().skip(1);
                words.next().is_some_and(|w| interface(w) == name)
                    && words.next() == Some("inet")
                    && words.next() == Some(address.as_str())
            }),
            "unexpected lab address"
        );
        let prefix = format!("198.18.{path}.0/30");
        assert!(
            routes.lines().any(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some(prefix.as_str())
                    && words.next() == Some("dev")
                    && words.next() == Some(name)
                    && line.contains(" proto kernel scope link ")
            }),
            "unexpected lab route"
        );
    }
}

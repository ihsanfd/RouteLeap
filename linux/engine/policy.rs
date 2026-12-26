// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic policy engine. Only public addresses from the current lookup
//! can become routes. No keys, file access or networking enter this process.
#[allow(dead_code)]
#[path = "../../src/client_hello.rs"]
mod host;

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug)]
struct Entry<'a> {
    decision: &'static str,
    addrs: BTreeSet<Ipv4Addr>,
    name: &'a str,
}

fn valid(ip: Ipv4Addr) -> bool {
    host::public(IpAddr::V4(ip)) && ip.octets()[..3] != [192, 0, 2]
}

fn parse(line: &str) -> Option<Entry<'_>> {
    let mut words = line.split_ascii_whitespace();
    let mode = words.next()?;
    let name = words.next()?;
    let numeric = name.parse::<Ipv4Addr>().ok();
    if let Some(ip) = numeric {
        if !valid(ip) || mode == "auto" {
            return None;
        }
    } else if !host::valid_name(name.as_bytes()) || name.bytes().any(|x| x.is_ascii_uppercase()) {
        return None;
    }
    let mut addrs = BTreeSet::new();
    let mut all_via_tunnel = true;
    let mut all_direct = true;
    for observation in words {
        let (address, evidence) = observation.split_once('=')?;
        let ip: Ipv4Addr = address.parse().ok()?;
        if !valid(ip) || numeric.is_some_and(|literal| literal != ip) ||
            !addrs.insert(ip) || addrs.len() > 16 {
            return None;
        }
        if !matches!(evidence, "direct" | "verified" | "failed" | "manual") {
            return None;
        }
        all_via_tunnel &= evidence == "verified";
        all_direct &= evidence == "direct";
    }
    let decision = match mode {
        "tunnel" | "direct" | "auto" if addrs.is_empty() => "failed",
        "direct" => "direct",
        "tunnel" => "tunnel",
        "auto" if all_direct => "direct",
        "auto" if all_via_tunnel => "tunnel",
        "auto" => "failed",
        _ => return None,
    };
    Some(Entry { decision, addrs, name })
}

fn decide(text: &str) -> Option<String> {
    let mut rows = text.lines().map(parse).collect::<Option<Vec<_>>>()?;
    let mut names = BTreeSet::new();
    if rows.len() > 192 || !rows.iter().all(|r| names.insert(r.name)) { return None; }
    // A direct or uncertain decision protects its whole shared address set.
    // Propagate across overlapping multi-address names until stable.
    let mut protected: BTreeSet<_> = rows.iter().filter(|r| r.decision != "tunnel")
        .flat_map(|r| r.addrs.iter().copied()).collect();
    loop {
        let before = protected.len();
        for r in &mut rows {
            if r.decision == "tunnel" && !r.addrs.is_disjoint(&protected) {
                r.decision = "conflict";
                protected.extend(&r.addrs);
            }
        }
        if protected.len() == before { break; }
    }
    let mut result = String::new();
    for r in rows {
        result.push_str(r.decision);
        result.push('\n');
    }
    Some(result)
}

fn main() {
    let mut text = String::new();
    if io::stdin().take(262145).read_to_string(&mut text).is_ok() && text.len() <= 262144 {
        if let Some(result) = decide(&text) {
            print!("{result}");
            return;
        }
    }
    eprintln!("Invalid RouteLeap rule or observation");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verified_only() {
        let rules = "auto one.org 1.1.1.1=verified\nauto two.org 2.2.2.2=direct\nauto three.org 3.3.3.3=failed\nauto four.org";
        assert_eq!(decide(rules).unwrap(), "tunnel\ndirect\nfailed\nfailed\n");
    }
    #[test]
    fn protect_chain() {
        let rules = "tunnel first.net 1.1.1.1=manual 2.2.2.2=manual\ntunnel second.net 2.2.2.2=manual 3.3.3.3=manual\ndirect third.net 3.3.3.3=manual";
        assert_eq!(decide(rules).unwrap(), "conflict\nconflict\ndirect\n");
    }
    #[test]
    fn invalid_targets_and_evidence() {
        for r in ["auto 1.1.1.1", "tunnel 127.0.0.1", "tunnel foo.local", "tunnel 10.1.1.1",
                  "tunnel site.org 10.1.1.1=manual", "auto example.org 1.1.1.1=timeout",
                  "direct a.org\ntunnel a.org", "tunnel 1.1.1.1 2.2.2.2=manual"] {
            assert!(decide(r).is_none(), "{r}");
        }
    }
    #[test]
    fn mixed_is_not_proof() {
        assert_eq!(decide("auto site.org 1.1.1.1=direct 2.2.2.2=verified").unwrap(), "failed\n");
    }
}

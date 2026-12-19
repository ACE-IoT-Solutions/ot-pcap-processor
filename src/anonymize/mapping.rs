use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[cfg(feature = "filesystem")]
use std::path::Path;

use super::invalid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Subnet {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> io::Result<Self> {
        let (address, prefix) = text
            .split_once('/')
            .ok_or_else(|| invalid("subnet must be an IP CIDR"))?;
        let ip: IpAddr = address.parse().map_err(|_| invalid("invalid subnet IP"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| invalid("invalid subnet prefix"))?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > bits {
            return Err(invalid("subnet prefix exceeds address width"));
        }
        Ok(Self {
            ip: from_number(ip.is_ipv4(), number(ip) & mask(bits, prefix)),
            prefix,
        })
    }
    pub fn contains(self, ip: IpAddr) -> bool {
        self.ip.is_ipv4() == ip.is_ipv4()
            && number(ip) & mask(if ip.is_ipv4() { 32 } else { 128 }, self.prefix)
                == number(self.ip)
    }
    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.ip) || other.contains(self.ip)
    }
    pub fn text(self) -> String {
        format!("{}/{}", self.ip, self.prefix)
    }
    pub fn host_mask(self) -> u128 {
        let bits = if self.ip.is_ipv4() { 32 } else { 128 };
        mask(bits, bits) ^ mask(bits, self.prefix)
    }
}

fn mask(bits: u8, prefix: u8) -> u128 {
    let full = u128::MAX >> (128 - bits);
    if prefix == 0 {
        0
    } else if prefix == bits {
        full
    } else {
        full ^ (full >> prefix)
    }
}
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip) as u128,
        IpAddr::V6(ip) => u128::from(ip),
    }
}
fn from_number(v4: bool, value: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}
pub(crate) fn random() -> io::Result<u128> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(u128::from_be_bytes(bytes))
}

/// Reusable original-to-anonymous translation table. Contains the original identities;
/// store it separately from captures intended for sharing. Save/load validates invariants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnonymizationMap {
    pub version: u32,
    pub anonymize_device_ids: bool,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    /// Explicit and inferred original networks. Explicit rules override inference.
    pub explicit_subnets: BTreeSet<String>,
    pub inferred_subnets: BTreeSet<String>,
    pub subnets: BTreeMap<String, String>,
    pub ip_addresses: BTreeMap<String, String>,
    pub ethernet_macs: BTreeMap<String, String>,
    pub bacnet_networks: BTreeMap<u16, u16>,
    pub bacnet_devices: BTreeMap<u32, u32>,
    pub routed_macs: BTreeMap<String, String>,
    /// Six-byte NPDU addresses on these networks are Ethernet MACs, rather than B/IP endpoints.
    pub bacnet_ethernet_networks: BTreeSet<u16>,
    pub bacnet_ip_networks: BTreeSet<u16>,
}

impl Default for AnonymizationMap {
    fn default() -> Self {
        Self {
            version: 1,
            anonymize_device_ids: false,
            ipv4_prefix: 24,
            ipv6_prefix: 64,
            explicit_subnets: BTreeSet::new(),
            inferred_subnets: BTreeSet::new(),
            subnets: BTreeMap::new(),
            ip_addresses: BTreeMap::new(),
            ethernet_macs: BTreeMap::new(),
            bacnet_networks: BTreeMap::new(),
            bacnet_devices: BTreeMap::new(),
            routed_macs: BTreeMap::new(),
            bacnet_ethernet_networks: BTreeSet::new(),
            bacnet_ip_networks: BTreeSet::new(),
        }
    }
}

impl AnonymizationMap {
    #[cfg(feature = "filesystem")]
    pub fn load(path: &Path) -> io::Result<Self> {
        let map: Self = serde_json::from_reader(std::fs::File::open(path)?).map_err(invalid)?;
        map.validate()?;
        Ok(map)
    }
    #[cfg(feature = "filesystem")]
    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.validate()?;
        let directory = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer_pretty(file.as_file_mut(), self).map_err(invalid)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
    pub fn add_subnet(&mut self, cidr: &str) -> io::Result<()> {
        let subnet = Subnet::parse(cidr)?;
        check_prefix(subnet.ip.is_ipv4(), subnet.prefix)?;
        let text = subnet.text();
        for original in self.explicit_subnets.iter().chain(self.subnets.keys()) {
            if *original != text && subnet.overlaps(Subnet::parse(original)?) {
                return Err(invalid(format!(
                    "subnet {text} overlaps established rule {original}; use a separate map for a different subnet policy"
                )));
            }
        }
        self.inferred_subnets.retain(|original| {
            !subnet.overlaps(Subnet::parse(original).expect("validated subnet"))
        });
        self.explicit_subnets.insert(text);
        Ok(())
    }
    pub(crate) fn infer_broadcast(
        &mut self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> io::Result<()> {
        let dst = u32::from(destination);
        if dst == u32::MAX || dst.trailing_ones() < 2 {
            return Ok(());
        }
        // Prefer octet boundaries when possible. Widen /24 when the observed sender
        // lies in the adjacent portion of a non-octet subnet ending at this broadcast.
        let mut prefix = if dst & 0x00ff_ffff == 0x00ff_ffff {
            8
        } else if dst & 0xffff == 0xffff {
            16
        } else if dst & 255 == 255 {
            24
        } else {
            32 - dst.trailing_ones() as u8
        };
        let shared = (u32::from(source) ^ dst).leading_zeros() as u8;
        let minimum = 32 - dst.trailing_ones() as u8;
        if shared < prefix && shared >= minimum {
            prefix = shared;
        }
        self.infer_subnet(Subnet::parse(&format!("{destination}/{prefix}"))?)
    }
    /// A validated BDT mask supplies a prefix directly, without broadcast heuristics.
    pub(crate) fn infer_ipv4_mask(&mut self, address: Ipv4Addr, mask: Ipv4Addr) -> io::Result<()> {
        let mask = u32::from(mask);
        let host = !mask;
        if mask.leading_ones() < 8 || mask == u32::MAX || host & host.wrapping_add(1) != 0 {
            return Ok(());
        }
        self.infer_subnet(Subnet::parse(&format!(
            "{address}/{}",
            mask.leading_ones()
        ))?)
    }
    fn infer_subnet(&mut self, subnet: Subnet) -> io::Result<()> {
        if self
            .explicit_subnets
            .iter()
            .chain(self.subnets.keys())
            .any(|s| subnet.overlaps(Subnet::parse(s).expect("validated subnet")))
        {
            return Ok(());
        }
        let mut remove = vec![];
        for existing in &self.inferred_subnets {
            let other = Subnet::parse(existing)?;
            if other.contains(subnet.ip) {
                return Ok(());
            }
            if subnet.contains(other.ip) {
                remove.push(existing.clone());
            }
        }
        for item in remove {
            self.inferred_subnets.remove(&item);
        }
        self.inferred_subnets.insert(subnet.text());
        Ok(())
    }
    fn original_subnet(&self, ip: IpAddr) -> io::Result<Subnet> {
        for choices in [&self.explicit_subnets, &self.inferred_subnets] {
            if let Some(subnet) = choices
                .iter()
                .map(|s| Subnet::parse(s).expect("validated subnet"))
                .filter(|s| s.contains(ip))
                .max_by_key(|s| s.prefix)
            {
                return Ok(subnet);
            }
        }
        if let Some(subnet) = self
            .subnets
            .keys()
            .map(|s| Subnet::parse(s).expect("validated subnet"))
            .find(|s| s.contains(ip))
        {
            return Ok(subnet);
        }
        Subnet::parse(&format!(
            "{ip}/{}",
            if ip.is_ipv4() {
                self.ipv4_prefix
            } else {
                self.ipv6_prefix
            }
        ))
    }
    /// Map a unicast IP into its previously allocated random anonymous subnet.
    /// Network, directed-broadcast, unspecified and multicast semantics are preserved.
    pub fn map_ip(&mut self, ip: IpAddr) -> io::Result<IpAddr> {
        if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return Ok(ip);
        }
        let key = ip.to_string();
        if let Some(value) = self.ip_addresses.get(&key) {
            return value.parse().map_err(invalid);
        }
        let original = self.original_subnet(ip)?;
        let subnet_key = original.text();
        let anonymous = if let Some(value) = self.subnets.get(&subnet_key) {
            Subnet::parse(value)?
        } else {
            let mut selected = None;
            for _ in 0..100_000 {
                let value = random()?;
                let candidate = if ip.is_ipv4() {
                    // Very broad networks cannot all fit inside a single private /8.
                    // Use synthetic unicast space for /8–/11; narrower networks use 10/8.
                    let octet = if original.prefix < 12 {
                        let octet = (value >> 24) % 223 + 1;
                        if octet == 127 {
                            continue;
                        }
                        octet
                    } else {
                        10
                    };
                    let base = (octet << 24) | (value & 0x00ff_ffff);
                    Subnet::parse(&format!(
                        "{}/{p}",
                        Ipv4Addr::from(base as u32),
                        p = original.prefix
                    ))?
                } else {
                    let base = 0xfd00_0000_0000_0000_0000_0000_0000_0000
                        | (value & 0x00ff_ffff_ffff_ffff_ffff_ffff_ffff_ffff);
                    Subnet::parse(&format!(
                        "{}/{p}",
                        Ipv6Addr::from(base),
                        p = original.prefix
                    ))?
                };
                if candidate == original
                    || self
                        .subnets
                        .values()
                        .any(|s| candidate.overlaps(Subnet::parse(s).expect("validated subnet")))
                {
                    continue;
                }
                selected = Some(candidate);
                break;
            }
            let selected = selected.ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable,"anonymous subnet pool exhausted; use smaller original subnets or a separate map"))?;
            self.subnets.insert(subnet_key, selected.text());
            selected
        };
        let host_mask = original.host_mask();
        let host = number(ip) & host_mask;
        let preserve = original.prefix <= if ip.is_ipv4() { 30 } else { 126 }
            && (host == 0 || host == host_mask);
        let mut selected = None;
        for _ in 0..100_000 {
            let anonymous_host = if preserve {
                host
            } else {
                random()? & host_mask
            };
            if !preserve && host_mask > 1 && (anonymous_host == 0 || anonymous_host == host_mask) {
                continue;
            }
            let candidate = from_number(ip.is_ipv4(), number(anonymous.ip) | anonymous_host);
            if candidate == ip
                || self
                    .ip_addresses
                    .values()
                    .any(|s| *s == candidate.to_string())
            {
                continue;
            }
            selected = Some(candidate);
            break;
        }
        let selected = selected.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "anonymous host pool exhausted",
            )
        })?;
        self.ip_addresses.insert(key, selected.to_string());
        Ok(selected)
    }
    pub(crate) fn map_mac(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        if bytes.len() != 6 {
            return Err(invalid("invalid Ethernet MAC length"));
        }
        if bytes[0] & 1 != 0 || bytes.iter().all(|b| *b == 0) {
            return Ok(bytes.to_vec());
        }
        let key = hex(bytes);
        if let Some(value) = self.ethernet_macs.get(&key) {
            return unhex(value);
        }
        for _ in 0..100_000 {
            let mut candidate = random()?.to_be_bytes()[10..].to_vec();
            candidate[0] = (candidate[0] & 0xfc) | 2;
            let value = hex(&candidate);
            if value != key && !self.ethernet_macs.values().any(|s| *s == value) {
                self.ethernet_macs.insert(key, value);
                return Ok(candidate);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "anonymous MAC pool exhausted",
        ))
    }
    pub(crate) fn map_network(&mut self, network: u16) -> io::Result<u16> {
        if network == 0 || network == u16::MAX {
            return Ok(network);
        }
        if let Some(value) = self.bacnet_networks.get(&network) {
            return Ok(*value);
        }
        for _ in 0..100_000 {
            let value = (random()? % 65534 + 1) as u16;
            if value != network && !self.bacnet_networks.values().any(|v| *v == value) {
                self.bacnet_networks.insert(network, value);
                return Ok(value);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "BACnet network number pool exhausted",
        ))
    }
    pub(crate) fn map_device(&mut self, instance: u32) -> io::Result<u32> {
        if instance == 0x3f_ffff {
            return Ok(instance);
        }
        if let Some(value) = self.bacnet_devices.get(&instance) {
            return Ok(*value);
        }
        for _ in 0..100_000 {
            let value = (random()? % 0x3f_ffff) as u32;
            if value != instance && !self.bacnet_devices.values().any(|v| *v == value) {
                self.bacnet_devices.insert(instance, value);
                return Ok(value);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "BACnet device ID pool exhausted",
        ))
    }
    pub(crate) fn map_routed(&mut self, network: Option<u16>, mac: &[u8]) -> io::Result<Vec<u8>> {
        if mac.is_empty() {
            return Ok(vec![]);
        }
        if mac.len() == 6 {
            if network.is_some_and(|n| self.bacnet_ethernet_networks.contains(&n)) {
                return self.map_mac(mac);
            }
            if let Some(network) = network {
                self.bacnet_ip_networks.insert(network);
            }
            let ip = self.map_ip(Ipv4Addr::new(mac[0], mac[1], mac[2], mac[3]).into())?;
            let IpAddr::V4(ip) = ip else { unreachable!() };
            return Ok([&ip.octets()[..], &mac[4..]].concat());
        }
        if mac.len() == 1 && mac[0] == 255 {
            return Ok(mac.to_vec());
        }
        let scope = network.map_or_else(|| "local".to_owned(), |n| n.to_string());
        let key = format!("{scope}:{}", hex(mac));
        if let Some(value) = self.routed_macs.get(&key) {
            return unhex(value);
        }
        // A device-derived B/IPv6 VMAC is its 22-bit Device instance in
        // three octets. Couple new assignments to optional Device-ID rewriting.
        if mac.len() == 3 && self.anonymize_device_ids && mac[0] & 0xc0 == 0 {
            let instance = u32::from_be_bytes([0, mac[0], mac[1], mac[2]]);
            let candidate = self.map_device(instance)?.to_be_bytes()[1..].to_vec();
            let value = hex(&candidate);
            if self
                .routed_macs
                .iter()
                .any(|(k, v)| k.starts_with(&format!("{scope}:")) && *v == value)
            {
                return Err(invalid(
                    "existing routed MAC conflicts with Device-derived VMAC; choose a new map",
                ));
            }
            self.routed_macs.insert(key, value);
            return Ok(candidate);
        }
        for _ in 0..100_000 {
            let mut candidate = vec![0; mac.len()];
            getrandom::fill(&mut candidate).map_err(|e| io::Error::other(e.to_string()))?;
            if mac.len() == 3 {
                candidate[0] = (candidate[0] & 0x3f) | (mac[0] & 0xc0);
            }
            if mac.len() == 1 {
                candidate[0] = if mac[0] < 128 {
                    candidate[0] % 128
                } else {
                    128 + candidate[0] % 127
                };
            }
            let value = hex(&candidate);
            if (candidate != mac || mac.len() == 1)
                && !self
                    .routed_macs
                    .iter()
                    .any(|(k, v)| k.starts_with(&format!("{scope}:")) && *v == value)
            {
                self.routed_macs.insert(key, value);
                return Ok(candidate);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "routed MAC pool exhausted",
        ))
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1 {
            return Err(invalid("unsupported anonymization map version"));
        }
        check_prefix(true, self.ipv4_prefix)?;
        check_prefix(false, self.ipv6_prefix)?;
        for rule in self
            .explicit_subnets
            .iter()
            .chain(self.inferred_subnets.iter())
        {
            let s = Subnet::parse(rule)?;
            check_prefix(s.ip.is_ipv4(), s.prefix)?;
        }
        let mut allocated = Vec::new();
        let mut originals = Vec::new();
        for (original, anonymous) in &self.subnets {
            let source = Subnet::parse(original)?;
            let target = Subnet::parse(anonymous)?;
            check_prefix(source.ip.is_ipv4(), source.prefix)?;
            if source.ip.is_ipv4() != target.ip.is_ipv4()
                || source.prefix != target.prefix
                || source.text() != *original
                || target.text() != *anonymous
                || originals.iter().any(|s: &Subnet| s.overlaps(source))
                || allocated.iter().any(|s: &Subnet| s.overlaps(target))
            {
                return Err(invalid("inconsistent or overlapping mapped subnets"));
            }
            allocated.push(target);
            originals.push(source);
        }
        let mut values = BTreeSet::new();
        for (source_text, target_text) in &self.ip_addresses {
            let source: IpAddr = source_text.parse().map_err(invalid)?;
            let target: IpAddr = target_text.parse().map_err(invalid)?;
            if source.to_string() != *source_text || target.to_string() != *target_text {
                return Err(invalid(
                    "IP map keys and values must be canonical IP addresses",
                ));
            }
            let subnet = self.original_subnet(source)?;
            let mapped = self
                .subnets
                .get(&subnet.text())
                .ok_or_else(|| invalid("IP mapping has no subnet assignment"))?;
            if !Subnet::parse(mapped)?.contains(target) || !values.insert(target) {
                return Err(invalid(
                    "duplicate IP or IP outside its assigned anonymous subnet",
                ));
            }
        }
        for entries in [&self.ethernet_macs, &self.routed_macs] {
            let ethernet = std::ptr::eq(entries, &self.ethernet_macs);
            let mut used = BTreeSet::new();
            for (key, value) in entries {
                let scope = if ethernet {
                    "ethernet"
                } else {
                    key.rsplit_once(':')
                        .ok_or_else(|| invalid("invalid routed MAC key"))?
                        .0
                };
                let source = key.rsplit(':').next().unwrap();
                let source_text = source;
                let source = unhex(source)?;
                let target = unhex(value)?;
                if source.len() != target.len()
                    || target.is_empty()
                    || source_text != hex(&source)
                    || *value != hex(&target)
                    || (ethernet && (target.len() != 6 || target[0] & 3 != 2))
                    || !used.insert((scope, value))
                    || (!ethernet
                        && target.len() == 1
                        && (target[0] == 255 || (source[0] < 128) != (target[0] < 128)))
                {
                    return Err(invalid("invalid MAC mapping"));
                }
            }
        }
        if self
            .bacnet_ip_networks
            .iter()
            .any(|n| self.bacnet_ethernet_networks.contains(n))
        {
            return Err(invalid(
                "a BACnet network cannot use both B/IP and Ethernet MAC interpretation",
            ));
        }
        if self
            .bacnet_networks
            .iter()
            .any(|(k, v)| *k == 0 || *k == 65535 || *v == 0 || *v == 65535)
            || self.bacnet_networks.values().collect::<BTreeSet<_>>().len()
                != self.bacnet_networks.len()
            || self
                .bacnet_devices
                .iter()
                .any(|(k, v)| *k >= 0x3f_ffff || *v >= 0x3f_ffff)
            || self.bacnet_devices.values().collect::<BTreeSet<_>>().len()
                != self.bacnet_devices.len()
        {
            return Err(invalid("invalid or duplicate BACnet identifiers in map"));
        }
        Ok(())
    }
}

fn check_prefix(v4: bool, prefix: u8) -> io::Result<()> {
    if (v4 && !(8..=32).contains(&prefix)) || (!v4 && !(8..=128).contains(&prefix)) {
        return Err(invalid(
            "anonymization supports IPv4 /8–/32 and IPv6 /8–/128",
        ));
    }
    Ok(())
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(text: &str) -> io::Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(invalid("invalid hex MAC"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(invalid))
        .collect()
}

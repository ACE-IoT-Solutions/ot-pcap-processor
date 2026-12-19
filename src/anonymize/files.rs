use super::{AnonymizationMap, AnonymizationReport, AnonymizeOptions, anonymize_capture, invalid};
use std::{fs::File, path::PathBuf};
/// Filesystem options shared by the CLI and Python API.
pub struct AnonymizeFileOptions {
    pub input: PathBuf,
    pub output: PathBuf,
    pub map_path: Option<PathBuf>,
    pub subnets: Vec<String>,
    pub ipv4_prefix: Option<u8>,
    pub ipv6_prefix: Option<u8>,
    pub mstp_network: Option<u16>,
    pub bip6_network: Option<u16>,
    pub device_ids: bool,
    pub ethernet_networks: Vec<u16>,
    pub bacnet_ports: Vec<u16>,
}
/// Rewrite a capture with a locked, persistent map and atomically publish the output.
pub fn anonymize_file(
    options: AnonymizeFileOptions,
) -> std::io::Result<(AnonymizationReport, PathBuf, AnonymizationMap)> {
    let AnonymizeFileOptions {
        input,
        output,
        map_path,
        subnets,
        ipv4_prefix,
        ipv6_prefix,
        mstp_network,
        bip6_network,
        device_ids,
        ethernet_networks,
        bacnet_ports,
    } = options;
    let input = input.canonicalize()?;
    let map_path = match map_path {
        Some(path) => path,
        None => {
            let root =
                if let Some(path) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
                    PathBuf::from(path)
                } else {
                    PathBuf::from(
                        std::env::var_os("HOME")
                            .ok_or_else(|| invalid("set --map or HOME/XDG_CACHE_HOME"))?,
                    )
                    .join(".cache")
                };
            root.join("ot-pcap-processor")
                .join("anonymization-map.json")
        }
    };
    let map_dir = map_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(map_dir)?;
    let map_path = map_dir.canonicalize()?.join(
        map_path
            .file_name()
            .ok_or_else(|| invalid("map path must name a file"))?,
    );
    let output_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let output = output_parent.canonicalize()?.join(
        output
            .file_name()
            .ok_or_else(|| invalid("output must name a file"))?,
    );
    if output.exists() {
        return Err(invalid("output already exists; choose a new output path"));
    }
    if input == output
        || input == map_path
        || output == map_path
        || (map_path.exists() && map_path.canonicalize()? == input)
    {
        return Err(invalid(
            "input capture, output capture and mapping file must be separate files",
        ));
    }
    let lock_path = map_path.with_file_name(format!(
        "{}.lock",
        map_path.file_name().unwrap().to_string_lossy()
    ));
    if lock_path == input || lock_path == output {
        return Err(invalid("capture path conflicts with mapping lock"));
    }
    let mut lock_options = std::fs::OpenOptions::new();
    lock_options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_options.mode(0o600);
    }
    let lock = lock_options.open(lock_path)?;
    lock.try_lock()
        .map_err(|_| invalid("anonymization map is in use by another process"))?;
    let mut map = if map_path.exists() {
        AnonymizationMap::load(&map_path)?
    } else {
        AnonymizationMap::default()
    };
    for (requested, current) in [
        (ipv4_prefix, &mut map.ipv4_prefix),
        (ipv6_prefix, &mut map.ipv6_prefix),
    ] {
        if let Some(prefix) = requested {
            if !map.subnets.is_empty() && prefix != *current {
                return Err(invalid(
                    "cannot change subnet policy on an established map; choose a new map",
                ));
            }
            *current = prefix;
        }
    }
    if device_ids && !map.anonymize_device_ids {
        if !map.ip_addresses.is_empty()
            || !map.routed_macs.is_empty()
            || !map.ethernet_macs.is_empty()
        {
            return Err(invalid(
                "choose a new map to enable device ID rewriting; established policies cannot change",
            ));
        }
        map.anonymize_device_ids = true;
    }
    for subnet in subnets {
        map.add_subnet(&subnet)?;
    }
    for network in ethernet_networks {
        if map.bacnet_ip_networks.contains(&network) {
            return Err(invalid(
                "cannot change an established BACnet network's MAC interpretation",
            ));
        }
        map.bacnet_ethernet_networks.insert(network);
    }
    map.validate()?;
    let mut temporary = tempfile::NamedTempFile::new_in(output.parent().unwrap())?;
    let options = AnonymizeOptions {
        mstp_network,
        bip6_network,
        bacnet_ports,
    };
    let report = anonymize_capture(
        std::io::BufReader::new(File::open(input)?),
        temporary.as_file_mut(),
        &mut map,
        &options,
    )?;
    temporary.as_file().sync_all()?;
    // Persist translations before publishing the output: a failed map write never leaves
    // an output capture whose translations cannot be reproduced.
    map.save(&map_path)?;
    temporary.persist_noclobber(&output).map_err(|e| e.error)?;
    Ok((report, map_path, map))
}

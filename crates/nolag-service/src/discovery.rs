//! Read-only Windows game/UDP endpoint discovery.
//!
//! This snapshots executable names through Tool Help and local UDP listener ownership
//! through GetExtendedUdpTable. It never opens a game process handle, reads process
//! memory, injects code or guesses remote game-server addresses.

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UdpEndpoint {
    pub local_address: String,
    pub local_port: u16,
    pub address_family: String,
    pub owner_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DetectedGame {
    pub game_id: String,
    pub display_name: String,
    pub process_name: String,
    pub process_id: u32,
    pub udp_endpoints: Vec<UdpEndpoint>,
}

#[derive(Debug, Error)]
pub enum GameDiscoveryError {
    #[error("Windows game discovery is available only on Windows")]
    UnsupportedPlatform,
    #[error("failed to snapshot running processes: {0}")]
    ProcessSnapshot(String),
    #[error("failed to read the Windows UDP endpoint table: {0}")]
    UdpTable(String),
    #[error("the Windows process snapshot returned malformed data")]
    MalformedProcessSnapshot,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy)]
#[cfg(any(windows, test))]
struct SupportedGame {
    id: &'static str,
    name: &'static str,
    process: &'static str,
}

#[cfg(any(windows, test))]
#[cfg(any(windows, test))]
const SUPPORTED_GAMES: [SupportedGame; 3] = [
    SupportedGame {
        id: "league-of-legends",
        name: "League of Legends",
        process: "League of Legends.exe",
    },
    SupportedGame {
        id: "valorant",
        name: "VALORANT",
        process: "VALORANT-Win64-Shipping.exe",
    },
    SupportedGame {
        id: "counter-strike-2",
        name: "Counter-Strike 2",
        process: "cs2.exe",
    },
];

#[cfg(any(windows, test))]
#[cfg(any(windows, test))]
fn supported_game_for_process(process_name: &str) -> Option<SupportedGame> {
    SUPPORTED_GAMES.iter().copied().find(|game| {
        game.process.eq_ignore_ascii_case(process_name)
    })
}

#[cfg(windows)]
pub fn discover_supported_games() -> Result<Vec<DetectedGame>, GameDiscoveryError> {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    struct SnapshotHandle(isize);
    impl Drop for SnapshotHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0 as _);
            }
        }
    }

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot as isize == -1 {
        return Err(GameDiscoveryError::ProcessSnapshot(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let _snapshot_guard = SnapshotHandle(snapshot as isize);

    let mut process_entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut process_names: HashMap<u32, String> = HashMap::new();
    let mut has_process = unsafe { Process32FirstW(snapshot, &mut process_entry) } != 0;
    while has_process {
        let name_end = process_entry.szExeFile.iter()
            .position(|unit| *unit == 0)
            .unwrap_or(process_entry.szExeFile.len());
        let name = OsString::from_wide(&process_entry.szExeFile[..name_end])
            .to_string_lossy()
            .into_owned();
        if supported_game_for_process(&name).is_some_and(|game| game.id == crate::RELEASE_GAME) {
            process_names.insert(process_entry.th32ProcessID, name);
        }
        has_process = unsafe { Process32NextW(snapshot, &mut process_entry) } != 0;
    }

    if process_names.is_empty() {
        return Ok(Vec::new());
    }

    let mut endpoints = Vec::new();
    endpoints.extend(read_udp_v4(&process_names, AF_INET as u32)?);
    endpoints.extend(read_udp_v6(&process_names, AF_INET6 as u32)?);

    let mut by_pid: BTreeMap<u32, Vec<UdpEndpoint>> = BTreeMap::new();
    for endpoint in endpoints {
        by_pid.entry(endpoint.owner_pid).or_default().push(endpoint);
    }

    let mut detected = Vec::new();
    for (pid, process_name) in process_names {
        let Some(game) = supported_game_for_process(&process_name) else {
            continue;
        };
        let mut udp_endpoints = by_pid.remove(&pid).unwrap_or_default();
        udp_endpoints.sort_by(|a, b| {
            a.address_family.cmp(&b.address_family)
                .then_with(|| a.local_address.cmp(&b.local_address))
                .then_with(|| a.local_port.cmp(&b.local_port))
        });
        detected.push(DetectedGame {
            game_id: game.id.to_owned(),
            display_name: game.name.to_owned(),
            process_name,
            process_id: pid,
            udp_endpoints,
        });
    }
    detected.sort_by(|a, b| a.game_id.cmp(&b.game_id).then_with(|| a.process_id.cmp(&b.process_id)));
    Ok(detected)
}

#[cfg(windows)]
fn read_udp_v4(
    process_names: &HashMap<u32, String>,
    address_family: u32,
) -> Result<Vec<UdpEndpoint>, GameDiscoveryError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use std::ffi::c_void;

    let mut required_bytes = 0_u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut required_bytes,
            0,
            address_family,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if required_bytes == 0 {
        return Ok(Vec::new());
    }

    for _attempt in 0..3 {
        // u64 storage provides a suitably aligned buffer for the native table structs.
        let words = (required_bytes as usize + 7) / 8;
        let mut storage = vec![0_u64; words];
        let mut bytes = (storage.len() * 8) as u32;
        let result = unsafe {
            GetExtendedUdpTable(
                storage.as_mut_ptr() as *mut c_void,
                &mut bytes,
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if result == 122 {
            required_bytes = bytes;
            continue;
        }
        if result != 0 {
            return Err(GameDiscoveryError::UdpTable(format!(
                "GetExtendedUdpTable IPv4 returned Windows error {result}"
            )));
        }
        let table = storage.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries as usize };
        let first_row = unsafe { std::ptr::addr_of!((*table).table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID>() };
        let mut result_rows = Vec::new();
        for index in 0..count {
            let row = unsafe { *first_row.add(index) };
            if !process_names.contains_key(&row.dwOwningPid) {
                continue;
            }
            let ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            result_rows.push(UdpEndpoint {
                local_address: ip.to_string(),
                local_port: port,
                address_family: "IPv4".to_owned(),
                owner_pid: row.dwOwningPid,
            });
        }
        return Ok(result_rows);
    }

    Err(GameDiscoveryError::UdpTable(
        "UDPv4 table kept growing while being read; retry on the next discovery scan".to_owned(),
    ))
}

#[cfg(windows)]
fn read_udp_v6(
    process_names: &HashMap<u32, String>,
    address_family: u32,
) -> Result<Vec<UdpEndpoint>, GameDiscoveryError> {
    use std::ffi::c_void;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6TABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };

    let mut required_bytes = 0_u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut required_bytes,
            0,
            address_family,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if required_bytes == 0 {
        return Ok(Vec::new());
    }

    for _attempt in 0..3 {
        let words = (required_bytes as usize + 7) / 8;
        let mut storage = vec![0_u64; words];
        let mut bytes = (storage.len() * 8) as u32;
        let result = unsafe {
            GetExtendedUdpTable(
                storage.as_mut_ptr() as *mut c_void,
                &mut bytes,
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if result == 122 {
            required_bytes = bytes;
            continue;
        }
        if result != 0 {
            return Err(GameDiscoveryError::UdpTable(format!(
                "GetExtendedUdpTable IPv6 returned Windows error {result}"
            )));
        }
        let table = storage.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries as usize };
        let first_row = unsafe { std::ptr::addr_of!((*table).table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_UDP6ROW_OWNER_PID>() };
        let mut result_rows = Vec::new();
        for index in 0..count {
            let row = unsafe { *first_row.add(index) };
            if !process_names.contains_key(&row.dwOwningPid) {
                continue;
            }
            let ip = Ipv6Addr::from(row.ucLocalAddr);
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            result_rows.push(UdpEndpoint {
                local_address: ip.to_string(),
                local_port: port,
                address_family: "IPv6".to_owned(),
                owner_pid: row.dwOwningPid,
            });
        }
        return Ok(result_rows);
    }

    Err(GameDiscoveryError::UdpTable(
        "UDPv6 table kept growing while being read; retry on the next discovery scan".to_owned(),
    ))
}

#[cfg(not(windows))]
pub fn discover_supported_games() -> Result<Vec<DetectedGame>, GameDiscoveryError> {
    Err(GameDiscoveryError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_game_process_names_case_insensitively() {
        assert_eq!(supported_game_for_process("cs2.exe").unwrap().id, "counter-strike-2");
        assert_eq!(supported_game_for_process("VALORANT-Win64-Shipping.EXE").unwrap().id, "valorant");
        assert_eq!(supported_game_for_process("League of Legends.exe").unwrap().id, "league-of-legends");
        assert!(supported_game_for_process("LeagueClient.exe").is_none());
        assert!(supported_game_for_process("not-a-game.exe").is_none());
    }

    #[test]
    fn endpoint_records_are_explicitly_local_only() {
        let endpoint = UdpEndpoint {
            local_address: "0.0.0.0".to_owned(),
            local_port: 50000,
            address_family: "IPv4".to_owned(),
            owner_pid: 123,
        };
        let json = serde_json::to_string(&endpoint).unwrap();
        assert!(json.contains("localAddress"));
        assert!(!json.contains("remoteAddress"));
    }
}

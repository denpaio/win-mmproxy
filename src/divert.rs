//! Packet interception through WinDivert 2.2, loaded from the program's folder.
//!
//! Declarations follow `include/windivert.h` of WinDivert 2.2.2.

use std::collections::HashMap;
use std::ffi::{CString, c_char, c_void};
use std::fmt;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestInterface, GetBestInterfaceEx};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR, SOCKADDR_IN6};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::nat::{NatTable, Rewrite};
use crate::text;

const DLL_NAME: &str = "WinDivert.dll";
const LAYER_NETWORK: i32 = 0;
const PARAM_QUEUE_LENGTH: i32 = 0;
const PARAM_QUEUE_SIZE: i32 = 2;
/// The largest queue WinDivert accepts, so a burst is queued instead of dropped.
const QUEUE_LENGTH: u64 = 16384;
const QUEUE_SIZE: u64 = 33_554_432;
const MAX_PACKET: usize = 40 + 0xffff;
/// Log one failed send out of this many.
const SEND_FAILURE_LOG_INTERVAL: u64 = 1000;

const FLAG_OUTBOUND: u32 = 1 << 17;
const FLAG_LOOPBACK: u32 = 1 << 18;
const FLAG_IP_CHECKSUM: u32 = 1 << 21;
const FLAG_TCP_CHECKSUM: u32 = 1 << 22;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NO_DATA: u32 = 232;
const ERROR_INVALID_IMAGE_HASH: u32 = 577;
const ERROR_DRIVER_BLOCKED: u32 = 1275;
const EPT_S_NOT_REGISTERED: u32 = 1753;

/// `WINDIVERT_ADDRESS`: 80 bytes, of which only the flag word is touched here.
#[repr(C)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    data: [u8; 64],
}

impl Address {
    /// The interface and sub-interface index of a network-layer packet.
    fn interface(&self) -> (u32, u32) {
        let index = |at: usize| u32::from_ne_bytes(self.data[at..at + 4].try_into().unwrap());
        (index(0), index(4))
    }

    fn set_interface(&mut self, (interface, sub_interface): (u32, u32)) {
        self.data[0..4].copy_from_slice(&interface.to_ne_bytes());
        self.data[4..8].copy_from_slice(&sub_interface.to_ne_bytes());
    }
}

/// The index of the interface packets to `destination` leave by.
fn best_interface(destination: IpAddr) -> u32 {
    let mut index = 0u32;
    match destination {
        // The API takes the address in network byte order.
        IpAddr::V4(v4) => unsafe {
            GetBestInterface(u32::from_ne_bytes(v4.octets()), &mut index);
        },
        IpAddr::V6(v6) => unsafe {
            let mut address: SOCKADDR_IN6 = std::mem::zeroed();
            address.sin6_family = AF_INET6;
            address.sin6_addr.u.Byte = v6.octets();
            GetBestInterfaceEx((&raw const address).cast::<SOCKADDR>(), &mut index);
        },
    }
    index
}

type Handle = *mut c_void;
type OpenFn = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type SetParamFn = unsafe extern "C" fn(Handle, i32, u64) -> i32;
/// What `GetProcAddress` returns: a function of unknown signature.
type Symbol = unsafe extern "system" fn() -> isize;

#[derive(Debug)]
pub enum DivertError {
    Library(u32),
    Open(u32),
}

impl fmt::Display for DivertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Library(code) => text!(
                "Cannot load WinDivert.dll (error {}). Keep WinDivert.dll and WinDivert64.sys in \
                 the same folder as win-mmproxy.exe.",
                "無法載入 WinDivert.dll（錯誤 {}）。請把 WinDivert.dll 與 WinDivert64.sys 放在 win-mmproxy.exe 的同一個資料夾。",
                "WinDivert.dll を読み込めません（エラー {}）。WinDivert.dll と WinDivert64.sys を win-mmproxy.exe と同じフォルダーに置いてください。",
                code
            ),
            Self::Open(ERROR_ACCESS_DENIED) => text!(
                "Windows refused to start packet interception. Run this program as administrator.",
                "Windows 拒絕啟動封包攔截。請以系統管理員身分執行本程式。",
                "Windows がパケットの傍受の開始を拒否しました。このプログラムを管理者として実行してください。"
            ),
            Self::Open(ERROR_FILE_NOT_FOUND) => text!(
                "WinDivert64.sys was not found. Keep it in the same folder as win-mmproxy.exe.",
                "找不到 WinDivert64.sys。請把它放在 win-mmproxy.exe 的同一個資料夾。",
                "WinDivert64.sys が見つかりません。win-mmproxy.exe と同じフォルダーに置いてください。"
            ),
            Self::Open(ERROR_INVALID_IMAGE_HASH) => text!(
                "Windows rejected the signature of WinDivert64.sys. Use the file from the official \
                 WinDivert release, unmodified.",
                "Windows 不接受 WinDivert64.sys 的簽章。請使用 WinDivert 官方發行的原始檔案。",
                "Windows が WinDivert64.sys の署名を受け付けませんでした。WinDivert の公式リリースのファイルを、変更せずに使ってください。"
            ),
            Self::Open(ERROR_DRIVER_BLOCKED) => text!(
                "The WinDivert driver was blocked from loading, usually by security software. Allow \
                 WinDivert64.sys there and start again.",
                "WinDivert 驅動程式被擋下無法載入，通常是防毒或安全軟體所致。請在該軟體中允許 WinDivert64.sys 後再啟動。",
                "WinDivert ドライバーの読み込みがブロックされました。多くはセキュリティ ソフトによるものです。そのソフトで WinDivert64.sys を許可してから、もう一度起動してください。"
            ),
            Self::Open(EPT_S_NOT_REGISTERED) => text!(
                "The Base Filtering Engine service is not running. Start it in Windows Services and \
                 try again.",
                "Base Filtering Engine 服務沒有執行。請在 Windows 的「服務」中啟動它後再試。",
                "Base Filtering Engine サービスが実行されていません。Windows の「サービス」で開始してから、もう一度お試しください。"
            ),
            Self::Open(code) => text!(
                "Cannot start packet interception (WinDivert error {}).",
                "無法啟動封包攔截（WinDivert 錯誤 {}）。",
                "パケットの傍受を開始できません（WinDivert エラー {}）。",
                code
            ),
        };
        f.write_str(&message)
    }
}

/// An open WinDivert handle. The driver keeps diverting for as long as the
/// process lives, so it is opened once and never closed.
#[derive(Clone, Copy)]
struct Diverter {
    handle: Handle,
    recv: RecvFn,
    send: SendFn,
}

// The handle is a kernel object WinDivert documents as usable from any thread.
unsafe impl Send for Diverter {}

/// Diverts every outgoing TCP packet to or from `target_ports` through `nat`,
/// on a thread of its own: IPv4 packets, and IPv6 ones too when `ipv6` is set.
pub fn start(
    dir: &Path,
    target_ports: &[u16],
    ipv6: bool,
    nat: Arc<NatTable>,
) -> Result<(), DivertError> {
    let diverter = open(dir, &filter(target_ports, ipv6))?;
    std::thread::Builder::new()
        .name("divert".to_string())
        .spawn(move || {
            // It ends only by a fault. The driver goes on diverting packets that
            // nobody passes on then, so the server's ports would stay cut off:
            // end the process, which lets them through again and has the service
            // manager start it anew.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(diverter, &nat)));
            crate::say!(
                "Packet interception stopped unexpectedly. Closing.",
                "封包攔截意外停止，程式即將結束。",
                "パケットの傍受が予期せず停止しました。終了します。"
            );
            crate::log::flush();
            std::process::exit(1);
        })
        .expect("spawning the divert thread");
    Ok(())
}

/// Traffic between two addresses of this machine counts as outbound, so one
/// direction keyword covers both the proxy's packets and the server's replies.
fn filter(target_ports: &[u16], ipv6: bool) -> String {
    let ports = target_ports
        .iter()
        .map(|port| format!("tcp.DstPort == {port} or tcp.SrcPort == {port}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let family = if ipv6 { "" } else { "ip and " };
    format!("outbound and {family}tcp and ({ports})")
}

fn open(dir: &Path, filter: &str) -> Result<Diverter, DivertError> {
    // A full path, so that a WinDivert.dll planted elsewhere on the search path is never loaded.
    let path: Vec<u16> = dir
        .join(DLL_NAME)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let library = unsafe { LoadLibraryW(path.as_ptr()) };
    if library.is_null() {
        return Err(DivertError::Library(unsafe { GetLastError() }));
    }
    let symbol = |name: &'static [u8]| unsafe {
        GetProcAddress(library, name.as_ptr()).ok_or_else(|| DivertError::Library(GetLastError()))
    };
    let (open, recv, send, set_param): (OpenFn, RecvFn, SendFn, SetParamFn) = unsafe {
        (
            std::mem::transmute::<Symbol, OpenFn>(symbol(b"WinDivertOpen\0")?),
            std::mem::transmute::<Symbol, RecvFn>(symbol(b"WinDivertRecv\0")?),
            std::mem::transmute::<Symbol, SendFn>(symbol(b"WinDivertSend\0")?),
            std::mem::transmute::<Symbol, SetParamFn>(symbol(b"WinDivertSetParam\0")?),
        )
    };

    let filter = CString::new(filter).expect("filter has no NUL byte");
    let invalid = usize::MAX as Handle;
    let mut last_error = 0;
    // The first open installs the driver, and can fail while the service is still starting.
    for attempt in 0..5 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        let handle = unsafe { open(filter.as_ptr(), LAYER_NETWORK, 0, 0) };
        if handle != invalid && !handle.is_null() {
            unsafe {
                set_param(handle, PARAM_QUEUE_LENGTH, QUEUE_LENGTH);
                set_param(handle, PARAM_QUEUE_SIZE, QUEUE_SIZE);
            }
            return Ok(Diverter { handle, recv, send });
        }
        last_error = unsafe { GetLastError() };
        if matches!(
            last_error,
            ERROR_ACCESS_DENIED | ERROR_INVALID_IMAGE_HASH | ERROR_DRIVER_BLOCKED
        ) {
            break;
        }
    }
    Err(DivertError::Open(last_error))
}

fn run(diverter: Diverter, nat: &NatTable) {
    let mut interfaces: HashMap<IpAddr, (u32, u32)> = HashMap::new();
    let mut send_failures = 0u64;
    let mut buffer = vec![0u8; MAX_PACKET];
    let mut address: Address = unsafe { std::mem::zeroed() };
    loop {
        let mut len = 0u32;
        let received = unsafe {
            (diverter.recv)(
                diverter.handle,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut len,
                &mut address,
            )
        };
        if received == 0 {
            if unsafe { GetLastError() } == ERROR_NO_DATA {
                return;
            }
            continue;
        }
        let packet = &mut buffer[..len as usize];
        let rewrite = nat.rewrite(packet);
        if rewrite != Rewrite::Untouched {
            // Delivered to this machine's own stack, with the checksums already final.
            address.flags = (address.flags & !FLAG_OUTBOUND) | FLAG_IP_CHECKSUM | FLAG_TCP_CHECKSUM;
        }
        match rewrite {
            // The server's reply was leaving by the network card that owns `local`.
            Rewrite::ToProxy { local } => {
                interfaces.insert(local, address.interface());
            }
            // The proxy's packet travelled the loopback path. Presented as
            // arriving on the network card instead, it is to Windows an ordinary
            // connection from the internet, the case servers and firewall
            // rules are set up for.
            Rewrite::ToServer { local, client } => {
                let interface = *interfaces
                    .entry(local)
                    .or_insert_with(|| (best_interface(client), 0));
                address.set_interface(interface);
                address.flags &= !FLAG_LOOPBACK;
            }
            Rewrite::Untouched => {}
        }
        let sent = unsafe {
            (diverter.send)(
                diverter.handle,
                packet.as_ptr().cast(),
                len,
                std::ptr::null_mut(),
                &address,
            )
        };
        if sent == 0 {
            let code = unsafe { GetLastError() };
            if send_failures.is_multiple_of(SEND_FAILURE_LOG_INTERVAL) {
                crate::say!(
                    "Windows refused to pass a packet on (WinDivert error {}); {} refused so far.",
                    "Windows 拒絕放行一個封包（WinDivert 錯誤 {}）；累計 {} 次。",
                    "Windows がパケットの送出を拒否しました（WinDivert エラー {}）。これまでに {} 回拒否されています。",
                    code,
                    send_failures + 1
                );
            }
            send_failures += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_matches_the_size_windivert_expects() {
        assert_eq!(std::mem::size_of::<Address>(), 80);
    }

    #[test]
    fn filter_names_every_target_port_in_both_directions() {
        assert_eq!(
            filter(&[443, 6900], false),
            "outbound and ip and tcp and (tcp.DstPort == 443 or tcp.SrcPort == 443 or \
             tcp.DstPort == 6900 or tcp.SrcPort == 6900)"
        );
        assert_eq!(
            filter(&[443], true),
            "outbound and tcp and (tcp.DstPort == 443 or tcp.SrcPort == 443)"
        );
    }
}

//! Reads Windows Firewall's rules to tell whether it blocks this program.
//!
//! Nothing here changes a rule: the program only looks, and says what it
//! found. When Windows asks whether to let a program accept connections and
//! the question is cancelled or never answered, it leaves rules that block the
//! program, and those outrank a rule that allows the listening port. Proxies
//! then time out before a byte reaches this program, so without this check its
//! window stays empty and gives no hint why.

/// The kinds of network a rule, or the machine's current connections, cover,
/// as the bits Windows Firewall uses.
pub const DOMAIN: u32 = 1;
pub const PRIVATE: u32 = 2;
pub const PUBLIC: u32 = 4;
const EVERY_PROFILE: u32 = DOMAIN | PRIVATE | PUBLIC;

/// What the rules naming this program say about connections to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An enabled inbound rule blocks every connection to the program.
    Blocked,
    /// No rule blocks it. Whether a rule allows it is a separate question the
    /// program does not ask: a rule for the port alone is as good.
    NotBlocked,
}

/// One rule as Windows stores it: a line of `|`-separated `Key=Value` fields
/// after a version tag, such as
/// `v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|App=C:\dir\program.exe|Name=program|`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Rule<'a> {
    block: bool,
    active: bool,
    inbound: bool,
    /// The protocol number; `None` when the rule covers every protocol.
    protocol: Option<&'a str>,
    /// The profiles the rule names; none named means every profile.
    profiles: u32,
    program: Option<&'a str>,
    /// Whether the rule is narrowed by anything else, such as a port or a
    /// remote address: it then blocks some connections to the program, not all.
    narrowed: bool,
}

impl Rule<'_> {
    fn covers(&self, profiles: u32) -> bool {
        let named = if self.profiles == 0 {
            EVERY_PROFILE
        } else {
            self.profiles
        };
        named & profiles != 0
    }
}

const TCP: &str = "6";

fn parse(line: &str) -> Rule<'_> {
    let mut rule = Rule::default();
    for field in line.split('|') {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        match key {
            "Action" => rule.block = value.eq_ignore_ascii_case("Block"),
            "Active" => rule.active = value.eq_ignore_ascii_case("TRUE"),
            "Dir" => rule.inbound = value.eq_ignore_ascii_case("In"),
            "Protocol" => rule.protocol = Some(value),
            "Profile" => {
                rule.profiles |= match value {
                    "Domain" => DOMAIN,
                    "Private" => PRIVATE,
                    "Public" => PUBLIC,
                    _ => 0,
                }
            }
            "App" => rule.program = Some(value),
            // What describes a rule without narrowing it.
            "Name" | "Desc" | "EmbedCtxt" | "Defer" | "Edge" => {}
            _ => rule.narrowed = true,
        }
    }
    rule
}

/// Windows compares paths without regard to case, and writes either slash.
fn same_path(a: &str, b: &str) -> bool {
    let normalise = |path: &str| path.replace('/', "\\").to_lowercase();
    normalise(a) == normalise(b)
}

/// Judges the stored rules for the program at `program`. `profiles` are the
/// kinds of network the firewall is filtering right now: a rule for another
/// kind does not apply.
pub fn verdict<'a>(
    rules: impl IntoIterator<Item = &'a str>,
    program: &str,
    profiles: u32,
) -> Verdict {
    let blocked = rules.into_iter().map(parse).any(|rule| {
        rule.block
            && rule.active
            && rule.inbound
            && !rule.narrowed
            && rule.covers(profiles)
            && rule.protocol.is_none_or(|protocol| protocol == TCP)
            && rule.program.is_some_and(|path| same_path(path, program))
    });
    if blocked {
        Verdict::Blocked
    } else {
        Verdict::NotBlocked
    }
}

/// The stored rules, or `None` when they cannot be read.
#[cfg(windows)]
pub fn stored_rules() -> Option<Vec<String>> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_SZ, RegCloseKey, RegEnumValueW,
        RegOpenKeyExW,
    };

    const RULES_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    let key_name: Vec<u16> = RULES_KEY.encode_utf16().chain(Some(0)).collect();
    let mut key: HKEY = std::ptr::null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_name.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if opened != ERROR_SUCCESS {
        return None;
    }

    let mut rules = Vec::new();
    let mut name = vec![0u16; 512];
    let mut data = vec![0u16; 4096];
    let mut index = 0;
    loop {
        let mut name_len = name.len() as u32;
        let mut data_bytes = (data.len() * 2) as u32;
        let mut kind = 0;
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut data_bytes,
            )
        };
        match status {
            ERROR_SUCCESS => {
                if kind == REG_SZ {
                    let text = String::from_utf16_lossy(&data[..data_bytes as usize / 2]);
                    rules.push(text.trim_end_matches('\0').to_string());
                }
                index += 1;
            }
            ERROR_MORE_DATA => {
                // A value larger than either buffer: grow both and ask again.
                name.resize(name.len() * 2, 0);
                data.resize(data.len() * 2, 0);
            }
            ERROR_NO_MORE_ITEMS => break,
            _ => {
                unsafe { RegCloseKey(key) };
                return None;
            }
        }
    }
    unsafe { RegCloseKey(key) };
    Some(rules)
}

/// The profiles Windows Firewall is filtering right now: those of the
/// networks this machine is connected to, less any the firewall is turned off
/// for. `None` when Windows does not say.
#[cfg(windows)]
pub fn filtered_profiles() -> Option<u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows_sys::core::GUID;

    // `NetFwPolicy2` and `INetFwPolicy2`, from the Windows SDK's netfw.h.
    const CLSID_NET_FW_POLICY2: GUID = GUID::from_u128(0xe2b3c97f_6ae1_41ac_817a_f6f92166d7dd);
    const IID_NET_FW_POLICY2: GUID = GUID::from_u128(0x98325047_c671_4174_8d81_defcd3f03186);
    // Where the interface's methods sit after IUnknown's three and IDispatch's four.
    const RELEASE: usize = 2;
    const GET_CURRENT_PROFILE_TYPES: usize = 7;
    const GET_FIREWALL_ENABLED: usize = 8;
    type Release = unsafe extern "system" fn(*mut c_void) -> u32;
    type GetCurrentProfileTypes = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type GetFirewallEnabled = unsafe extern "system" fn(*mut c_void, i32, *mut i16) -> i32;

    unsafe {
        // Negative when this thread already uses COM another way, which serves as well.
        let initialised = CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) >= 0;
        let mut policy: *mut c_void = std::ptr::null_mut();
        let created = CoCreateInstance(
            &CLSID_NET_FW_POLICY2,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_NET_FW_POLICY2,
            &mut policy,
        );
        let mut filtered = None;
        if created >= 0 && !policy.is_null() {
            let methods = *(policy as *const *const *const c_void);
            let get_current: GetCurrentProfileTypes =
                std::mem::transmute(*methods.add(GET_CURRENT_PROFILE_TYPES));
            let get_enabled: GetFirewallEnabled =
                std::mem::transmute(*methods.add(GET_FIREWALL_ENABLED));
            let release: Release = std::mem::transmute(*methods.add(RELEASE));

            let mut current = 0;
            if get_current(policy, &mut current) >= 0 {
                let mut profiles = 0;
                for profile in [DOMAIN, PRIVATE, PUBLIC] {
                    let mut enabled = 0i16;
                    if current as u32 & profile != 0
                        && get_enabled(policy, profile as i32, &mut enabled) >= 0
                        && enabled != 0
                    {
                        profiles |= profile;
                    }
                }
                filtered = Some(profiles);
            }
            release(policy);
        }
        if initialised {
            CoUninitialize();
        }
        filtered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = r"C:\win-mmproxy\win-mmproxy.exe";

    fn rule(action: &str, active: &str, dir: &str, protocol: &str, app: &str) -> String {
        format!(
            "v2.31|Action={action}|Active={active}|Dir={dir}|Protocol={protocol}|Profile=Public|App={app}|Name=win-mmproxy|Desc=win-mmproxy|"
        )
    }

    fn judge(rules: &[String]) -> Verdict {
        verdict(rules.iter().map(String::as_str), PROGRAM, PUBLIC)
    }

    #[test]
    fn a_block_rule_for_the_program_blocks() {
        let rules = [
            rule("Block", "TRUE", "In", "6", PROGRAM),
            rule("Block", "TRUE", "In", "17", PROGRAM),
        ];
        assert_eq!(judge(&rules), Verdict::Blocked);
    }

    #[test]
    fn the_path_matches_whatever_its_case_or_slashes() {
        let rules = [rule(
            "Block",
            "TRUE",
            "In",
            "6",
            "c:/WIN-MMPROXY/Win-MMProxy.EXE",
        )];
        assert_eq!(judge(&rules), Verdict::Blocked);
    }

    #[test]
    fn a_rule_for_every_protocol_blocks() {
        let rules = [format!(
            "v2.31|Action=Block|Active=TRUE|Dir=In|App={PROGRAM}|Name=x|"
        )];
        assert_eq!(judge(&rules), Verdict::Blocked);
    }

    #[test]
    fn rules_that_do_not_block_connections_to_the_program_are_ignored() {
        let rules = [
            rule("Allow", "TRUE", "In", "6", PROGRAM),
            rule("Block", "FALSE", "In", "6", PROGRAM),
            rule("Block", "TRUE", "Out", "6", PROGRAM),
            rule("Block", "TRUE", "In", "17", PROGRAM),
            rule("Block", "TRUE", "In", "6", r"C:\other\win-mmproxy.exe"),
            "v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=port only|"
                .to_string(),
        ];
        assert_eq!(judge(&rules), Verdict::NotBlocked);
        assert_eq!(judge(&[]), Verdict::NotBlocked);
    }

    #[test]
    fn a_rule_narrowed_to_some_connections_is_not_a_block_on_all() {
        for narrowing in ["RA4=203.0.113.0/24", "LPort=8443", "RPort=1024-65535"] {
            let rules = [format!(
                "v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|{narrowing}|App={PROGRAM}|Name=x|"
            )];
            assert_eq!(judge(&rules), Verdict::NotBlocked, "{narrowing}");
        }
        // As Windows writes it when its question is cancelled, and when the
        // answer is to allow.
        let asked = [format!(
            "v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App={PROGRAM}|Name=win-mmproxy|Desc=win-mmproxy|"
        )];
        assert_eq!(judge(&asked), Verdict::Blocked);
        let allowed = [format!(
            "v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App={PROGRAM}|Name=win-mmproxy|Desc=win-mmproxy|Defer=User|"
        )];
        assert_eq!(judge(&allowed), Verdict::NotBlocked);
    }

    #[test]
    fn a_rule_applies_only_on_the_kinds_of_network_it_names() {
        let public_only = [rule("Block", "TRUE", "In", "6", PROGRAM)];
        let on = |profiles| verdict(public_only.iter().map(String::as_str), PROGRAM, profiles);
        assert_eq!(on(PUBLIC), Verdict::Blocked);
        assert_eq!(on(PRIVATE), Verdict::NotBlocked);
        assert_eq!(on(PRIVATE | PUBLIC), Verdict::Blocked);
        // The firewall is off, or the machine is on no network.
        assert_eq!(on(0), Verdict::NotBlocked);

        let two_named = [format!(
            "v2.31|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|App={PROGRAM}|Name=x|"
        )];
        let on = |profiles| verdict(two_named.iter().map(String::as_str), PROGRAM, profiles);
        assert_eq!(on(PRIVATE), Verdict::Blocked);
        assert_eq!(on(PUBLIC), Verdict::NotBlocked);
    }
}

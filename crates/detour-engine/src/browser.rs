//! Browser ownership and ClientHello tracking for the direct Windows method.
use crate::{
    packet::{self, IpVersion, Parsed},
    tls,
};
use detour_core::DomainList;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Flow(SocketAddr, SocketAddr);

impl Flow {
    fn from_packet(pkt: &[u8], p: &Parsed) -> Self {
        let (src, dst): (IpAddr, IpAddr) = match p.version {
            IpVersion::V4 => (
                <[u8; 4]>::try_from(&pkt[12..16]).unwrap().into(),
                <[u8; 4]>::try_from(&pkt[16..20]).unwrap().into(),
            ),
            IpVersion::V6 => (
                <[u8; 16]>::try_from(&pkt[8..24]).unwrap().into(),
                <[u8; 16]>::try_from(&pkt[24..40]).unwrap().into(),
            ),
        };
        Flow(
            SocketAddr::new(src, p.src_port(pkt)),
            SocketAddr::new(dst, p.dst_port(pkt)),
        )
    }
}

// GetExtendedTcpTable returns a DWORD count followed by DWORD-aligned rows.
fn browser_owns(flow: Flow) -> bool {
    let v4 = flow.0.is_ipv4();
    let mut table = vec![0u32; 1024];
    loop {
        let mut bytes = (table.len() * 4) as u32;
        let result = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut bytes,
                0,
                if v4 { 2 } else { 23 },
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER && bytes as usize > table.len() * 4 {
            table.resize((bytes as usize).div_ceil(4), 0);
            continue;
        }
        if result != 0 {
            return false;
        }
        break;
    }
    let count = table[0] as usize;
    let row_bytes = if v4 {
        size_of::<MIB_TCPROW_OWNER_PID>()
    } else {
        size_of::<MIB_TCP6ROW_OWNER_PID>()
    };
    let rows = table[1..].chunks_exact(row_bytes / 4).take(count);
    let port = |value: u32| u16::from_be(value as u16);
    for row in rows {
        let (local, remote, pid) = if v4 {
            // Both row types contain only byte arrays and DWORDs; row is aligned and complete.
            let r = unsafe { &*row.as_ptr().cast::<MIB_TCPROW_OWNER_PID>() };
            (
                SocketAddr::new(r.dwLocalAddr.to_ne_bytes().into(), port(r.dwLocalPort)),
                SocketAddr::new(r.dwRemoteAddr.to_ne_bytes().into(), port(r.dwRemotePort)),
                r.dwOwningPid,
            )
        } else {
            let r = unsafe { &*row.as_ptr().cast::<MIB_TCP6ROW_OWNER_PID>() };
            (
                SocketAddr::new(r.ucLocalAddr.into(), port(r.dwLocalPort)),
                SocketAddr::new(r.ucRemoteAddr.into(), port(r.dwRemotePort)),
                r.dwOwningPid,
            )
        };
        if flow == Flow(local, remote) {
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                return false;
            }
            let mut path = [0u16; 1024];
            let mut len = path.len() as u32;
            let ok = unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut len) };
            unsafe { CloseHandle(handle) };
            if ok == 0 {
                return false;
            }
            let path = String::from_utf16_lossy(&path[..len as usize]);
            let name = path.rsplit('\\').next().unwrap_or("");
            return [
                "msedge.exe",
                "chrome.exe",
                "firefox.exe",
                "whale.exe",
                "brave.exe",
                "opera.exe",
                "vivaldi.exe",
            ]
            .iter()
            .any(|b| name.eq_ignore_ascii_case(b));
        }
    }
    false
}

struct Prefix {
    bytes: Vec<u8>,
    next: u32,
    started: Instant,
}

#[derive(Default)]
pub struct BrowserHellos {
    pending: HashMap<Flow, Prefix>,
    first_segment_only: bool,
}

impl BrowserHellos {
    pub fn new(first_segment_only: bool) -> Self {
        Self { first_segment_only, ..Default::default() }
    }
    /// Prefixes are observed while the original packets continue to their destination.
    /// Only a segment actually containing the midpoint can be rewritten.
    pub fn cut(
        &mut self,
        pkt: &[u8],
        p: &Parsed,
        hosts: Option<&DomainList>,
    ) -> Option<(usize, String)> {
        self.cut_owned(pkt, p, hosts, browser_owns)
    }

    fn cut_owned(
        &mut self,
        pkt: &[u8],
        p: &Parsed,
        hosts: Option<&DomainList>,
        owns: impl FnOnce(Flow) -> bool,
    ) -> Option<(usize, String)> {
        let data = p.payload(pkt);
        if data.is_empty() {
            return None;
        }
        let is_start = data.len() >= 6 && data[0..2] == [22, 3] && data[5] == 1;
        if !is_start && self.pending.is_empty() {
            return None;
        }
        let flow = Flow::from_packet(pkt, p);
        let seq = packet::be32(pkt, p.ip_hdr_len + 4);
        let now = Instant::now();
        let mut prefix = if is_start {
            self.pending.remove(&flow);
            if !owns(flow) {
                return None;
            }
            Prefix {
                bytes: Vec::new(),
                started: now,
                next: seq,
            }
        } else {
            let prefix = self.pending.remove(&flow)?;
            if seq != prefix.next || now.duration_since(prefix.started) > Duration::from_secs(5) {
                return None;
            }
            prefix
        };
        let offset = prefix.bytes.len();
        let total = if is_start {
            packet::be16(data, 3)
        } else {
            packet::be16(&prefix.bytes, 3)
        } as usize
            + 5;
        if total > 16389 {
            return None;
        }
        prefix
            .bytes
            .extend_from_slice(&data[..data.len().min(total.saturating_sub(offset))]);
        if let Some(sni) = tls::find_sni(&prefix.bytes) {
            let host = std::str::from_utf8(&prefix.bytes[sni.clone()]).ok()?;
            if sni.len() < 2 || hosts.is_some_and(|list| !list.matches(host)) {
                return None;
            }
            let cut = (sni.start + sni.len() / 2).checked_sub(offset)?;
            return (cut > 0 && cut < data.len()).then(|| (cut, host.to_owned()));
        }
        if !self.first_segment_only && prefix.bytes.len() < total {
            if self.pending.len() >= 512 {
                self.pending
                    .retain(|_, entry| now.duration_since(entry.started) < Duration::from_secs(5));
            }
            if self.pending.len() < 512 {
                prefix.next = seq.wrapping_add(data.len() as u32);
                self.pending.insert(flow, prefix);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testutil::{ipv4, tcp_hdr};

    fn packet(seq: u32, data: &[u8]) -> Vec<u8> {
        let mut tcp = tcp_hdr(40000, 443, seq);
        tcp.extend_from_slice(data);
        ipv4(packet::TCP, [10, 0, 0, 1], [10, 0, 0, 2], &tcp)
    }

    #[test]
    fn five_piece_profile_needs_the_entire_name_in_the_first_segment() {
        let host = "sha256.badssl.com";
        let hello = tls::build_client_hello(host);
        let sni = tls::find_sni(&hello).unwrap();
        for boundary in [sni.start, sni.start + 11, sni.end] {
            let mut state = BrowserHellos::new(true);
            let first = packet(100, &hello[..boundary]);
            let result = state.cut_owned(&first, &packet::parse(&first).unwrap(), None, |_| true);
            assert_eq!(result, (boundary == sni.end).then(|| (sni.start+8, host.to_owned())));
            assert!(state.pending.is_empty());
            let next = packet(100+boundary as u32, &hello[boundary..]);
            assert!(state.cut_owned(&next, &packet::parse(&next).unwrap(), None, |_| false).is_none());
        }
    }

    #[test]
    fn late_sni_is_split_only_on_a_browser_flow() {
        let host = "mozilla-modern.badssl.com";
        let hello = tls::build_client_hello(host);
        let start = tls::find_sni(&hello).unwrap().start;
        let (first, next) = (
            packet(100, &hello[..start]),
            packet(100 + start as u32, &hello[start..]),
        );
        let p = packet::parse(&first).unwrap();
        let q = packet::parse(&next).unwrap();
        for browser in [false, true] {
            let mut state = BrowserHellos::default();
            assert!(state.cut_owned(&first, &p, None, |_| browser).is_none());
            let result = state.cut_owned(&next, &q, None, |_| {
                panic!("continuation queried ownership")
            });
            assert_eq!(result, browser.then(|| (12, host.to_owned())));
        }
        let whole = packet(100, &hello);
        assert!(BrowserHellos::default()
            .cut_owned(
                &whole,
                &packet::parse(&whole).unwrap(),
                Some(&DomainList::parse("example.org")),
                |_| true
            )
            .is_none());
    }
}

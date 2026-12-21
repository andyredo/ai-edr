//! Netlink process connector (NETLINK_CONNECTOR / CN_IDX_PROC). Requires
//! CAP_NET_ADMIN (root). Delivers fork/exec/exit notifications; everything
//! else is read from /proc.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NETLINK_CONNECTOR: libc::c_int = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDRLEN: usize = 16;
const CN_MSG_LEN: usize = 20;

const PROC_EVENT_FORK: u32 = 0x0000_0001;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcEv {
    Fork { parent_tgid: u32, child_pid: u32, child_tgid: u32 },
    Exec { pid: u32, tgid: u32 },
    Exit { pid: u32, tgid: u32, code: u32 },
}

pub struct ProcConnector {
    fd: OwnedFd,
}

fn nl_addr(groups: u32) -> libc::sockaddr_nl {
    // SAFETY: sockaddr_nl is plain old data; all-zero is a valid value.
    let mut a: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    a.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    a.nl_pid = 0;
    a.nl_groups = groups;
    a
}

impl ProcConnector {
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain syscall; the returned fd is owned below.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, valid fd we exclusively own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // Larger receive buffer to ride out bursts (fork bombs, builds).
        let rcvbuf: libc::c_int = 4 * 1024 * 1024;
        // SAFETY: valid fd, pointer/len describe a c_int. Failure is non-fatal.
        unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &rcvbuf as *const _ as *const libc::c_void, size_of::<libc::c_int>() as u32);
        }
        // 500 ms receive timeout so the reader can observe stop requests.
        let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
        // SAFETY: valid fd, pointer/len describe a timeval.
        unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, size_of::<libc::timeval>() as u32);
        }

        let addr = nl_addr(CN_IDX_PROC);
        // SAFETY: addr is a valid sockaddr_nl of the stated size.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_nl>() as u32) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let msg = listen_message();
        let dest = nl_addr(0);
        // SAFETY: msg is a valid buffer; dest a valid sockaddr_nl.
        let n = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &dest as *const _ as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ProcConnector { fd })
    }

    /// Receive one datagram and parse its events. `Ok(empty)` on timeout.
    /// `Err` with ENOBUFS means the kernel dropped events (overflow).
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Vec<ProcEv>> {
        // SAFETY: zeroed sockaddr_nl is valid; buf is a valid mutable slice.
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut flen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut from as *mut _ as *mut libc::sockaddr,
                &mut flen,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(Vec::new()),
                _ => Err(e),
            };
        }
        // Only trust messages from the kernel.
        if from.nl_pid != 0 {
            return Ok(Vec::new());
        }
        Ok(parse_datagram(&buf[..n as usize]))
    }
}

fn listen_message() -> Vec<u8> {
    let total = NLMSG_HDRLEN + CN_MSG_LEN + 4;
    let mut m = Vec::with_capacity(total);
    m.extend_from_slice(&(total as u32).to_ne_bytes()); // nlmsg_len
    m.extend_from_slice(&NLMSG_DONE.to_ne_bytes()); // nlmsg_type
    m.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
    m.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
    m.extend_from_slice(&std::process::id().to_ne_bytes()); // nlmsg_pid
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes()); // cb_id.idx
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes()); // cb_id.val
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // ack
    m.extend_from_slice(&4u16.to_ne_bytes()); // len
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    m
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_ne_bytes([s[0], s[1]]))
}

/// Parse every netlink message in a datagram; malformed input is skipped.
pub fn parse_datagram(mut b: &[u8]) -> Vec<ProcEv> {
    let mut out = Vec::new();
    while b.len() >= NLMSG_HDRLEN {
        let Some(len) = u32_at(b, 0).map(|l| l as usize) else { break };
        if len < NLMSG_HDRLEN || len > b.len() {
            break;
        }
        let ty = u16_at(b, 4).unwrap_or(0);
        if ty != NLMSG_ERROR {
            if let Some(ev) = parse_cn(&b[NLMSG_HDRLEN..len]) {
                out.push(ev);
            }
        }
        // NLMSG_ALIGN(len)
        let adv = (len + 3) & !3;
        if adv >= b.len() {
            break;
        }
        b = &b[adv..];
    }
    out
}

fn parse_cn(cn: &[u8]) -> Option<ProcEv> {
    if u32_at(cn, 0)? != CN_IDX_PROC || u32_at(cn, 4)? != CN_VAL_PROC {
        return None;
    }
    let dlen = u16_at(cn, 16)? as usize;
    let data = cn.get(CN_MSG_LEN..CN_MSG_LEN + dlen)?;
    // struct proc_event { u32 what; u32 cpu; u64 timestamp_ns; union event_data }
    let what = u32_at(data, 0)?;
    let d = 16;
    match what {
        PROC_EVENT_FORK => Some(ProcEv::Fork {
            parent_tgid: u32_at(data, d + 4)?,
            child_pid: u32_at(data, d + 8)?,
            child_tgid: u32_at(data, d + 12)?,
        }),
        PROC_EVENT_EXEC => Some(ProcEv::Exec { pid: u32_at(data, d)?, tgid: u32_at(data, d + 4)? }),
        PROC_EVENT_EXIT => Some(ProcEv::Exit { pid: u32_at(data, d)?, tgid: u32_at(data, d + 4)?, code: u32_at(data, d + 8)? }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(what: u32, fields: &[u32]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&what.to_ne_bytes());
        data.extend_from_slice(&0u32.to_ne_bytes());
        data.extend_from_slice(&0u64.to_ne_bytes());
        for f in fields {
            data.extend_from_slice(&f.to_ne_bytes());
        }
        let total = NLMSG_HDRLEN + CN_MSG_LEN + data.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(total as u32).to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        m.extend_from_slice(&[0u8; 8]);
        m.extend_from_slice(&(data.len() as u16).to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&data);
        m
    }

    #[test]
    fn parses_events_and_ignores_garbage() {
        let mut d = msg(PROC_EVENT_EXEC, &[42, 42]);
        d.extend(msg(PROC_EVENT_FORK, &[1, 1, 43, 43]));
        d.extend(msg(PROC_EVENT_EXIT, &[42, 42, 9, 0, 1, 1]));
        assert_eq!(
            parse_datagram(&d),
            vec![
                ProcEv::Exec { pid: 42, tgid: 42 },
                ProcEv::Fork { parent_tgid: 1, child_pid: 43, child_tgid: 43 },
                ProcEv::Exit { pid: 42, tgid: 42, code: 9 },
            ]
        );
        assert!(parse_datagram(&[1, 2, 3]).is_empty());
        let mut bad = msg(PROC_EVENT_EXEC, &[1, 1]);
        bad[0] = 0xff; // length larger than buffer
        assert!(parse_datagram(&bad).is_empty());
        let truncated = &msg(PROC_EVENT_FORK, &[1, 1, 2, 2])[..40];
        assert!(parse_datagram(truncated).is_empty());
        assert_eq!(listen_message().len(), 40);
    }
}

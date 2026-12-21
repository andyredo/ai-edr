# Phase 2: eBPF sensor (feature `ebpf`)

The v0 Linux sensor uses the netlink proc connector, /proc polling and fanotify.
They work on every kernel without compiling BPF, but they are racy (short-lived
processes can exit before /proc is read; connections between 2 s polls are
missed) and cannot block anything before it happens. Phase 2 replaces them
with an [aya](https://aya-rs.dev) based sensor, keeping the same `Sensor` trait.

## Programs (CO-RE, BTF required, kernel >= 5.8 for ring buffer)

| Hook | Type | Purpose |
|---|---|---|
| `sched/sched_process_exec` | tracepoint | exec with filename, pid/tgid, ppid, start time, cgroup id; argv read from `mm->arg_start..arg_end` in the BPF program (bounded copy, 4 KiB) so short-lived processes are not missed |
| `sched/sched_process_exit` | tracepoint | exit code; thread-group leaders only |
| `sched/sched_process_fork` | tracepoint | lineage for fork-without-exec |
| `lsm/bprm_check_security` | LSM (BPF LSM, `lsm=...,bpf`) | **blocking**: deny exec of hashes/paths in a BPF hash map populated from the rule bundle (prevent mode) |
| `lsm/file_open`, `lsm/inode_create` / `fentry:vfs_write` | LSM / fentry | file create/modify with path from `d_path` helper |
| `fexit:tcp_v4_connect`, `fexit:tcp_v6_connect`, `fexit:inet_csk_accept` | fexit | every TCP connection with pid attribution, no polling |
| `kprobe:udp_sendmsg` (DNS port 53) | kprobe | DNS query names |
| `cgroup/connect4`, `cgroup/connect6` | cgroup sock_addr | network isolation that survives `nft flush ruleset` and covers containers |

## Data path

- One `BPF_MAP_TYPE_RINGBUF` (16 MiB) shared by all programs; fixed-size
  event records with a type tag. User space reads with `aya::maps::RingBuf` on
  one thread and converts to `edr_core::event::Event` (same output as today, so
  the pipeline, rules and server are unchanged).
- Per-CPU arrays as scratch space for argv/path copies.
- In-kernel filtering: a `HashMap<u64 /*cgroup id*/, u8>` and a path-prefix
  LPM trie for exclusions so excluded noisy workloads never reach user space.
- Self-protection: deny `ptrace`/`kill` against the agent pid from
  `lsm/task_kill` and `lsm/ptrace_access_check`.

## Build and packaging

- `crates/sensor-linux-ebpf` (no_std, `bpfel-unknown-none`) built with
  `bpf-linker`; the object is embedded with `include_bytes_aligned!`.
- Fallback order at start: eBPF (if BTF and CAP_BPF/CAP_SYS_ADMIN) -> netlink
  -> /proc polling. The chosen mode is reported in the heartbeat log.

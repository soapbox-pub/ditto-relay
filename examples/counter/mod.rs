//! A counter of the instructions that a thread runs, which is what to compare
//! two builds by: what else the machine does hardly changes it.

use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;

pub struct Counter(File);

impl Counter {
    /// One of a thread's own instructions, and of all threads that it starts
    /// from now on, without the kernel's, if the kernel gives one. The thread
    /// 0 is the one that asks.
    pub fn of(thread: libc::pid_t) -> Option<Counter> {
        /// `perf_event_attr`, as it first was.
        #[repr(C)]
        #[derive(Default)]
        struct Attributes {
            kind: u32,
            size: u32,
            config: u64,
            unused: [u64; 3],
            flags: u64,
            unused_too: [u64; 2],
        }
        const INSTRUCTIONS: u64 = 1;
        const INHERIT: u64 = 1 << 1;
        const EXCLUDE_KERNEL: u64 = 1 << 5;
        const EXCLUDE_HYPERVISOR: u64 = 1 << 6;
        let attributes = Attributes {
            size: size_of::<Attributes>() as u32,
            config: INSTRUCTIONS,
            flags: INHERIT | EXCLUDE_KERNEL | EXCLUDE_HYPERVISOR,
            ..Attributes::default()
        };
        // SAFETY: it only reads the attributes, whose size they say, and the
        // file it gives is nobody else's.
        unsafe {
            let fd = libc::syscall(
                libc::SYS_perf_event_open,
                &raw const attributes,
                thread,
                -1,
                -1,
                0,
            );
            (fd >= 0).then(|| Counter(File::from_raw_fd(fd as i32)))
        }
    }

    pub fn read(&self) -> u64 {
        let mut n = [0; 8];
        (&self.0)
            .read_exact(&mut n)
            .map_or(0, |()| u64::from_ne_bytes(n))
    }
}

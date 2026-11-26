//! Keep three marked system allocations live while a caller takes a dump.
//!
//! Read the addresses and process ID from standard output. Take a capture
//! after READY, then send a newline to let the process exit.

use std::alloc::System;
use std::io::{self, Write};

#[global_allocator]
static ALLOCATOR: System = System;

fn main() -> io::Result<()> {
    let mut small = vec![0u8; 96];
    let mut medium = vec![0u8; 640];
    let mut large = vec![0u8; 4096];
    for (buffer, marker) in [
        (&mut small, b"MEMDIVER_RUST_SYSTEM_SMALL".as_slice()),
        (&mut medium, b"MEMDIVER_RUST_SYSTEM_MEDIUM".as_slice()),
        (&mut large, b"MEMDIVER_RUST_SYSTEM_LARGE".as_slice()),
    ] {
        buffer[..marker.len()].copy_from_slice(marker);
        println!("{:p} {}", buffer.as_ptr(), marker.len());
    }
    println!("READY {}", std::process::id());
    io::stdout().flush()?;
    io::stdin().read_line(&mut String::new())?;
    std::hint::black_box((small, medium, large));
    Ok(())
}

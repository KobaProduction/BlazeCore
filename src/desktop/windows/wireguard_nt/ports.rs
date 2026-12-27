//! Reject every existing binding after the reservation transaction and before driver UP.
use std::{
    io,
    mem::{offset_of, size_of},
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
};
pub(super) fn verify_unbound(ports: &[u16]) -> io::Result<()> {
    verify_family(ports, AF_INET as u32, false)?;
    verify_family(ports, AF_INET6 as u32, true)
}
fn verify_family(ports: &[u16], family: u32, v6: bool) -> io::Result<()> {
    let mut size = required_size(family)?;
    for _ in 0..3 {
        if size == 0 || size > 4 * 1024 * 1024 {
            return Err(io::Error::other(
                "UDP binding table exceeds native guard bounds",
            ));
        }
        let mut data = vec![0u64; (size as usize).div_ceil(8)];
        let code = read_table(&mut data, &mut size, family);
        if code == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        return verify_ports(ports, v6, &data, size);
    }
    Err(io::Error::other(
        "UDP binding table did not stabilize within the native guard budget",
    ))
}
fn required_size(family: u32) -> io::Result<u32> {
    let mut size = 0;
    let code = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if code != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(size)
}
fn read_table(data: &mut [u64], size: &mut u32, family: u32) -> u32 {
    unsafe {
        GetExtendedUdpTable(
            data.as_mut_ptr().cast(),
            size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    }
}
fn layout(v6: bool) -> (usize, usize) {
    if v6 {
        (
            offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
            size_of::<MIB_UDP6ROW_OWNER_PID>(),
        )
    } else {
        (
            offset_of!(MIB_UDPTABLE_OWNER_PID, table),
            size_of::<MIB_UDPROW_OWNER_PID>(),
        )
    }
}
fn verify_ports(ports: &[u16], v6: bool, data: &[u64], size: u32) -> io::Result<()> {
    let capacity = std::mem::size_of_val(data);
    let count = unsafe { *data.as_ptr().cast::<u32>() } as usize;
    let (offset, stride) = layout(v6);
    if offset + count * stride > size as usize || size as usize > capacity {
        return Err(io::Error::other("invalid UDP binding table"));
    }
    for index in 0..count {
        let port = local_port(data, offset + index * stride, v6);
        if ports.contains(&u16::from_be(port as u16)) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "reserved native UDP port already has a binding while all owned adapters are DOWN",
            ));
        }
    }
    Ok(())
}
fn local_port(data: &[u64], position: usize, v6: bool) -> u32 {
    let row = unsafe { data.as_ptr().cast::<u8>().add(position) };
    if v6 {
        unsafe { (*row.cast::<MIB_UDP6ROW_OWNER_PID>()).dwLocalPort }
    } else {
        unsafe { (*row.cast::<MIB_UDPROW_OWNER_PID>()).dwLocalPort }
    }
}

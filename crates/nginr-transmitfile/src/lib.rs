//! Безопасная обёртка `TransmitFile` для отдачи файла в TCP-сокет.

use std::io::{self, Seek, SeekFrom};
use std::os::windows::io::{AsRawHandle, AsRawSocket};

const WSA_IO_PENDING: i32 = 997;

/// Передать `count` байт файла начиная с `offset` в сокет.
pub fn transmit_file(
    socket: &impl AsRawSocket,
    file: &mut (impl AsRawHandle + Seek),
    offset: u64,
    count: u32,
) -> io::Result<u32> {
    file.seek(SeekFrom::Start(offset))?;
    let event = unsafe {
        windows_sys::Win32::System::Threading::CreateEventW(
            std::ptr::null(),
            1,
            0,
            std::ptr::null(),
        )
    };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut overlapped = windows_sys::Win32::System::IO::OVERLAPPED {
        Internal: 0,
        InternalHigh: 0,
        Anonymous: windows_sys::Win32::System::IO::OVERLAPPED_0 {
            Anonymous: windows_sys::Win32::System::IO::OVERLAPPED_0_0 {
                Offset: 0,
                OffsetHigh: 0,
            },
        },
        hEvent: event,
    };
    let started = unsafe {
        windows_sys::Win32::Networking::WinSock::TransmitFile(
            socket.as_raw_socket() as usize,
            file.as_raw_handle(),
            count,
            0,
            &mut overlapped,
            std::ptr::null_mut(),
            0,
        )
    };
    let result = if started != 0 {
        Ok(count)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(WSA_IO_PENDING) {
            Err(err)
        } else {
            let wait = unsafe {
                windows_sys::Win32::System::Threading::WaitForSingleObject(event, 30_000)
            };
            if wait != 0 {
                unsafe {
                    windows_sys::Win32::System::IO::CancelIoEx(
                        socket.as_raw_socket() as _,
                        &overlapped,
                    );
                    let mut transferred = 0u32;
                    windows_sys::Win32::System::IO::GetOverlappedResult(
                        socket.as_raw_socket() as _,
                        &overlapped,
                        &mut transferred,
                        1,
                    );
                }
                Err(io::Error::new(io::ErrorKind::TimedOut, "TransmitFile"))
            } else {
                let mut transferred = 0u32;
                let ok = unsafe {
                    windows_sys::Win32::System::IO::GetOverlappedResult(
                        socket.as_raw_socket() as _,
                        &overlapped,
                        &mut transferred,
                        0,
                    )
                };
                if ok == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(if transferred == 0 { count } else { transferred })
                }
            }
        }
    };
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(event);
    }
    result
}

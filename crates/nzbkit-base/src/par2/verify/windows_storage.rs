//! Wide AVX2 verification reads stripes from eight slices at once. Only enable
//! that access pattern when the opened member is on a local disk reporting no
//! seek penalty. A missing capability leaves ordinary slice reads in place.

use std::fs::File;
use std::mem::size_of_val;
use std::os::windows::io::AsRawHandle;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_FS_SECTOR_SIZE_INFORMATION, FileFsDeviceInformation, FileFsSectorSizeInformation,
    NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{
    FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE, SSINFO_FLAGS_NO_SEEK_PENALTY,
};
use windows_sys::Win32::Storage::FileSystem::FILE_DEVICE_DISK;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Ioctl::FILE_DEVICE_DISK_FILE_SYSTEM;

fn local_no_seek(
    device: &FILE_FS_DEVICE_INFORMATION,
    sector_flags: impl FnOnce() -> Option<u32>,
) -> bool {
    matches!(
        device.DeviceType,
        FILE_DEVICE_DISK | FILE_DEVICE_DISK_FILE_SYSTEM
    ) && device.Characteristics & FILE_REMOTE_DEVICE == 0
        && sector_flags().is_some_and(|flags| flags & SSINFO_FLAGS_NO_SEEK_PENALTY != 0)
}

pub(super) fn supports_interleaved_reads(source: &File) -> bool {
    let mut io = IO_STATUS_BLOCK::default();
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    // SAFETY: every verifier entry point opens its source with synchronous
    // File::open. These writable SDK records outlive each query and match its
    // class and size. Neither query moves the cursor or requires volume access.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            source.as_raw_handle(),
            &mut io,
            (&raw mut device).cast(),
            size_of_val(&device) as u32,
            FileFsDeviceInformation,
        )
    };
    if status != 0 || io.Information != size_of_val(&device) {
        return false;
    }
    local_no_seek(&device, || {
        let mut sector = FILE_FS_SECTOR_SIZE_INFORMATION::default();
        // SAFETY: same synchronous file, with the sector information record.
        let status = unsafe {
            NtQueryVolumeInformationFile(
                source.as_raw_handle(),
                &mut io,
                (&raw mut sector).cast(),
                size_of_val(&sector) as u32,
                FileFsSectorSizeInformation,
            )
        };
        (status == 0 && io.Information == size_of_val(&sector)).then_some(sector.Flags)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_reads_require_a_local_disk_reporting_no_seek_penalty() {
        let mut disk = FILE_FS_DEVICE_INFORMATION {
            DeviceType: FILE_DEVICE_DISK,
            Characteristics: 0,
        };
        assert!(local_no_seek(&disk, || Some(SSINFO_FLAGS_NO_SEEK_PENALTY)));
        assert!(!local_no_seek(&disk, || None));
        assert!(!local_no_seek(&disk, || Some(0)));
        disk.Characteristics = FILE_REMOTE_DEVICE;
        assert!(!local_no_seek(&disk, || panic!("remote volume queried")));
        disk.Characteristics = 0;
        disk.DeviceType = 0;
        assert!(!local_no_seek(&disk, || Some(SSINFO_FLAGS_NO_SEEK_PENALTY)));
    }
}

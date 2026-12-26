//! The tap-windows6 binding: the layer-2 TAP adapter of Windows.
//!
//! The `tap0901` driver — the NDIS 6 `tap-windows6` device of the
//! `OpenVPN` project — presents the kernel a real Ethernet adapter and
//! hands the daemon full Ethernet frames: one `ReadFile` returns one
//! frame the kernel sent, and one `WriteFile` injects one frame. The
//! daemon finds the adapter by the connection name the configuration
//! asks for, creates one when the driver is installed and no adapter
//! carries the name, and applies the configured MAC through the
//! `NetworkAddress` registry keyword the driver reads at
//! initialisation, which an adapter restart applies. IPv4 and IPv6
//! addresses and the interface MTU arrive over `netsh`, the same
//! route the Wintun fallback uses.
//!
//! The kernel runs the whole Ethernet stack on the adapter, so it
//! resolves the next hop itself: ARP and NDP requests reach the
//! daemon as frames, the engine answers them from the neighbour facts
//! the handshakes declared, and broadcast and multicast frames cross
//! as frames. See `docs/ARCHITECTURE.md` and `docs/CONFIGURATION.md`
//! for the driver the layer needs.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDevice, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiCreateDeviceInfoW, SetupDiDestroyDeviceInfoList, SetupDiOpenDevRegKey,
    SetupDiSetDeviceRegistryPropertyW, DICD_GENERATE_ID, DICS_FLAG_GLOBAL, DIF_REGISTERDEVICE,
    DIREG_DRV, HDEVINFO, SPDRP_HARDWAREID, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS,
    ERROR_OPERATION_ABORTED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_SYSTEM, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use mlan_core::frame::VnetHeader;
use mlan_core::{frame, IpNet, Mac};

use super::capacity;
use super::{FrameBatch, InterfaceIo, NeighborCommand};

/// The class key the adapter instances of the network class live
/// under: `ADAPTER_KEY` of `src/tap-windows.h` (tap-windows6).
const ADAPTER_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// The key the connection names of the network class live under:
/// `NETWORK_CONNECTIONS_KEY` of `src/tap-windows.h`.
const CONNECTION_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// The component ids an adapter instance of the driver carries.
const COMPONENT_IDS: [&str; 2] = ["tap0901", "root\\tap0901"];

/// The hardware id the created adapter declares, `root\tap0901`:
/// `tap_create_adapter` of `OpenVPN`'s tapctl installs the best driver
/// from the store for exactly this id.
const HARDWARE_ID: &str = "root\\tap0901";

/// The network device class GUID.
const GUID_DEVCLASS_NET: windows_sys::core::GUID =
    windows_sys::core::GUID::from_u128(0x4D36E972_E325_11CE_BFC1_08002BE10318);

/// `FILE_DEVICE_UNKNOWN` and `METHOD_BUFFERED` of `devioctl.h`, the
/// range the driver's ioctls live in: `TAP_WIN_CONTROL_CODE` of
/// `src/tap-windows.h`.
const FILE_DEVICE_UNKNOWN: u32 = 0x22;
const METHOD_BUFFERED: u32 = 0;

/// The code the driver places its requests in, following
/// `TAP_WIN_CONTROL_CODE` of `src/tap-windows.h`.
const fn control_code(request: u32, method: u32) -> u32 {
    (FILE_DEVICE_UNKNOWN << 16) | (method << 14) | (request << 2)
}

/// `TAP_WIN_IOCTL_GET_VERSION`: the major, minor, and debug version of
/// the driver, three `ULONG`s.
const GET_VERSION: u32 = control_code(2, METHOD_BUFFERED);

/// `TAP_WIN_IOCTL_GET_MAC`: the adapter's current MAC, six bytes.
const GET_MAC: u32 = control_code(1, METHOD_BUFFERED);

/// `TAP_WIN_IOCTL_GET_MTU`: the driver's frame budget, an `ULONG`.
const GET_MTU: u32 = control_code(3, METHOD_BUFFERED);

/// `TAP_WIN_IOCTL_SET_MEDIA_STATUS`: one `ULONG`, one for connected
/// and zero for disconnected — the link state the kernel sees.
const SET_MEDIA_STATUS: u32 = control_code(6, METHOD_BUFFERED);

/// The driver family the layer relies on: `OpenVPN` requires 9.9 too,
/// and an older driver carries a different frame contract.
const DRIVER_MIN: (u32, u32) = (9, 9);

/// How long the daemon waits for the driver key of a freshly created
/// adapter to name its instance, and how long a reopened adapter takes
/// to return its handle. The Plug and Play completion is asynchronous
/// behind both.
const PNP_WAIT: Duration = Duration::from_secs(10);
const PNP_STEP: Duration = Duration::from_millis(250);

/// The frame budget of one read and one write: the driver clamps the
/// registry MTU at 65536, and the Ethernet header rides on top.
const FRAME_BUFFER: usize = 14 + 65536 + 64;

/// The marker the dispatcher distinguishes: the driver is not
/// installed, so no adapter exists and none can be created.
#[derive(Debug)]
pub struct DriverMissing;

impl std::fmt::Display for DriverMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the tap-windows6 driver is not installed")
    }
}

impl std::error::Error for DriverMissing {}

/// One adapter of the driver: the instance GUID of its device node,
/// and the class subkey its driver parameters live under.
#[derive(Debug)]
struct TapAdapter {
    /// The `NetCfgInstanceId` GUID of the adapter.
    guid: String,
    /// The subkey of `ADAPTER_KEY` the adapter's instance occupies.
    class_subkey: String,
    /// The connection name the operator and `netsh` see.
    name: String,
}

/// Open the TAP adapter the configuration names, and run the
/// interface plumbing. Every call is synchronous.
pub fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    if let Some(found) = find_adapter(name)? {
        debug!(guid = %found.guid, "the daemon found the TAP adapter");
        return start(&found, mac, mtu, addresses);
    }
    // The driver may still be installed with no adapter present: the
    // daemon creates one and names it after the interface.
    let created = create_adapter(name)?;
    debug!(guid = %created.guid, "the daemon created the TAP adapter");
    start(&created, mac, mtu, addresses)
}

/// Bring one adapter up: the handle, the MAC, the addresses, and the
/// channel plumbing.
fn start(
    adapter: &TapAdapter,
    mac: Option<Mac>,
    mtu: u16,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    let mut device = TapDevice::open(&adapter.guid)?;
    let (major, minor, _) = device.version()?;
    if (major, minor) < DRIVER_MIN {
        bail!("the driver reports {major}.{minor}; the layer needs 9.9 or newer");
    }

    // The MAC the daemon declares follows the adapter: the configured
    // one, when the driver accepts it, or the adapter's own
    // otherwise. The registry keyword applies at initialisation, so a
    // change costs one adapter restart, and the daemon verifies it
    // took.
    let mut declared = device.mac()?;
    if let Some(wanted) = mac {
        if wanted != declared {
            apply_mac(adapter, &mut device, wanted)?;
            declared = device.mac()?;
            if declared != wanted {
                bail!(
                    "the adapter kept {} instead of the configured MAC",
                    frame::format_mac(&declared)
                );
            }
        }
    }

    // The driver's frame budget caps what the interface may carry; the
    // frames beyond it would die inside the driver, so the interface
    // MTU stays under it. A configuration that asks for more carries
    // the giant mode, which needs the Linux offload path anyway.
    let driver_mtu = device.mtu()?;
    let interface_mtu = if u32::from(mtu) + 14 > driver_mtu {
        let cap = u16::try_from(driver_mtu.saturating_sub(14)).expect("the driver MTU fits a u16");
        warn!(
            requested = mtu,
            cap, "clamping the interface MTU to the driver's frame budget"
        );
        cap
    } else {
        mtu
    };

    device.set_media_connected(true)?;
    assign_addresses(&adapter.name, addresses)?;
    set_interface_mtu(&adapter.name, interface_mtu)?;

    let io = spawn_tap_tasks(device, adapter.name.clone(), declared)?;
    debug!(
        name = %io.name,
        mac = frame::format_mac(&io.mac),
        mtu = interface_mtu,
        "overlay interface up"
    );
    Ok(io)
}

/// Find the TAP adapter whose connection name the configuration asks
/// for. The class key names every adapter instance of the machine;
/// the ones whose component id is the driver's are candidates, and the
/// connection name decides.
fn find_adapter(name: &str) -> anyhow::Result<Option<TapAdapter>> {
    for guid in tap_instance_guids()? {
        let Some(subkey) = find_class_subkey(&guid)? else {
            continue;
        };
        let Some(connection) = connection_name(&guid)? else {
            continue;
        };
        if connection.eq_ignore_ascii_case(name) {
            return Ok(Some(TapAdapter {
                guid,
                class_subkey: subkey,
                name: connection,
            }));
        }
    }
    Ok(None)
}

/// The `NetCfgInstanceId` GUIDs of the adapter instances of the
/// driver: the subkeys of the class key whose component id matches.
fn tap_instance_guids() -> anyhow::Result<Vec<String>> {
    let class =
        RegKey::open(ADAPTER_KEY)?.ok_or_else(|| anyhow!("the network class key is missing"))?;
    let mut guids = Vec::new();
    for subkey in class.subkeys()? {
        let Some(instance) = RegKey::open_subkey(&class, &subkey)? else {
            continue;
        };
        let Some(component) = instance.string("ComponentId")? else {
            continue;
        };
        if !COMPONENT_IDS.contains(&component.as_str()) {
            continue;
        }
        let Some(guid) = instance.string("NetCfgInstanceId")? else {
            continue;
        };
        guids.push(guid);
    }
    Ok(guids)
}

/// The subkey of the class key one instance GUID occupies.
fn find_class_subkey(guid: &str) -> anyhow::Result<Option<String>> {
    let class =
        RegKey::open(ADAPTER_KEY)?.ok_or_else(|| anyhow!("the network class key is missing"))?;
    for subkey in class.subkeys()? {
        let Some(instance) = RegKey::open_subkey(&class, &subkey)? else {
            continue;
        };
        if instance.string("NetCfgInstanceId")?.as_deref() == Some(guid) {
            return Ok(Some(subkey));
        }
    }
    Ok(None)
}

/// The connection name of one instance GUID.
fn connection_name(guid: &str) -> anyhow::Result<Option<String>> {
    let Some(connection) = RegKey::open(&format!("{CONNECTION_KEY}\\{guid}\\Connection"))? else {
        return Ok(None);
    };
    connection.string("Name")
}

/// Create a TAP adapter and name it after the interface.
///
/// The creation follows `tap_create_adapter` of `OpenVPN`'s tapctl: a
/// device info element of the network class, the `root\tap0901`
/// hardware id, the class installer's registration, and
/// `DiInstallDevice`, which installs the best matching driver the
/// store holds. The Plug and Play completion lands the instance GUID
/// in the driver key asynchronously, so the daemon polls for it; a
/// machine without the driver fails at the install, and the error
/// carries the [`DriverMissing`] marker.
fn create_adapter(name: &str) -> anyhow::Result<TapAdapter> {
    let list = unsafe { SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, std::ptr::null_mut()) };
    if list == INVALID_DEVINFO {
        return Err(last_error("SetupDiCreateDeviceInfoList"));
    }

    let mut element: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
    element.cbSize = u32::try_from(std::mem::size_of::<SP_DEVINFO_DATA>())
        .expect("the SP_DEVINFO_DATA size fits a u32");
    let created = unsafe {
        SetupDiCreateDeviceInfoW(
            list,
            wide(name).as_ptr(),
            &GUID_DEVCLASS_NET,
            std::ptr::null(),
            std::ptr::null_mut(),
            DICD_GENERATE_ID,
            std::ptr::from_mut(&mut element),
        )
    };
    if created == 0 {
        let error = last_error("SetupDiCreateDeviceInfoW");
        destroy_list(list);
        return Err(error);
    }

    // The hardware id travels as a `REG_MULTI_SZ`: the id and the
    // list's own terminating NUL.
    let hardware: Vec<u16> = HARDWARE_ID.encode_utf16().chain([0, 0]).collect();
    let set = unsafe {
        SetupDiSetDeviceRegistryPropertyW(
            list,
            std::ptr::from_mut(&mut element),
            SPDRP_HARDWAREID,
            hardware.as_ptr().cast(),
            u32::try_from(hardware.len() * 2).expect("the size fits a u32"),
        )
    };
    if set == 0 {
        let error = last_error("SetupDiSetDeviceRegistryPropertyW");
        destroy_list(list);
        return Err(error);
    }

    let registered = unsafe {
        SetupDiCallClassInstaller(DIF_REGISTERDEVICE, list, std::ptr::from_ref(&element))
    };
    if registered == 0 {
        let error = last_error("SetupDiCallClassInstaller");
        destroy_list(list);
        return Err(error);
    }

    let installed = unsafe {
        DiInstallDevice(
            std::ptr::null_mut(),
            list,
            std::ptr::from_ref(&element),
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
        )
    };
    if installed == 0 {
        // A machine without the driver in its store reaches exactly
        // here: the install finds no driver to bind.
        let error = last_error("DiInstallDevice");
        destroy_list(list);
        return Err(anyhow::Error::new(DriverMissing).context(format!("{error:#}")));
    }

    // The instance GUID lands asynchronously; poll the driver key of
    // the element for it.
    let mut guid = None;
    let deadline = std::time::Instant::now() + PNP_WAIT;
    while guid.is_none() && std::time::Instant::now() < deadline {
        let key = unsafe {
            SetupDiOpenDevRegKey(
                list,
                std::ptr::from_ref(&element),
                DICS_FLAG_GLOBAL,
                0,
                DIREG_DRV,
                KEY_QUERY_VALUE,
            )
        };
        if !key.is_null() && key != INVALID_HANDLE_VALUE {
            let driver_key = RegKey { handle: key };
            guid = driver_key.string("NetCfgInstanceId")?;
        }
        if guid.is_none() {
            std::thread::sleep(PNP_STEP);
        }
    }
    destroy_list(list);
    let Some(guid) = guid else {
        bail!("the created adapter named no instance GUID within its wait");
    };

    // The connection carries the name the Plug and Play gave it; the
    // daemon renames it to the interface name the configuration asked
    // for, so the next start finds it by that name.
    let mut connection = None;
    let deadline = std::time::Instant::now() + PNP_WAIT;
    while connection.is_none() && std::time::Instant::now() < deadline {
        connection = connection_name(&guid)?;
        if connection.is_none() {
            std::thread::sleep(PNP_STEP);
        }
    }
    let Some(connection) = connection else {
        bail!("the created adapter named no connection within its wait");
    };
    rename_connection(&connection, name)?;
    let class_subkey = find_class_subkey(&guid)?
        .ok_or_else(|| anyhow!("the created adapter named no class subkey"))?;

    Ok(TapAdapter {
        guid,
        class_subkey,
        name: name.to_string(),
    })
}

/// Release a device info list, whatever preceded it.
fn destroy_list(list: HDEVINFO) {
    unsafe { SetupDiDestroyDeviceInfoList(list) };
}

/// An HDEVINFO the setup calls refuse with: the failure value of the
/// handle type.
const INVALID_DEVINFO: HDEVINFO = -1;

/// Rename a connection over `netsh`: the interface command takes the
/// current name and the new one.
fn rename_connection(current: &str, wanted: &str) -> anyhow::Result<()> {
    netsh(&[
        "interface",
        "set",
        "interface",
        &format!("\"{current}\""),
        &format!("newname=\"{wanted}\""),
    ])
}

/// Apply the configured MAC to the adapter: the `NetworkAddress`
/// registry keyword the driver reads at initialisation, followed by
/// one adapter restart, so the device handle re-opens after the
/// restart settles. The driver accepts a locally administered unicast
/// address only.
fn apply_mac(adapter: &TapAdapter, device: &mut TapDevice, wanted: Mac) -> anyhow::Result<()> {
    if wanted[0] & 0x02 == 0 || wanted[0] & 0x01 != 0 {
        bail!(
            "the driver accepts a locally administered unicast MAC only: {}",
            frame::format_mac(&wanted)
        );
    }
    // The keyword applies at initialisation, so the restart is part
    // of the change: the handle closes, the keyword is written, and
    // the adapter cycles.
    *device = TapDevice::closed();
    let class =
        RegKey::open(ADAPTER_KEY)?.ok_or_else(|| anyhow!("the network class key is missing"))?;
    let Some(instance) = RegKey::open_writable_subkey(&class, &adapter.class_subkey)? else {
        bail!("the adapter's class subkey disappeared");
    };
    let value: Vec<u16> = wanted
        .iter()
        .flat_map(|byte| {
            let hex = format!("{byte:02x}");
            hex.encode_utf16().collect::<Vec<u16>>()
        })
        .collect();
    let written = unsafe {
        RegSetValueW(
            instance.handle,
            wide("NetworkAddress").as_ptr(),
            REG_SZ,
            value.as_ptr(),
            u32::try_from((value.len() + 1) * 2).expect("the size fits a u32"),
        )
    };
    if written != 0 {
        return Err(last_error("RegSetValueW"));
    }
    netsh(&[
        "interface",
        "set",
        "interface",
        &format!("\"{}\"", adapter.name),
        "admin=disable",
    ])?;
    netsh(&[
        "interface",
        "set",
        "interface",
        &format!("\"{}\"", adapter.name),
        "admin=enable",
    ])?;
    let deadline = std::time::Instant::now() + PNP_WAIT;
    loop {
        match TapDevice::open(&adapter.guid) {
            Ok(reopened) => {
                *device = reopened;
                return Ok(());
            }
            Err(error) if std::time::Instant::now() < deadline => {
                debug!(%error, "the adapter handle is not back yet");
                std::thread::sleep(PNP_STEP);
            }
            Err(error) => return Err(error),
        }
    }
}

/// The opened device of the adapter: an exclusive handle that carries
/// one Ethernet frame per read and one per write, plus the driver's
/// ioctls.
#[derive(Debug)]
struct TapDevice {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl TapDevice {
    /// The closed placeholder a restart swaps in.
    fn closed() -> TapDevice {
        TapDevice {
            handle: std::ptr::null_mut(),
        }
    }

    /// Open the adapter's device, `\\.\Global\{GUID}.tap`.
    fn open(guid: &str) -> anyhow::Result<TapDevice> {
        let path = device_path(guid);
        let handle = unsafe {
            CreateFileW(
                wide(&path).as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_SYSTEM,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error(&format!("opening {path}")));
        }
        Ok(TapDevice { handle })
    }

    /// Run one driver ioctl, with the buffers of the request.
    fn ioctl(&self, code: u32, input: Option<&[u8]>, output: &mut [u8]) -> anyhow::Result<usize> {
        let mut returned = 0u32;
        let input_len = input.map_or(0, <[u8]>::len);
        let input_ptr = input.map_or(std::ptr::null(), <[u8]>::as_ptr).cast();
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                input_ptr,
                u32::try_from(input_len).expect("the input fits a u32"),
                output.as_mut_ptr().cast(),
                u32::try_from(output.len()).expect("the output fits a u32"),
                std::ptr::from_mut(&mut returned),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("the adapter ioctl"));
        }
        Ok(returned as usize)
    }

    /// The driver's version: the major and minor the layer relies on,
    /// with the debug flag behind them.
    fn version(&self) -> anyhow::Result<(u32, u32, u32)> {
        let mut buffer = [0u8; 12];
        if self.ioctl(GET_VERSION, None, &mut buffer)? < buffer.len() {
            bail!("the driver returned a short version");
        }
        Ok((
            u32::from_ne_bytes(buffer[0..4].try_into().expect("four bytes")),
            u32::from_ne_bytes(buffer[4..8].try_into().expect("four bytes")),
            u32::from_ne_bytes(buffer[8..12].try_into().expect("four bytes")),
        ))
    }

    /// The adapter's current MAC.
    fn mac(&self) -> anyhow::Result<Mac> {
        let mut mac = [0u8; 6];
        if self.ioctl(GET_MAC, None, &mut mac)? < mac.len() {
            bail!("the driver returned a short MAC");
        }
        Ok(mac)
    }

    /// The driver's frame budget, the registry MTU it loaded at
    /// initialisation.
    fn mtu(&self) -> anyhow::Result<u32> {
        let mut buffer = [0u8; 4];
        if self.ioctl(GET_MTU, None, &mut buffer)? < buffer.len() {
            bail!("the driver returned a short MTU");
        }
        Ok(u32::from_ne_bytes(buffer))
    }

    /// Set the link state the kernel sees: connected or not.
    fn set_media_connected(&self, connected: bool) -> anyhow::Result<()> {
        let state = u32::from(connected);
        self.ioctl(SET_MEDIA_STATUS, Some(&state.to_ne_bytes()), &mut [])
            .map(|_| ())
    }
}

// SAFETY: the device handle is an opaque kernel object the driver
// serialises; the layer hands it to the reader thread, the writer
// thread, and the drop path, which never overlap in their use of it.
unsafe impl Send for TapDevice {}
unsafe impl Sync for TapDevice {}

impl Drop for TapDevice {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        // Disconnect the media, so the kernel sees the link go down,
        // then close the exclusive handle. The shutdown races
        // nothing: the last owner of the adapter drops this.
        let state = 0u32;
        let _ = self.ioctl(SET_MEDIA_STATUS, Some(&state.to_ne_bytes()), &mut []);
        unsafe { CloseHandle(self.handle) };
    }
}

/// The device path of one adapter instance.
fn device_path(guid: &str) -> String {
    format!(r"\\.\Global\{guid}.tap")
}

/// Wire the adapter device into the daemon's channel plumbing.
fn spawn_tap_tasks(device: TapDevice, name: String, mac: Mac) -> anyhow::Result<InterfaceIo> {
    let device = Arc::new(device);
    let (frames_tx, frames) = mpsc::channel::<FrameBatch>(capacity::FRAMES);
    let (writer, mut writer_rx) = mpsc::channel::<FrameBatch>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    // The adapter's MAC is one the driver itself generated or the
    // daemon set through the registry keyword, so no sender ever
    // reports a change.
    let (_mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    // A dedicated reader thread blocks in the driver: one ReadFile
    // waits for the next frame the kernel sends, and the channel hands
    // it to the engine.
    let reader_device = Arc::clone(&device);
    std::thread::Builder::new()
        .name("mlan-tap-read".into())
        .spawn(move || {
            let mut buffer = vec![0u8; FRAME_BUFFER];
            loop {
                let mut read = 0u32;
                let ok = unsafe {
                    ReadFile(
                        reader_device.handle,
                        buffer.as_mut_ptr(),
                        u32::try_from(buffer.len()).expect("the buffer fits a u32"),
                        std::ptr::from_mut(&mut read),
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    let error = unsafe { GetLastError() };
                    if error == ERROR_OPERATION_ABORTED {
                        return;
                    }
                    warn!(error, "the TAP read failed");
                    return;
                }
                if read == 0 {
                    return;
                }
                let frame = buffer[..read as usize].to_vec();
                if frames_tx
                    .blocking_send(vec![(frame, VnetHeader::ZERO)])
                    .is_err()
                {
                    return;
                }
            }
        })
        .context("spawning the TAP reader thread")?;

    // A dedicated writer thread takes the frames the engine queued
    // and injects each with one WriteFile.
    let writer_device = Arc::clone(&device);
    std::thread::Builder::new()
        .name("mlan-tap-write".into())
        .spawn(move || {
            while let Some(batch) = writer_rx.blocking_recv() {
                for (frame, _) in batch {
                    let mut written = 0u32;
                    let ok = unsafe {
                        WriteFile(
                            writer_device.handle,
                            frame.as_ptr().cast(),
                            u32::try_from(frame.len()).expect("the frame fits a u32"),
                            std::ptr::from_mut(&mut written),
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        let error = unsafe { GetLastError() };
                        warn!(error, "the TAP write failed");
                        return;
                    }
                }
            }
        })
        .context("spawning the TAP writer thread")?;

    tokio::spawn(async move {
        // The kernel resolves the next hop itself over the adapter: it
        // asks, the engine's ARP and NDP answers reply, and the kernel
        // cache keeps what the answers left. The commands close the
        // channel without touching the kernel; a permanent entry the
        // daemon could install without a subprocess stays on the
        // roadmap.
        while let Some(command) = neighbors_rx.recv().await {
            trace!(
                ?command,
                "the kernel cache needs no entry; the answers hold it"
            );
        }
    });

    Ok(InterfaceIo {
        name,
        mac,
        frames,
        frame_pool: None,
        writer,
        neighbors,
        mac_changes,
    })
}

/// Assign the overlay addresses over `netsh`: IPv4 with its netmask,
/// IPv6 as an additional address of the interface.
fn assign_addresses(name: &str, addresses: &[IpNet]) -> anyhow::Result<()> {
    for net in addresses {
        match net.addr {
            IpAddr::V4(address) => {
                let mask = Ipv4Addr::from(mask_of(net.prefix));
                netsh(&[
                    "interface",
                    "ipv4",
                    "set",
                    "address",
                    &format!("\"{name}\""),
                    "source=static",
                    &format!("address={address}"),
                    &format!("mask={mask}"),
                ])?;
            }
            IpAddr::V6(address) => {
                netsh(&[
                    "interface",
                    "ipv6",
                    "add",
                    "address",
                    &format!("\"{name}\""),
                    &address.to_string(),
                ])?;
            }
        }
    }
    Ok(())
}

/// Set the interface MTU of both families over `netsh`, so the kernel
/// frames the overlay MTU rather than the adapter's own.
fn set_interface_mtu(name: &str, mtu: u16) -> anyhow::Result<()> {
    if mtu == 0 {
        return Ok(());
    }
    for family in ["ipv4", "ipv6"] {
        netsh(&[
            "interface",
            family,
            "set",
            "subinterface",
            &format!("\"{name}\""),
            &format!("mtu={mtu}"),
            "store=persistent",
        ])?;
    }
    Ok(())
}

/// Run `netsh` with the given arguments, and fail with its words.
fn netsh(arguments: &[&str]) -> anyhow::Result<()> {
    let output = std::process::Command::new("netsh")
        .args(arguments)
        .output()
        .context("running netsh; the daemon needs administrator rights")?;
    if !output.status.success() {
        bail!(
            "netsh {} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// The netmask of one prefix length, as a packed quad.
fn mask_of(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix))
    }
}

/// One error of the last Windows call, with the call named.
fn last_error(call: &str) -> anyhow::Error {
    let code = unsafe { GetLastError() };
    anyhow!("{call} failed with error {code}")
}

/// The NUL-terminated UTF-16 form of a string.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One registry key under the local machine, closed when it goes.
#[derive(Debug)]
struct RegKey {
    handle: HKEY,
}

/// The read access the enumeration needs: `KEY_QUERY_VALUE` reads a
/// value and `KEY_ENUMERATE_SUB_KEYS` walks the subkeys, so both
/// belong to the opens. The class keys of the network stack are
/// world-readable, so a process without administrator rights walks
/// them clean; only the write path of the MAC keyword needs more.
const KEY_WALK: u32 = KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS;

impl RegKey {
    /// Open one registry key under the local machine for reading:
    /// `None` when the key does not exist.
    fn open(path: &str) -> anyhow::Result<Option<RegKey>> {
        RegKey::open_with_access(path, KEY_WALK)
    }

    /// Open one subkey of an open key for reading: `None` when the
    /// subkey does not exist.
    fn open_subkey(parent: &RegKey, subkey: &str) -> anyhow::Result<Option<RegKey>> {
        RegKey::open_subkey_with_access(parent, subkey, KEY_WALK)
    }

    /// Open one subkey of an open key for the MAC keyword's write:
    /// `None` when the subkey does not exist. The access covers both
    /// the read that finds the subkey and the write that lands the
    /// keyword, and it needs the administrator rights the change
    /// needs anyway.
    fn open_writable_subkey(parent: &RegKey, subkey: &str) -> anyhow::Result<Option<RegKey>> {
        RegKey::open_subkey_with_access(parent, subkey, KEY_WALK | KEY_SET_VALUE)
    }

    /// Open one registry key with the given access: `None` when the
    /// key does not exist.
    fn open_with_access(path: &str, access: u32) -> anyhow::Result<Option<RegKey>> {
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                0,
                access,
                std::ptr::from_mut(&mut handle),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(anyhow!("the registry key {path} failed to open: {status}"));
        }
        Ok(Some(RegKey { handle }))
    }

    /// Open one subkey of an open key with the given access: `None`
    /// when the subkey does not exist or denies the access — a class
    /// key holds subkeys an enumeration cannot read, such as the
    /// `Properties` key of the network class, and the walk skips
    /// them. The adapter instances carry read access for the
    /// enumeration.
    fn open_subkey_with_access(
        parent: &RegKey,
        subkey: &str,
        access: u32,
    ) -> anyhow::Result<Option<RegKey>> {
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                parent.handle,
                wide(subkey).as_ptr(),
                0,
                access,
                std::ptr::from_mut(&mut handle),
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_ACCESS_DENIED {
            return Ok(None);
        }
        if status != 0 {
            return Err(anyhow!(
                "the registry subkey {subkey} failed to open: {status}"
            ));
        }
        Ok(Some(RegKey { handle }))
    }

    /// The names of the subkeys of an open key.
    fn subkeys(&self) -> anyhow::Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut length = u32::try_from(name.len()).expect("the buffer fits a u32");
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    index,
                    name.as_mut_ptr(),
                    std::ptr::from_mut(&mut length),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != 0 {
                return Err(anyhow!("the registry enumeration failed: {status}"));
            }
            names.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        Ok(names)
    }

    /// Read one `REG_SZ` value of an open key: `None` when the value
    /// does not exist or carries another type.
    fn string(&self, value: &str) -> anyhow::Result<Option<String>> {
        let mut kind = 0u32;
        let mut size = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide(value).as_ptr(),
                std::ptr::null(),
                std::ptr::from_mut(&mut kind),
                std::ptr::null_mut(),
                std::ptr::from_mut(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(anyhow!(
                "reading the registry value {value} failed: {status}"
            ));
        }
        if kind != REG_SZ || size == 0 {
            return Ok(None);
        }
        let mut buffer = vec![
            0u16;
            usize::try_from(size)
                .expect("the size fits a usize")
                .div_ceil(2)
        ];
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide(value).as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                std::ptr::from_mut(&mut size),
            )
        };
        if status != 0 {
            return Err(anyhow!(
                "reading the registry value {value} failed: {status}"
            ));
        }
        let end = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        Ok(Some(String::from_utf16_lossy(&buffer[..end])))
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { RegCloseKey(self.handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ioctl codes the driver's header defines, computed the way
    /// `TAP_WIN_CONTROL_CODE` computes them: the version reads
    /// `0x00220008`, the MAC `0x00220004`, the MTU `0x0022000C`, and
    /// the media status `0x00220018`.
    #[test]
    fn the_ioctl_codes_match_the_driver_header() {
        assert_eq!(GET_VERSION, 0x0022_0008);
        assert_eq!(GET_MAC, 0x0022_0004);
        assert_eq!(GET_MTU, 0x0022_000C);
        assert_eq!(SET_MEDIA_STATUS, 0x0022_0018);
    }

    /// The device path the driver's symbol link names.
    #[test]
    fn the_device_path_names_the_instance() {
        assert_eq!(
            device_path("{5A0E9C7A-94A4-4F04-A2B6-3C1C6C0B2315}"),
            r"\\.\Global\{5A0E9C7A-94A4-4F04-A2B6-3C1C6C0B2315}.tap"
        );
    }

    /// A machine without the driver reports no error and no adapter
    /// under the configuration's name: the class keys of the network
    /// stack are world-readable, so the walk reads clean without
    /// administrator rights, and no component id of the machine's
    /// adapters names the driver.
    #[test]
    fn a_machine_without_the_driver_finds_no_adapter() {
        let found = find_adapter("mlan0").expect("the registry walk stays clean");
        assert!(found.is_none());
    }

    /// The netmask of a prefix length, packed: 24 bits hold
    /// 255.255.255.0, zero holds nothing, and 32 holds everything.
    #[test]
    fn the_netmask_follows_the_prefix() {
        assert_eq!(mask_of(24), 0xFFFF_FF00);
        assert_eq!(mask_of(0), 0);
        assert_eq!(mask_of(32), 0xFFFF_FFFF);
    }
}

#![no_std]
#![allow(missing_docs)]

extern crate alloc;

pub mod config;
pub mod memory;
pub mod xstate;

use core::ffi::c_void;
use core::ptr;

use backend_aarch64::HostFeatures;

const CURRENT_PROCESS: *mut c_void = usize::MAX as *mut c_void;
const PROCESS_INFO_CLASS_ARM64_HOST_FEATURES: u32 = 2001;
const ARM64_HOST_FEATURES_VERSION: u32 = 1;
const ARM64_HOST_FEATURES_SIZE: u32 = 64;

const ACCEL_FLAG_HARDWARE_TSO_ACTIVE: u64 = 1 << 0;
const ACCEL_FLAG_APPLE_APFLG_ACTIVE: u64 = 1 << 1;
const ACCEL_FLAG_APPLE_AFPCR_ACTIVE: u64 = 1 << 2;
const ACCEL_FLAG_RPRES_AVAILABLE: u64 = 1 << 4;
const ACCEL_FLAG_CSSC_AVAILABLE: u64 = 1 << 5;
const ACCEL_FLAG_ECV_AVAILABLE: u64 = 1 << 6;
const ACCEL_FLAG_LSE2_AVAILABLE: u64 = 1 << 7;

const KEY_READ: u32 = 0x0002_0019;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const KEY_VALUE_PARTIAL_INFORMATION: u32 = 2;
const REG_QWORD: u32 = 11;
const PROCESSOR_KEY: &[u8] =
    b"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0";

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct El1Arm64HostFeatures {
    pub version: u32,
    pub size: u32,
    pub id_aa64isar0_el1: u64,
    pub id_aa64isar1_el1: u64,
    pub id_aa64pfr0_el1: u64,
    pub id_aa64pfr1_el1: u64,
    pub id_aa64mmfr1_el1: u64,
    pub id_aa64mmfr2_el1: u64,
    pub accel_flags: u64,
}

const _: () = assert!(core::mem::size_of::<El1Arm64HostFeatures>() == 64);

/// Queries the 64-byte EL1 ARM64 host feature record via
/// `NtQueryInformationProcess(CurrentProcess, 2001, ...)`.
/// Returns `None` on stock Windows or Wine where class 2001 is unsupported.
#[must_use]
pub fn query_el1_host_features() -> Option<El1Arm64HostFeatures> {
    let mut info = El1Arm64HostFeatures::default();
    let mut returned = 0_u32;
    let status = unsafe {
        NtQueryInformationProcess(
            CURRENT_PROCESS,
            PROCESS_INFO_CLASS_ARM64_HOST_FEATURES,
            ptr::from_mut(&mut info).cast(),
            core::mem::size_of::<El1Arm64HostFeatures>() as u32,
            &mut returned,
        )
    };
    if status < 0
        || info.version != ARM64_HOST_FEATURES_VERSION
        || info.size < ARM64_HOST_FEATURES_SIZE
    {
        return None;
    }
    Some(info)
}

/// Decodes the EL1 ID register snapshot and acceleration flags into
/// `HostFeatures`.
#[must_use]
pub const fn decode_el1_host_features(info: &El1Arm64HostFeatures) -> HostFeatures {
    let mut bits = 0_u64;
    if field(info.id_aa64isar0_el1, 1) >= 1 {
        bits |= HostFeatures::AES.bits() | HostFeatures::AES256.bits();
    }
    if field(info.id_aa64isar0_el1, 1) >= 2 {
        bits |= HostFeatures::PCLMULQDQ.bits();
    }
    if field(info.id_aa64isar0_el1, 2) >= 1 && field(info.id_aa64isar0_el1, 3) >= 1 {
        bits |= HostFeatures::SHA.bits();
    }
    if field(info.id_aa64isar0_el1, 4) >= 1 {
        bits |= HostFeatures::CRC32.bits();
    }
    if field(info.id_aa64isar0_el1, 5) >= 2 {
        bits |= HostFeatures::LSE.bits();
    }
    if field(info.id_aa64isar0_el1, 13) >= 1 {
        bits |= HostFeatures::FLAGM.bits();
    }
    if field(info.id_aa64isar0_el1, 13) >= 2 {
        bits |= HostFeatures::FLAGM2.bits();
    }
    if field(info.id_aa64isar0_el1, 15) >= 1 {
        bits |= HostFeatures::NATIVE_RNG.bits();
    }
    if field(info.id_aa64pfr0_el1, 4) >= 1 {
        bits |= HostFeatures::FP16.bits();
    }
    if field(info.id_aa64pfr1_el1, 6) >= 1 {
        bits |= HostFeatures::SME.bits();
    }
    if field(info.id_aa64isar1_el1, 3) >= 1 {
        bits |= HostFeatures::JSCVT.bits();
    }
    if field(info.id_aa64isar1_el1, 4) >= 1 {
        bits |= HostFeatures::FCMA.bits();
    }
    if field(info.id_aa64isar1_el1, 5) >= 1 {
        bits |= HostFeatures::RCPC.bits();
    }
    if field(info.id_aa64isar1_el1, 5) >= 2 {
        bits |= HostFeatures::RCPC2.bits();
    }
    if field(info.id_aa64isar1_el1, 5) >= 3 {
        bits |= HostFeatures::RCPC3.bits();
    }
    if field(info.id_aa64isar1_el1, 8) >= 1 {
        bits |= HostFeatures::FRINTTS.bits();
    }
    if field(info.id_aa64mmfr1_el1, 11) >= 1 {
        bits |= HostFeatures::AFP.bits();
    }
    if field(info.id_aa64mmfr2_el1, 8) >= 1
        || (info.accel_flags & ACCEL_FLAG_LSE2_AVAILABLE) != 0
    {
        bits |= HostFeatures::LSE2.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_HARDWARE_TSO_ACTIVE) != 0 {
        bits |= HostFeatures::HARDWARE_TSO.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_APPLE_APFLG_ACTIVE) != 0 {
        bits |= HostFeatures::APPLE_APFLG.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_APPLE_AFPCR_ACTIVE) != 0 {
        bits |= HostFeatures::APPLE_AFPCR.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_RPRES_AVAILABLE) != 0 {
        bits |= HostFeatures::RPRES.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_CSSC_AVAILABLE) != 0 {
        bits |= HostFeatures::CSSC.bits();
    }
    if (info.accel_flags & ACCEL_FLAG_ECV_AVAILABLE) != 0 {
        bits |= HostFeatures::ECV.bits();
    }
    HostFeatures::from_bits_truncate(bits)
}

/// Returns true when the extended EL1 feature query ABI is active.
#[must_use]
pub fn has_el1_host_features() -> bool {
    query_el1_host_features().is_some()
}

/// Reads the AArch64 ISA capabilities published by the host EL1 ABI, Windows, or Wine.
#[must_use]
pub fn host_features() -> HostFeatures {
    if let Some(info) = query_el1_host_features() {
        return decode_el1_host_features(&info);
    }
    let Some(registers) = HostRegisters::read() else {
        return HostFeatures::empty();
    };
    let mut features = HostFeatures::empty();

    if field(registers.isar0, 1) >= 1 {
        features |= HostFeatures::AES;
    }
    if field(registers.isar0, 1) >= 2 {
        features |= HostFeatures::PCLMULQDQ;
    }
    if field(registers.isar0, 2) >= 1 && field(registers.isar0, 3) >= 1 {
        features |= HostFeatures::SHA;
    }
    if field(registers.isar0, 4) >= 1 {
        features |= HostFeatures::CRC32;
    }
    if field(registers.isar0, 5) >= 2 {
        features |= HostFeatures::LSE;
    }
    if field(registers.isar0, 13) >= 1 {
        features |= HostFeatures::FLAGM;
    }
    if field(registers.isar0, 13) >= 2 {
        features |= HostFeatures::FLAGM2;
    }
    if field(registers.isar0, 15) >= 1 {
        features |= HostFeatures::NATIVE_RNG;
    }
    if field(registers.pfr0, 4) >= 1 {
        features |= HostFeatures::FP16;
    }
    if field(registers.isar1, 3) >= 1 {
        features |= HostFeatures::JSCVT;
    }
    if field(registers.isar1, 4) >= 1 {
        features |= HostFeatures::FCMA;
    }
    if field(registers.isar1, 5) >= 1 {
        features |= HostFeatures::RCPC;
    }
    if field(registers.isar1, 5) >= 2 {
        features |= HostFeatures::RCPC2;
    }
    if field(registers.isar1, 5) >= 3 {
        features |= HostFeatures::RCPC3;
    }
    if field(registers.isar1, 8) >= 1 {
        features |= HostFeatures::FRINTTS;
    }
    if field(registers.mmfr0, 15) >= 2 {
        features |= HostFeatures::ECV;
    }
    if field(registers.mmfr2, 8) >= 1 {
        features |= HostFeatures::LSE2;
    }
    if field(registers.mmfr1, 11) >= 1 {
        features |= HostFeatures::AFP;
    }
    if field(registers.isar2, 0) >= 2 {
        features |= HostFeatures::WFXT;
    }
    if field(registers.isar2, 1) >= 1 {
        features |= HostFeatures::RPRES;
    }
    if field(registers.isar2, 13) >= 1 {
        features |= HostFeatures::CSSC;
    }
    if features.contains(HostFeatures::AES) {
        features |= HostFeatures::AES256;
    }
    features
}

struct HostRegisters {
    isar0: u64,
    pfr0: u64,
    isar1: u64,
    mmfr0: u64,
    mmfr1: u64,
    mmfr2: u64,
    isar2: u64,
}

impl HostRegisters {
    fn read() -> Option<Self> {
        let key = RegistryKey::open(PROCESSOR_KEY)?;
        Some(Self {
            isar0: key.qword(b"CP 4030"),
            pfr0: key.qword(b"CP 4020"),
            isar1: key.qword(b"CP 4031"),
            mmfr0: key.qword(b"CP 4038"),
            mmfr1: key.qword(b"CP 4039"),
            mmfr2: key.qword(b"CP 403A"),
            isar2: key.qword(b"CP 4032"),
        })
    }
}

struct RegistryKey(*mut c_void);

impl RegistryKey {
    fn open(path: &[u8]) -> Option<Self> {
        let (mut path, path_len) = wide(path)?;
        let name = UnicodeString::new(&mut path, path_len)?;
        let attributes = ObjectAttributes::new(&name);
        let mut key = ptr::null_mut();
        let status = unsafe { NtOpenKey(&mut key, KEY_READ, &attributes) };
        (status >= 0 && !key.is_null()).then_some(Self(key))
    }

    fn qword(&self, name: &[u8]) -> u64 {
        let Some((mut name, name_len)) = wide(name) else {
            return 0;
        };
        let Some(name) = UnicodeString::new(&mut name, name_len) else {
            return 0;
        };
        let mut information = [0_u8; 24];
        let mut returned = 0_u32;
        let status = unsafe {
            NtQueryValueKey(
                self.0,
                &name,
                KEY_VALUE_PARTIAL_INFORMATION,
                information.as_mut_ptr().cast(),
                information.len() as u32,
                &mut returned,
            )
        };
        let kind = read_u32(&information, 4);
        let size = read_u32(&information, 8);
        if status < 0 || kind != REG_QWORD || size != 8 || returned < 20 {
            return 0;
        }
        read_u64(&information, 12)
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe {
            NtClose(self.0);
        }
    }
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    capacity: u16,
    buffer: *mut u16,
}

impl UnicodeString {
    fn new(buffer: &mut [u16], length: usize) -> Option<Self> {
        let length_bytes = length.checked_mul(core::mem::size_of::<u16>())?;
        Some(Self {
            length: u16::try_from(length_bytes).ok()?,
            capacity: u16::try_from(core::mem::size_of_val(buffer)).ok()?,
            buffer: buffer.as_mut_ptr(),
        })
    }
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _padding: u32,
    root: *mut c_void,
    name: *const UnicodeString,
    attributes: u32,
    _padding2: u32,
    security_descriptor: *mut c_void,
    security_qos: *mut c_void,
}

impl ObjectAttributes {
    fn new(name: &UnicodeString) -> Self {
        Self {
            length: core::mem::size_of::<Self>() as u32,
            _padding: 0,
            root: ptr::null_mut(),
            name,
            attributes: OBJ_CASE_INSENSITIVE,
            _padding2: 0,
            security_descriptor: ptr::null_mut(),
            security_qos: ptr::null_mut(),
        }
    }
}

fn wide(value: &[u8]) -> Option<([u16; 80], usize)> {
    if value.len() >= 80 || !value.is_ascii() {
        return None;
    }
    let mut wide = [0_u16; 80];
    for (dst, src) in wide.iter_mut().zip(value.iter().copied()) {
        *dst = u16::from(src);
    }
    Some((wide, value.len()))
}

const fn field(register: u64, index: u32) -> u64 {
    (register >> (index * 4)) & 0xf
}

fn read_u32(bytes: &[u8; 24], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8; 24], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

unsafe extern "system" {
    fn NtOpenKey(key: *mut *mut c_void, access: u32, attributes: *const ObjectAttributes) -> i32;
    fn NtQueryValueKey(
        key: *mut c_void,
        name: *const UnicodeString,
        information_class: u32,
        information: *mut c_void,
        information_size: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtQueryInformationProcess(
        process: *mut c_void,
        information_class: u32,
        information: *mut c_void,
        information_size: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtClose(key: *mut c_void) -> i32;
}

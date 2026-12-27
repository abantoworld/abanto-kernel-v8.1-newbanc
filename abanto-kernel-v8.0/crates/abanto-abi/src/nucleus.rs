//! Pure Abanto Nucleus ABI & 100% Original Vocabulary (`abanto-abi::nucleus`)
//!
//! Zero POSIX / foreign kernel terminology. Strictly `#![no_std]` and zero-heap.
//! Defines:
//! - Strongly-typed `KernelVerdict` (`AKB_OK`, `CAP_SEAL_MISMATCH`, `CHERI_OUT_OF_ARENA`, `CONDUIT_CLOSED`, `PULSE_TIMEOUT`, ...)
//! - `DomainSeal`, `ExecutionPulse`, `ConduitSlot`, `VaultHandle`, `VaultAccess`
//! - `CheriArenaBounds` (spatial bounds & provenance validation)
//! - `KernelTelemetryFrame` & lock-free `TelemetryRing` (Ring-0 -> Ring-3 watchdog feed)
//! - `HardwareCapabilityManifest` (OS-independent capability handoff summary)

use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Magic identifier `"KTR8"` in little-endian u32 for the Kernel Telemetry Ring.
pub const TELEMETRY_RING_MAGIC: u32 = 0x4B54_5238;
/// Fixed capacity of the zero-copy Ring-0 -> Ring-3 telemetry ring (power of two).
pub const TELEMETRY_RING_CAP: usize = 32;
pub const TELEMETRY_RING_MASK: u32 = (TELEMETRY_RING_CAP as u32) - 1;

/// Strongly-typed Abanto Kernel verdict replacing legacy numeric / POSIX error codes.
#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelVerdict {
    AkbOk = 0,
    CapSealMismatch = -1,
    CheriOutOfArena = -2,
    ConduitClosed = -3,
    PulseTimeout = -4,
    VaultUnbound = -5,
    DomainQuarantined = -6,
    EpochBusy = -7,
    HardwareFault = -8,
    InvalidSeal = -9,
    AfsFormatRequired = -10,
    RouteUnavailable = -11,
    InvalidPointer = -12,
    AccessDenied = -13,
    QueueSaturated = -14,
}

impl KernelVerdict {
    #[inline(always)]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::AkbOk)
    }

    #[inline(always)]
    pub const fn code(self) -> i32 {
        self as i32
    }

    #[inline]
    pub const fn from_syscall_code(rc: i64) -> Self {
        if rc >= 0 {
            return Self::AkbOk;
        }
        match rc {
            -1 => Self::RouteUnavailable,
            -2 => Self::CapSealMismatch,
            -3 => Self::AccessDenied,
            -4 => Self::InvalidPointer,
            -5 => Self::QueueSaturated,
            -6 => Self::PulseTimeout,
            -7 => Self::HardwareFault,
            -8 => Self::VaultUnbound,
            -9 => Self::InvalidSeal,
            -10 => Self::CapSealMismatch,
            -11 => Self::AfsFormatRequired,
            _ => Self::HardwareFault,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AkbOk => "AKB_OK",
            Self::CapSealMismatch => "CAP_SEAL_MISMATCH",
            Self::CheriOutOfArena => "CHERI_OUT_OF_ARENA",
            Self::ConduitClosed => "CONDUIT_CLOSED",
            Self::PulseTimeout => "PULSE_TIMEOUT",
            Self::VaultUnbound => "VAULT_UNBOUND",
            Self::DomainQuarantined => "DOMAIN_QUARANTINED",
            Self::EpochBusy => "EPOCH_BUSY",
            Self::HardwareFault => "HARDWARE_FAULT",
            Self::InvalidSeal => "INVALID_SEAL",
            Self::AfsFormatRequired => "AFS_FORMAT_REQUIRED",
            Self::RouteUnavailable => "ROUTE_UNAVAILABLE",
            Self::InvalidPointer => "INVALID_POINTER",
            Self::AccessDenied => "ACCESS_DENIED",
            Self::QueueSaturated => "QUEUE_SATURATED",
        }
    }
}

/// Opaque cryptographic identity token for an isolated execution domain.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainSeal(pub u64);

impl DomainSeal {
    pub const NONE: Self = Self(0);

    #[inline(always)]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline(always)]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Monotonic pulse/quantum token used by the tickless ChronoPulse engine.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ExecutionPulse(pub u64);

impl ExecutionPulse {
    pub const ZERO: Self = Self(0);

    #[inline(always)]
    pub const fn new(cycles: u64) -> Self {
        Self(cycles)
    }

    #[inline(always)]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Strongly-typed bidirectional IPC/network channel slot (Abanto-native replacement for socket/pipe handles).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ConduitSlot(pub i32);

impl ConduitSlot {
    pub const CLOSED: Self = Self(-1);

    #[inline(always)]
    pub const fn is_open(self) -> bool {
        self.0 >= 0
    }

    #[inline(always)]
    pub const fn raw(self) -> i32 {
        self.0
    }
}

/// Strongly-typed AbantoFS Vault handle (Abanto-native replacement for file handles).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VaultHandle(pub i32);

impl VaultHandle {
    pub const UNBOUND: Self = Self(-1);

    #[inline(always)]
    pub const fn is_open(self) -> bool {
        self.0 >= 3
    }

    #[inline(always)]
    pub const fn raw(self) -> i32 {
        self.0
    }
}

/// Pure Abanto Vault access flags.
pub const VAULT_ACCESS_READ: u32 = 1 << 0;
pub const VAULT_ACCESS_WRITE: u32 = 1 << 1;
pub const VAULT_ACCESS_FORGE: u32 = 1 << 2;
pub const VAULT_ACCESS_TRUNC: u32 = 1 << 3;

/// CHERI-style spatial arena descriptor enforced across Ring-0/Ring-3 handoffs and DMA.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CheriArenaBounds {
    pub base_addr: u64,
    pub byte_len: u64,
    pub perm_mask: u32,
    pub provenance_tag: u32,
    pub domain_seal: DomainSeal,
}

impl CheriArenaBounds {
    pub const PERM_LOAD: u32 = 1 << 0;
    pub const PERM_STORE: u32 = 1 << 1;
    pub const PERM_DMA: u32 = 1 << 2;

    pub const EMPTY: Self = Self {
        base_addr: 0,
        byte_len: 0,
        perm_mask: 0,
        provenance_tag: 0,
        domain_seal: DomainSeal::NONE,
    };

    #[inline]
    pub const fn is_tagged(&self) -> bool {
        self.provenance_tag != 0 && self.byte_len != 0
    }

    #[inline]
    pub fn authorize_span(&self, offset: u64, len: u64, req_perm: u32) -> Result<u64, KernelVerdict> {
        if !self.is_tagged() {
            return Err(KernelVerdict::CapSealMismatch);
        }
        if (self.perm_mask & req_perm) != req_perm {
            return Err(KernelVerdict::AccessDenied);
        }
        let Some(end) = offset.checked_add(len) else {
            return Err(KernelVerdict::CheriOutOfArena);
        };
        if end > self.byte_len {
            return Err(KernelVerdict::CheriOutOfArena);
        }
        let Some(target) = self.base_addr.checked_add(offset) else {
            return Err(KernelVerdict::CheriOutOfArena);
        };
        Ok(target)
    }
}

/// Exact 64-byte cache-line-aligned Ring-0 -> Ring-3 telemetry snapshot.
#[repr(C, align(64))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct KernelTelemetryFrame {
    pub timestamp_tsc: u64,
    pub global_epoch: u64,
    pub reclaimed_slots: u64,
    pub fastpath_batches: u64,
    pub fault_isolations: u32,
    pub active_domains: u32,
    pub frame_arena_free: u32,
    pub online_cores: u16,
    pub nvme_queues: u16,
    pub nic_queues: u16,
    pub iommu_active: u8,
    pub x2apic_active: u8,
    pub chronopulse_active: u8,
    pub _reserved: [u8; 11],
}

impl KernelTelemetryFrame {
    pub const EMPTY: Self = Self {
        timestamp_tsc: 0,
        global_epoch: 0,
        reclaimed_slots: 0,
        fastpath_batches: 0,
        fault_isolations: 0,
        active_domains: 0,
        frame_arena_free: 0,
        online_cores: 0,
        nvme_queues: 0,
        nic_queues: 0,
        iommu_active: 0,
        x2apic_active: 0,
        chronopulse_active: 0,
        _reserved: [0; 11],
    };
}

const _: () = assert!(size_of::<KernelTelemetryFrame>() == 64);

/// Lock-free zero-copy SPSC ring streaming `KernelTelemetryFrame` snapshots from Ring-0
/// to Ring-3 OS/watchdog observers without syscall polling storms.
#[repr(C, align(64))]
pub struct TelemetryRing {
    pub magic: u32,
    pub capacity: u32,
    pub head: AtomicU32,
    pub tail: AtomicU32,
    pub dropped: AtomicU64,
    pub _pad: [u8; 40],
    pub slots: UnsafeCell<[KernelTelemetryFrame; TELEMETRY_RING_CAP]>,
}

unsafe impl Sync for TelemetryRing {}

const _: () = assert!(size_of::<TelemetryRing>() == 64 + TELEMETRY_RING_CAP * 64);

impl TelemetryRing {
    pub const fn new_zeroed() -> Self {
        Self {
            magic: TELEMETRY_RING_MAGIC,
            capacity: TELEMETRY_RING_CAP as u32,
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            dropped: AtomicU64::new(0),
            _pad: [0; 40],
            slots: UnsafeCell::new([KernelTelemetryFrame::EMPTY; TELEMETRY_RING_CAP]),
        }
    }

    pub fn init_in_place(&mut self) {
        self.magic = TELEMETRY_RING_MAGIC;
        self.capacity = TELEMETRY_RING_CAP as u32;
        self.head = AtomicU32::new(0);
        self.tail = AtomicU32::new(0);
        self.dropped = AtomicU64::new(0);
        self._pad = [0; 40];
        let slots = self.slots.get_mut();
        let mut i = 0;
        while i < TELEMETRY_RING_CAP {
            slots[i] = KernelTelemetryFrame::EMPTY;
            i += 1;
        }
        fence(Ordering::SeqCst);
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic == TELEMETRY_RING_MAGIC && self.capacity == TELEMETRY_RING_CAP as u32
    }

    pub fn try_push(&self, frame: &KernelTelemetryFrame) -> Result<(), ()> {
        if !self.is_valid() {
            return Err(());
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= TELEMETRY_RING_CAP as u32 {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        let idx = (tail & TELEMETRY_RING_MASK) as usize;
        unsafe {
            core::ptr::write_volatile((*self.slots.get()).as_mut_ptr().add(idx), *frame);
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    pub fn try_pop(&self) -> Option<KernelTelemetryFrame> {
        if !self.is_valid() {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & TELEMETRY_RING_MASK) as usize;
        let frame = unsafe {
            core::ptr::read_volatile((*self.slots.get()).as_ptr().add(idx))
        };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(frame)
    }
}

/// Zero-config hardware capability manifest handed to Ring-3 OS/ADM sandboxes so
/// userspace OS (`abanto-os.aos`) or GUI (`asutra-gui.aui`) can be replaced independently.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HardwareCapabilityManifest {
    pub pci_bar_caps: u32,
    pub dma_arena_caps: u32,
    pub irq_channel_caps: u32,
    pub online_cores: u32,
    pub numa_nodes: u32,
    pub nvme_queue_pairs: u16,
    pub nic_rss_queues: u16,
    pub flags: u32,
    pub _reserved: u32,
}

impl HardwareCapabilityManifest {
    pub const FLAG_IOMMU_ACTIVE: u32 = 1 << 0;
    pub const FLAG_X2APIC_ACTIVE: u32 = 1 << 1;
    pub const FLAG_CHRONOPULSE_ACTIVE: u32 = 1 << 2;
    pub const FLAG_PAGE_1G_ACTIVE: u32 = 1 << 3;
    pub const FLAG_FASTPATH_DOORBELL: u32 = 1 << 4;
    pub const FLAG_EPOCH_RECLAIM: u32 = 1 << 5;
    pub const FLAG_WATCHDOG_ACTIVE: u32 = 1 << 6;

    pub const EMPTY: Self = Self {
        pci_bar_caps: 0,
        dma_arena_caps: 0,
        irq_channel_caps: 0,
        online_cores: 1,
        numa_nodes: 1,
        nvme_queue_pairs: 0,
        nic_rss_queues: 0,
        flags: 0,
        _reserved: 0,
    };
}

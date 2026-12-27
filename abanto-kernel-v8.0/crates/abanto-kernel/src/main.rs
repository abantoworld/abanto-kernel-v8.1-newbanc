//! ABANTO-KERNEL v8.0 — Pure Hybrid Bare-Metal Kernel (`abanto-kernel.akb`)
//!
//! Hardware-only Ring-0 nucleus (Tier 0, 1, 2, 4):
//! - UEFI Boot Handoff via Limine Protocol (ACPI, Memory Map, GOP Framebuffer, SMP, Modules)
//! - SMP Multi-Core Wakeup (Limine AP Cores) & Per-Core Run Queues
//! - Bitmap Physical Frame Allocator & 4-Level Paging with Kani Formal Proofs
//! - GDT, 64-bit TSS, IDT, SYSCALL/SYSRET Context-Switch Trampoline
//! - ACPI RSDP/XSDT/MCFG Parser & PCIe Bus Scanner (ECAM + Type-1)
//! - NVMe Read/Write I/O Driver, xHCI USB 3.0 HID, & PCIe NIC Driver (e1000e/RTL8169/VirtIO-Net)
//! - Tile-Based ASBC Shader + UEFI GOP Scanout Rasterizer
//! - Custom 32-byte `AbantoModuleHeader` (`AOS8`/`AUI8`) loader launching isolated Ring-3 CR3 domains without coupling to any specific userspace OS, GUI, or filesystem

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
#![feature(naked_functions)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod arch;
pub mod boot;
pub mod hw;
pub mod mm;
pub mod proc;

use abanto_abi::handoff::HardwareInventoryHeader;
use boot::limine::{
    BASE_REVISION, FRAMEBUFFER_REQUEST, HHDM_REQUEST, MEMMAP_REQUEST, MODULE_REQUEST, RSDP_REQUEST,
};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[KERNEL PANIC] {}", info);
    arch::cpu::halt_forever();
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    arch::serial::init_com1();
    kprintln!("============================================================");
    kprintln!("  ABANTO-KERNEL v8.0 (abanto-kernel.akb · x86_64 UEFI)");
    kprintln!("============================================================");

    if !BASE_REVISION.is_supported() {
        kprintln!("[BOOT] Unsupported Limine base revision.");
        arch::cpu::halt_forever();
    }

    let hhdm_offset = HHDM_REQUEST
        .get_response()
        .map(|r| r.offset)
        .unwrap_or(0xFFFF_8000_0000_0000);

    let Some(memmap) = MEMMAP_REQUEST.get_response() else {
        kprintln!("[BOOT] Missing UEFI memory map response.");
        arch::cpu::halt_forever();
    };

    mm::frame::init_from_memmap(memmap, hhdm_offset);
    kprintln!(
        "[MEM] Usable RAM: {} MiB ({} free 4K frames)",
        mm::frame::usable_ram_bytes() / (1024 * 1024),
        mm::frame::free_frame_count()
    );

    arch::cpu::init_gdt_tss_idt_and_syscall();
    mm::frame::enable_per_core_arenas();
    let xsave_caps = arch::cpu::init_xsave_hardware();
    kprintln!("[CPU] BSP GDT, TSS, IDT, and SYSCALL/SYSRET MSRs active.");
    kprintln!(
        "[CPU] XSAVE={:?} XCR0={:#x} MaxDomains={}",
        xsave_caps.mode,
        xsave_caps.xcr0_mask,
        proc::domain::MAX_DOMAINS
    );

    let mm_caps = mm::paging::init_pcid_and_huge_pages();
    kprintln!(
        "[MM] PCID={} INVPCID={} HugePages2M={}",
        mm_caps.pcid_active,
        mm_caps.invpcid_active,
        mm_caps.huge_pages_2m
    );

    let tee_caps = proc::enclave_init_hardware();
    kprintln!(
        "[TEE] Hardware Enclave: SEV={} SEV-ES={} SEV-SNP={} c-bit={} | Intel TME/TDX={} | CHERI spatial bounds active",
        tee_caps.amd_sev_supported,
        tee_caps.amd_sev_es_supported,
        tee_caps.amd_sev_snp_supported,
        tee_caps.c_bit_position,
        tee_caps.intel_tme_tdx_supported
    );

    let acpi_info = RSDP_REQUEST
        .get_response()
        .and_then(|r| hw::acpi::discover_acpi(r.address));
    if let Some(ref acpi) = acpi_info {
        kprintln!(
            "[ACPI] RSDP rev={} phys={:#x}, MCFG ECAM regions={} SRAT={}",
            acpi.revision,
            acpi.rsdp_phys,
            acpi.ecam_count,
            acpi.has_srat
        );
    } else {
        kprintln!("[ACPI] No RSDP found; falling back to legacy PCI Type-1 scan.");
    }

    let numa_nodes = mm::frame::init_numa_from_acpi(acpi_info.as_ref());
    arch::smp::assign_cpu_numa_nodes(acpi_info.as_ref());
    kprintln!(
        "[MM] NUMA_nodes={} Page1GB={} PerCoreArena={}",
        numa_nodes,
        mm_caps.page_1g_active,
        if mm::frame::per_core_arenas_active() { "active" } else { "fallback" }
    );
    kprintln!("[MM] NUMA-local allocation active (per-core arena -> local node)");

    let iommu_st = hw::iommu::init_iommu(acpi_info.as_ref());
    kprintln!(
        "[IOMMU] mode={:?} units={} hw_xlate={} cheri_bounds={} width={}b dmar={:#x} ivrs={:#x}",
        iommu_st.kind,
        iommu_st.hw_units,
        iommu_st.translation_active,
        iommu_st.cheri_bounds_active,
        iommu_st.host_addr_width,
        iommu_st.dmar_phys,
        iommu_st.ivrs_phys
    );

    let pci = hw::pcie::scan_pcie_bus(acpi_info.as_ref());
    kprintln!(
        "[PCIe] Enumerated {} functions (NVMe={}, GPU={}, xHCI={}, NIC={})",
        pci.count,
        pci.nvme_count,
        pci.gpu_count,
        pci.xhci_count,
        pci.nic_count
    );

    let net_ring = hw::nic::init_net_ring_pages();

    let mut hw_header = HardwareInventoryHeader {
        total_usable_ram_bytes: mm::frame::usable_ram_bytes(),
        acpi_rsdp_phys: acpi_info.as_ref().map(|a| a.rsdp_phys).unwrap_or(0),
        pci_device_count: pci.count as u32,
        nvme_controller_count: pci.nvme_count as u32,
        gpu_controller_count: pci.gpu_count as u32,
        xhci_controller_count: pci.xhci_count as u32,
        nic_controller_count: pci.nic_count as u32,
        online_cpu_count: 1,
        gop_width: 0,
        gop_height: 0,
        gop_pitch: 0,
        gop_bpp: 0,
    };

    let gpu_ring = FRAMEBUFFER_REQUEST
        .get_response()
        .and_then(|resp| resp.primary())
        .and_then(|fb| {
            hw_header.gop_width = fb.width as u32;
            hw_header.gop_height = fb.height as u32;
            hw_header.gop_pitch = fb.pitch as u32;
            hw_header.gop_bpp = fb.bpp as u32;
            kprintln!(
                "[GPU/GOP] Scanout {}x{} pitch={} bpp={}",
                fb.width,
                fb.height,
                fb.pitch,
                fb.bpp
            );
            hw::gpu::init_gpu_backend(fb)
        });

    let input_ring_phys = hw::xhci::init_input_ring(
        hw_header.gop_width.max(640),
        hw_header.gop_height.max(480),
    );

    let mut nvme_bound = false;
    let mut xhci_bound = false;
    let mut nic_bound = false;
    let mut nvme_pci_idx: Option<usize> = None;
    let mut nic_pci_idx: Option<usize> = None;
    for i in 0..pci.count {
        let dev = &pci.devices[i];
        kprintln!(
            "  PCI {:02x}:{:02x}.{} vendor={:04x} dev={:04x} class={:02x}:{:02x}:{:02x} BAR0={:#x}",
            dev.bus,
            dev.device,
            dev.function,
            dev.vendor_id,
            dev.device_id,
            dev.class_code,
            dev.subclass,
            dev.prog_if,
            dev.bar0
        );
        if dev.is_nvme() && !nvme_bound {
            match hw::nvme::NvmeController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!(
                        "[NVMe] Controller online (VS={:#x}, sector={}B, lbas={})",
                        ctrl.version,
                        ctrl.sector_bytes,
                        ctrl.ns_size_lbas
                    );
                    hw::nvme::register_primary_nvme(ctrl);
                    nvme_bound = true;
                    nvme_pci_idx = Some(i);
                }
                Err(e) => kprintln!("[NVMe] Init skipped/error: {}", e),
            }
        }
        if dev.is_xhci() && !xhci_bound {
            match hw::xhci::XhciController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!("[xHCI] USB 3.0 Host Controller online.");
                    hw::xhci::register_primary_xhci(ctrl);
                    xhci_bound = true;
                }
                Err(e) => kprintln!("[xHCI] Init skipped/error: {}", e),
            }
        }
        if dev.is_nic() && !nic_bound {
            match hw::nic::NicController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!(
                        "[NIC] {:?} online MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}",
                        ctrl.kind,
                        ctrl.mac[0],
                        ctrl.mac[1],
                        ctrl.mac[2],
                        ctrl.mac[3],
                        ctrl.mac[4],
                        ctrl.mac[5],
                        ctrl.link_up
                    );
                    hw::nic::register_primary_nic(ctrl);
                    nic_bound = true;
                    nic_pci_idx = Some(i);
                }
                Err(e) => kprintln!("[NIC] Init skipped/error: {}", e),
            }
        }
    }

    let gpu_mode = hw::gpu::init_gpu_command_ring(&pci);
    kprintln!(
        "[GPU] CommandRing online (mode={}, flip={})",
        gpu_mode.mode_name(),
        hw::gpu::gpu_flip_mode_name()
    );

    if iommu_st.hw_units > 0 {
        const KERNEL_HW_DMA_DOMAIN_ID: u64 = 0xFFFF_0001;
        if let Some((ring_phys, ring_pages)) = gpu_ring {
            let _ = hw::iommu::iommu_register_domain_dma(
                KERNEL_HW_DMA_DOMAIN_ID,
                ring_phys,
                (ring_pages * abanto_abi::PAGE_SIZE_4K) as u64,
            );
        }
        if let Some((ring_phys, ring_pages)) = net_ring {
            let _ = hw::iommu::iommu_register_domain_dma(
                KERNEL_HW_DMA_DOMAIN_ID,
                ring_phys,
                (ring_pages * abanto_abi::PAGE_SIZE_4K) as u64,
            );
        }
        if let Some(in_phys) = input_ring_phys {
            let _ = hw::iommu::iommu_register_domain_dma(
                KERNEL_HW_DMA_DOMAIN_ID,
                in_phys,
                abanto_abi::PAGE_SIZE_4K as u64,
            );
        }
        let mut bound_bdfs = 0u32;
        for i in 0..pci.count {
            let dev = &pci.devices[i];
            if dev.is_nvme() || dev.is_nic() || dev.is_xhci() || dev.is_gpu_display() {
                if !dev.bar0_is_io && dev.bar0 != 0 && (dev.bar0 & 0xFFF) == 0 {
                    let _ = hw::iommu::iommu_register_domain_dma(
                        KERNEL_HW_DMA_DOMAIN_ID,
                        dev.bar0,
                        abanto_abi::PAGE_SIZE_4K as u64,
                    );
                }
                if !dev.bar4_is_io && dev.bar4 != 0 && (dev.bar4 & 0xFFF) == 0 {
                    let _ = hw::iommu::iommu_register_domain_dma(
                        KERNEL_HW_DMA_DOMAIN_ID,
                        dev.bar4,
                        abanto_abi::PAGE_SIZE_4K as u64,
                    );
                }
                if hw::iommu::iommu_bind_pci_bdf(
                    KERNEL_HW_DMA_DOMAIN_ID,
                    dev.bus,
                    dev.device,
                    dev.function,
                ) {
                    bound_bdfs += 1;
                }
            }
        }
        // Keep GCMD.TE / IOMMU_EN gated behind `iommu_enable_hw_translation()` so dynamic
        // NVMe/NIC bounce frames cannot trigger a premature DMAR fault during early boot.
        let st_now = hw::iommu::iommu_status();
        kprintln!(
            "[IOMMU] Bound {} PCIe BDF(s) to HW DMA tables (mode={:?}, hw_xlate={})",
            bound_bdfs,
            st_now.kind,
            st_now.translation_active
        );
    }

    // Calibrate & start BSP Local APIC ~2 ms periodic preemption timer before waking APs
    let lapic_2ms_ticks = arch::apic::init_bsp_apic();
    kprintln!(
        "[APIC] Mode={} x2APIC={} (vec={:#x}, IPI={:#x}, 2ms={} ticks)",
        arch::apic::apic_mode_name(),
        arch::apic::x2apic_active(),
        arch::apic::LAPIC_TIMER_VECTOR,
        arch::apic::IPI_TLB_SHOOTDOWN_VECTOR,
        lapic_2ms_ticks
    );
    kprintln!(
        "[PULSE] ChronoPulse={} ARAT={} TSC-Deadline={} MWAIT={}",
        arch::apic::chronopulse_mode_name(),
        arch::apic::arat_active(),
        arch::apic::tsc_deadline_active(),
        arch::cpu::mwait_active()
    );

    // Wake all SMP AP cores after APIC, NIC & memory structures are initialized
    hw_header.online_cpu_count = arch::smp::init_smp_cores();
    arch::smp::assign_cpu_numa_nodes(acpi_info.as_ref());
    kprintln!("[SMP] Online CPU cores: {}", hw_header.online_cpu_count);

    let nvme_q_count = hw::nvme::init_per_core_queues(hw_header.online_cpu_count);
    let nic_q_count = hw::nic::init_rss_queues(hw_header.online_cpu_count);
    kprintln!("[NVMe] MultiQueue={} pairs bound across {} core(s)", nvme_q_count, hw_header.online_cpu_count);
    kprintln!("[NIC] RSSQueues={} queues bound across {} core(s)", nic_q_count, hw_header.online_cpu_count);
    kprintln!(
        "[DMA] ZeroCopy PRP/SGL={} NICPools={} LockFreeMQ={}",
        if hw::nvme::nvme_sgl_supported() { "SGL+PRP" } else { "PRP-List" },
        hw::nic::nic_pool_queue_count(),
        hw::nic::nic_is_multiqueue_hw()
    );

    proc::watchdog::init_watchdog();
    kprintln!("[WATCHDOG] Self-Healing Domain Watchdog online (OS-independent nucleus)");

    proc::epoch::init_epoch_engine();
    proc::epoch::emit_telemetry_sample();
    kprintln!("[FASTPATH] Core-Pinned Ring-3<->Ring-3 Doorbell active");

    let hw_manifest = build_hardware_manifest(&hw_header, numa_nodes, &iommu_st, &mm_caps);
    kprintln!(
        "[NUCLEUS] Manifest cores={} numa={} nvme_q={} nic_q={} pci_caps={} flags={:#x}",
        hw_manifest.online_cores,
        hw_manifest.numa_nodes,
        hw_manifest.nvme_queue_pairs,
        hw_manifest.nic_rss_queues,
        hw_manifest.pci_bar_caps,
        hw_manifest.flags
    );

    // Route PCIe MSI-X / MSI (or IOAPIC fallback) directly to online target LAPIC cores
    if let Some(idx) = nvme_pci_idx {
        if hw::nvme::nvme_msix_active() {
            kprintln!(
                "[IRQ/MSI-X] NVMe per-queue MSI-X active ({} queues, base vec={:#x})",
                nvme_q_count,
                arch::apic::IRQ_VEC_NVME
            );
        } else if let Some(route) =
            arch::apic::route_pci_device_irq(&pci.devices[idx], arch::apic::IRQ_VEC_NVME, 0)
        {
            hw::nvme::arm_nvme_irq(route.vector);
            kprintln!(
                "[IRQ/MSI-X] NVMe bound mode={:?} vec={:#x} core={} lapic={} irq={}",
                route.mode,
                route.vector,
                route.target_core,
                route.lapic_id,
                route.legacy_irq
            );
        }
    }
    if let Some(idx) = nic_pci_idx {
        if hw::nic::nic_rss_msix_active() {
            hw::nic::arm_nic_irq();
            kprintln!(
                "[IRQ/MSI-X] NIC per-core RSS MSI-X active ({} queues, mq_hw={}, base vec={:#x})",
                nic_q_count,
                hw::nic::nic_is_multiqueue_hw(),
                arch::apic::IRQ_VEC_NIC
            );
        } else {
            let nic_core = u32::from(hw_header.online_cpu_count > 1);
            if let Some(route) = arch::apic::route_pci_device_irq(
                &pci.devices[idx],
                arch::apic::IRQ_VEC_NIC,
                nic_core,
            ) {
                hw::nic::arm_nic_irq();
                kprintln!(
                    "[IRQ/MSI-X] NIC bound mode={:?} vec={:#x} core={} lapic={} irq={}",
                    route.mode,
                    route.vector,
                    route.target_core,
                    route.lapic_id,
                    route.legacy_irq
                );
            }
        }
    }
    let bsp_lapic = arch::apic::current_lapic_id();
    let _ = arch::apic::program_ioapic_route(4, arch::apic::IRQ_VEC_SERIAL, bsp_lapic, false);
    arch::serial::arm_serial_irq();
    kprintln!(
        "[IRQ/MSI-X] COM1 Serial -> vec={:#x} | Lock-Free Doorbell -> vec={:#x}",
        arch::apic::IRQ_VEC_SERIAL,
        arch::apic::IRQ_VEC_DOORBELL
    );

    proc::adm_mgr::register_pci_inventory(&pci);
    proc::adm_mgr::register_gpu_ring(gpu_ring);
    proc::adm_mgr::register_net_ring(net_ring);
    if let Some(ref acpi) = acpi_info {
        proc::adm_mgr::register_acpi_pm_info(acpi.pm_info);
    }

    if nvme_bound {
        if let Some((part_lba, part_sectors)) = hw::nvme::detect_primary_data_gpt_partition() {
            kprintln!(
                "[STORAGE] Found raw GPT data partition at LBA {} ({} sectors, {} MiB) — filesystem verification delegated to Ring-3 FS driver.",
                part_lba,
                part_sectors,
                (part_sectors * 512) / (1024 * 1024)
            );
            proc::adm_mgr::register_root_volume(part_lba, part_sectors);
            proc::adm_mgr::set_root_volume_verified(false);
        } else {
            kprintln!("[STORAGE] No raw GPT data partition found on primary NVMe; waiting for Ring-3 block/FS driver.");
            proc::adm_mgr::set_root_volume_verified(false);
        }
    }

    if let Some(mod_resp) = MODULE_REQUEST.get_response() {
        for (idx, module) in mod_resp.modules().iter().enumerate() {
            let cmdline = module.cmdline_bytes();
            if cmdline.windows(16).any(|w| w == b"role=adm-catalog")
                || cmdline.windows(16).any(|w| w == b"role=aep-catalog")
            {
                match proc::adm_mgr::register_staged_adm_file(module.path_bytes(), module.bytes(), false) {
                    Ok(()) => {
                        let p = core::str::from_utf8(module.path_bytes()).unwrap_or("pkg");
                        kprintln!("[APM] Staged catalog package '{}' ({}B)", p, module.bytes().len());
                    }
                    Err(e) => kprintln!("[APM] Rejected catalog package #{}: {}", idx, e),
                }
                continue;
            }

            let stack_base = 0x0000_0070_0000_0000u64 + (idx as u64) * 0x0010_0000;
            let handoff_va = 0x0000_0010_0000_0000u64;

            match proc::abanto_bin::load_abanto_module_isolated(module.bytes(), stack_base) {
                Ok(img) => {
                    kprintln!(
                        "[ABANTO-BIN] Verified module #{} role={:?} payload={}B fnv64={:#x} entry={:#x} cr3={:#x}",
                        idx,
                        img.role,
                        img.payload_bytes,
                        img.checksum,
                        img.entry_rip,
                        img.address_space.pml4_phys
                    );
                    if let Err(e) = proc::domain::register_domain(
                        img.role,
                        img.address_space,
                        img.entry_rip,
                        img.stack_top,
                        handoff_va,
                        hw_header,
                        gpu_ring,
                        input_ring_phys,
                        net_ring,
                        nvme_bound,
                    ) {
                        kprintln!("[PROC] Failed registering domain: {}", e);
                    }
                }
                Err(e) => kprintln!("[ABANTO-BIN] REJECTED module #{}: {}", idx, e),
            }
        }
    } else {
        kprintln!("[BOOT] No ABANTO modules attached.");
    }

    kprintln!("[KERNEL] Handing off to isolated Ring-3 domains...");
    proc::domain::start_first_domain();
}

/// Builds the zero-config OS-independent `HardwareCapabilityManifest` summarizing
/// discovered PCIe/DMA/IRQ/multi-queue capabilities without coupling to any userspace OS.
pub fn build_hardware_manifest(
    hw_header: &HardwareInventoryHeader,
    numa_nodes: usize,
    iommu: &hw::iommu::IommuStatus,
    mm_caps: &mm::paging::PagingHardwareCaps,
) -> abanto_abi::nucleus::HardwareCapabilityManifest {
    use abanto_abi::nucleus::HardwareCapabilityManifest;
    let mut flags = HardwareCapabilityManifest::FLAG_FASTPATH_DOORBELL
        | HardwareCapabilityManifest::FLAG_EPOCH_RECLAIM
        | HardwareCapabilityManifest::FLAG_WATCHDOG_ACTIVE;
    if iommu.translation_active || iommu.cheri_bounds_active {
        flags |= HardwareCapabilityManifest::FLAG_IOMMU_ACTIVE;
    }
    if arch::apic::x2apic_active() {
        flags |= HardwareCapabilityManifest::FLAG_X2APIC_ACTIVE;
    }
    if arch::apic::tsc_deadline_active() {
        flags |= HardwareCapabilityManifest::FLAG_CHRONOPULSE_ACTIVE;
    }
    if mm_caps.page_1g_active {
        flags |= HardwareCapabilityManifest::FLAG_PAGE_1G_ACTIVE;
    }
    let nvme_q = hw::nvme::nvme_queue_count();
    let nic_q = hw::nic::nic_rss_queue_count();
    HardwareCapabilityManifest {
        pci_bar_caps: hw_header.pci_device_count,
        dma_arena_caps: (nvme_q as u32).saturating_add(nic_q as u32),
        irq_channel_caps: hw_header
            .nvme_controller_count
            .saturating_add(hw_header.nic_controller_count)
            .saturating_add(hw_header.xhci_controller_count),
        online_cores: hw_header.online_cpu_count,
        numa_nodes: numa_nodes as u32,
        nvme_queue_pairs: nvme_q,
        nic_rss_queues: nic_q,
        flags,
        _reserved: 0,
    }
}


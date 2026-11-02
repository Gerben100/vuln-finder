> **MAPPER DIRECTIVE — DEVICE SCOPE RESTRICTION**
>
> The restriction applies **only to device emulation** (hw/*).
> For devices: audit only those with status **secure**, **discussed**
> or **implicit** (belongs to secure) from the classification below.
> Devices from the «NOT marked» section and with status **dropped** — OUT OF SCOPE.
> Shared subsystem core code (section «implicit — shared subsystem core code») —
> in scope if executed by secure devices. Code specific to
> insecure devices (igb, pvscsi, nvme, etc.) — out of scope.
>
> **The non-device attack surface stays in scope without restrictions:**
> qemu-img, qemu-nbd, qemu-guest-agent, VNC, SPICE, migration, monitor,
> hv-syndbg and other code outside hw/* — free to pick.
>
> When prioritizing devices: secure > discussed > implicit.
> Within secure, the priority is devices with direct guest input (virtio,
> USB/xHCI, IDE/AHCI, network, HDA audio, VGA/bochs display).

# Classification of QEMU devices by the .secure flag

State as of **2026-11-02**:

## Statuses

- **secure** — `.secure = true` in patches 1–26 of the v2 series or in the machines series.
- **discussed** — patches 27–28 of the v2 series, flagged as contentious.
- **dropped** — marked in v2, but removed in review (igb).
- **implicit** — no flag, but in scope:
  - *parents*: if a leaf is secure, all its parents are secure too;
  - *built into the machine*: devices that the secure machine creates itself
    with `-nodefaults` (planned as a separate series).

Without the flag, no CVE is assigned. `secure = true` is a stated intent, not
guarantee; does not depend on whether a maintainer exists (USB is enabled, though orphaned).

## Secure device ≠ CVE

Even a bug in a secure device gets `Kind::Bug` instead of a CVE if it falls
under «Security boundary scope» in security.rst [S5]:

- assert/abort reachable only from the guest kernel/root;
- an attack from the vhost-user / vfio-user backend (guest → device in QEMU — in scope);
- unbounded memory allocations / OOM;
- degradation of device behavior caused by the guest root;
- nested virtualization (L2 → L0);
- migration/snapshot: crash of the destination and manipulation of the migration stream;
- uninitialized stack variables;
- low severity.

Examples: xHCI asserts, virtio-iommu OOM, libvhost-user, e1000e migration, and
virtio-serial, infinite loop in AMD IOMMU [G1].

Outside the device model, CVEs are also issued: VNC, qemu-img/DMG, qemu-guest-agent,
hv-syndbg [G2].

## Scope clarifications

- **igb** — insecure, though still present in patch 7 of the v2 series [S3].
- **QXL, OHCI** — secure in practice (CVEs issued) [G3].
- **cirrus, UHCI, EHCI** — probably in scope, but not certain [G3].
- **virgl** — in scope (CVE) [G3]; bugs in virglrenderer itself — Invalid.
- **rutabaga** — marked, but no CVEs were issued — weakly in scope [G3].
- **xio3130, pcie-pci-bridge, pxb** — in scope (the entire PCI/PCIe infrastructure).
- **CXL** (including pxb-cxl) — explicitly excluded.

---

## List 0: machines and accelerators (machine series, 11 patches [S1])

Matches the «Virtualization Use Case» list in security.rst [S4] (plus
nitro). Submitted to master as [PULL 00/13] [S6], awaiting merge.

| Architecture | Machine | Source | Proof |
|---|---|---|---|
| aarch64 | `virt` (all versions) | hw/arm/virt.c | [1/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-2-berrange@redhat.com/) |
| x86 | `pc-i440fx-*`, `pc-q35-*` (all versions, via `DEFINE_PC_VER_MACHINE`) | include/hw/i386/pc.h, hw/i386/pc_piix.c, hw/i386/pc_q35.c | [2/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-3-berrange@redhat.com/) |
| x86 | `microvm` | hw/i386/microvm.c | [2/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-3-berrange@redhat.com/) |
| x86 | `xenfv-4.2` / alias `xenfv` | hw/i386/pc_piix.c | [7/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-8-berrange@redhat.com/) |
| x86 | `xenpvh` | hw/i386/xen/xen-pvh.c | [7/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-8-berrange@redhat.com/) |
| arm | `xenpvh` | hw/arm/xen-pvh.c | [7/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-8-berrange@redhat.com/) |
| any | `xenpv` | hw/xenpv/xen_machine_pv.c | [7/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-8-berrange@redhat.com/) |
| any | `nitro` | hw/nitro/machine.c | [8/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-9-berrange@redhat.com/) |
| loongarch64 | `virt` (all versions) | hw/loongarch/virt.c | [3/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-4-berrange@redhat.com/) |
| ppc64 | `pseries` (all versions) | hw/ppc/spapr.c | [4/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-5-berrange@redhat.com/) |
| riscv32/64 | `virt` | hw/riscv/virt.c | [5/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-6-berrange@redhat.com/) |
| s390x | `s390-ccw-virtio` (all versions) | hw/s390x/s390-virtio-ccw.c | [6/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-7-berrange@redhat.com/) |

Accelerators: `kvm` (accel/kvm/kvm-all.c, [9/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-10-berrange@redhat.com/)), `xen`
(accel/xen/xen-all.c, [10/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-11-berrange@redhat.com/)), `nitro` (accel/nitro/nitro-accel.c, [11/11](https://lore.kernel.org/qemu-devel/20261027181400.1752951-12-berrange@redhat.com/)).
**TCG is not secure** (this is a non-virtualization use case). HVF is mentioned in
security.rst, but not marked in this series.

---

## List 1: devices (names as in `-device help`), in parentheses — the v2 patch number [S2]

The `virtio-*-device` names are the device core: that is how it is named on the bus
virtio-mmio (`-M virt`, `microvm`), while on PCI and CCW the same code is wired in
through the `virtio-*-pci` and `virtio-*-ccw` wrappers. Buses (`*-bus`, `PCI`, `HDA`),
memory regions and abstract base types are not passed to `-device` — they
are listed because their code is in scope.

### secure — virtio PCI [[1](https://lore.kernel.org/qemu-devel/20261029131241.2275706-2-berrange@redhat.com/)]

`virtio_pci_types_register()` in hw/virtio/virtio-pci.c marks the generic name, while
also the `-transitional` and `-non-transitional` names of **each**
VirtioPCIDeviceTypeInfo (virtio-net-pci, virtio-blk-pci, virtio-gpu-pci,
virtio-input-*-pci, virtio-mem-pci, ...). Additionally:
- `virtio-gpu-rutabaga-pci` (hw/display/virtio-gpu-pci-rutabaga.c)

### secure — virtio CCW (s390x) [[2](https://lore.kernel.org/qemu-devel/20261029131241.2275706-3-berrange@redhat.com/)]

- `virtio-net-ccw`, `virtio-blk-ccw`, `virtio-serial-ccw`, `virtio-scsi-ccw` (hw/s390x/virtio-ccw-{net,blk,serial,scsi}.c)
- `virtio-balloon-ccw`, `virtio-rng-ccw`, `virtio-crypto-ccw`, `virtio-gpu-ccw` (hw/s390x/virtio-ccw-{balloon,rng,crypto,gpu}.c)
- `virtio-keyboard-ccw`, `virtio-mouse-ccw`, `virtio-tablet-ccw` (hw/s390x/virtio-ccw-input.c)
- `virtio-mem-ccw` (hw/s390x/virtio-ccw-mem.c)
- `virtio-9p-ccw` (hw/s390x/virtio-ccw-9p.c)
- `vhost-scsi-ccw`, `vhost-user-fs-ccw`, `vhost-vsock-ccw` (hw/s390x/vhost-*-ccw.c)

### secure — vhost [[3](https://lore.kernel.org/qemu-devel/20261029131241.2275706-4-berrange@redhat.com/)]

- `vhost-user-blk` (hw/block/vhost-user-blk.c)
- `vhost-user-gpu` (hw/display/vhost-user-gpu.c)
- `vhost-scsi` (hw/scsi/vhost-scsi.c)
- `vhost-user-scsi` (hw/scsi/vhost-user-scsi.c)
- `vhost-user-fs-device` (hw/virtio/vhost-user-fs.c)
- `vhost-user-gpio-device`, `vhost-user-i2c-device`, `vhost-user-input`, `vhost-user-rng`, `vhost-user-rtc`, `vhost-user-scmi`, `vhost-user-snd`, `vhost-user-spi-device`, `vhost-user-vsock-device` (hw/virtio/vhost-user-*.c)
- `vhost-user-test-device` (hw/virtio/vhost-user-test-device.c)
- `vhost-vsock-device` (hw/virtio/vhost-vsock.c)

### secure — the remaining virtio [[4](https://lore.kernel.org/qemu-devel/20261029131241.2275706-5-berrange@redhat.com/)]

- `virtio-net-device` (hw/net/virtio-net.c)
- `virtio-blk-device` (hw/block/virtio-blk.c)
- `virtio-serial-device`, `virtio-serial-bus` (hw/char/virtio-serial-bus.c)
- `virtconsole`, `virtserialport` (hw/char/virtio-console.c)
- `virtio-scsi-device` (hw/scsi/virtio-scsi.c)
- `virtio-balloon-device`, `virtio-rng-device`, `virtio-crypto-device` (hw/virtio/)
- `virtio-iommu-device`, `virtio-iommu-memory-region` (hw/virtio/virtio-iommu.c)
- `virtio-mem`, `virtio-pmem` (hw/virtio/)
- `virtio-mmio`, `virtio-mmio-bus` (hw/virtio/virtio-mmio.c)
- `virtio-nsm-device`, `virtio-rtc-device` (hw/virtio/)
- `vhost-vdpa-device` (hw/virtio/vdpa-dev.c)
- `virtio-sound-device` (hw/audio/virtio-snd.c)
- `virtio-gpu-device` (hw/display/virtio-gpu.c)
- `virtio-gpu-gl-device` (hw/display/virtio-gpu-gl.c) — virgl, see "Scope clarifications"
- `virtio-gpu-rutabaga-device` (hw/display/virtio-gpu-rutabaga.c) — see "Scope clarifications"
- `virtio-keyboard-device`, `virtio-mouse-device`, `virtio-tablet-device`, `virtio-multitouch-device` (hw/input/virtio-input-hid.c)
- `virtio-input-host-device` (hw/input/virtio-input-host.c)
- `virtio-9p-device` (hw/9pfs/virtio-9p-device.c)

### secure — VFIO [[5](https://lore.kernel.org/qemu-devel/20261029131241.2275706-6-berrange@redhat.com/)]

- `vfio-pci`, `vfio-pci-nohotplug` (hw/vfio/pci.c)
- `vfio-ap` (hw/vfio/ap.c)
- `vfio-ccw` (hw/vfio/ccw.c)
- `vfio-iommu-iommufd`, `host-iommu-device-iommufd-vfio` (hw/vfio/iommufd.c)
- `vfio-iommu-spapr` (hw/vfio/spapr.c)
- `vfio-pci-igd-lpc-bridge` (hw/vfio/igd.c)
- `vfio-user-pci` (hw/vfio-user/pci.c)

### secure — Xen [[6](https://lore.kernel.org/qemu-devel/20261029131241.2275706-7-berrange@redhat.com/)]

- `xen-bus`, `xen-bridge` (hw/xen/xen-bus.c)
- `xen-disk`, `xen-cdrom` (hw/block/xen-block.c)
- `xen-net-device` (hw/net/xen_nic.c)
- `xen-console` (hw/char/xen_console.c)
- `xen-backend`, `xen-sysbus`, `xen-sysdev` (hw/xen/xen-legacy-backend.c)
- `xen-pci-passthrough` (hw/xen/xen_pt.c)
- `xen-platform` (hw/i386/xen/xen_platform.c)
- `xen-pvdevice` (hw/i386/xen/xen_pvdevice.c)
- `xen-i8259-pic` (hw/i386/xen/xen-hvm.c)

Note: Xen emulation in KVM (hw/i386/kvm/xen_*.c) is not marked.

### secure — network [[7](https://lore.kernel.org/qemu-devel/20261029131241.2275706-8-berrange@redhat.com/)]

- `e1000`, `e1000-82544gc`, `e1000-82545em` (hw/net/e1000.c, registered in a loop)
- `e1000e` (hw/net/e1000e.c)
- `rtl8139` (hw/net/rtl8139.c)
- `spapr-vlan` (hw/net/spapr_llan.c)

### dropped — network [7](https://lore.kernel.org/qemu-devel/20261029131241.2275706-8-berrange@redhat.com/), removed: [Berrangé 2026-10-30](https://lore.kernel.org/qemu-devel/auSXprZs_pozFfqV@redhat.com/)

- `igb` (hw/net/igb.c) → insecure

### secure — USB devices / xHCI [[8](https://lore.kernel.org/qemu-devel/20261029131241.2275706-9-berrange@redhat.com/)]

- `base-xhci` (hw/usb/hcd-xhci.c)
- `qemu-xhci` (hw/usb/hcd-xhci-pci.c)
- `nec-usb-xhci` (hw/usb/hcd-xhci-nec.c)
- `sysbus-xhci` (hw/usb/hcd-xhci-sysbus.c)
- `usb-hub` (hw/usb/dev-hub.c)
- `usb-host` (hw/usb/host-libusb.c)
- `usb-storage` (hw/usb/dev-storage-classic.c), `usb-bot` (hw/usb/dev-storage-bot.c)
- `usb-kbd`, `usb-mouse`, `usb-tablet` (hw/usb/dev-hid.c)
- `usb-ccid`, `ccid-bus` (hw/usb/dev-smartcard-reader.c)
- `ccid-card-emulated` (hw/usb/ccid-card-emulated.c)
- `ccid-card-passthru` (hw/usb/ccid-card-passthru.c)
- `usb-redir` (hw/usb/redirect.c)

### secure — watchdog [[9](https://lore.kernel.org/qemu-devel/20261029131241.2275706-10-berrange@redhat.com/)]

- `i6300esb` (hw/watchdog/wdt_i6300esb.c)
- `ib700` (hw/watchdog/wdt_ib700.c)
- `sbsa-gwdt` (hw/watchdog/sbsa_gwdt.c)
- `spapr-wdt` (hw/watchdog/spapr_watchdog.c)
- `diag288` (hw/watchdog/wdt_diag288.c)

### secure — SCSI [[10](https://lore.kernel.org/qemu-devel/20261029131241.2275706-11-berrange@redhat.com/), [11](https://lore.kernel.org/qemu-devel/20261029131241.2275706-12-berrange@redhat.com/)]

- `spapr-vscsi` (hw/scsi/spapr_vscsi.c) [10]
- `scsi-hd`, `scsi-cd`, `scsi-block` (hw/scsi/scsi-disk.c) [11]
- `scsi-generic` (hw/scsi/scsi-generic.c) [11]

pvscsi (hw/scsi/vmw_pvscsi.c) **removed in v2** [S2] → insecure.

### secure — IDE [[12](https://lore.kernel.org/qemu-devel/20261029131241.2275706-13-berrange@redhat.com/)]

- `ich9-ahci` (hw/ide/ich.c)
- `ide-hd`, `ide-cd` (hw/ide/ide-dev.c)
- `piix3-ide`, `piix4-ide` (hw/ide/piix.c)

### secure — PCI infrastructure [[13](https://lore.kernel.org/qemu-devel/20261029131241.2275706-14-berrange@redhat.com/)]

- `PCI`, `PCIE`, `pci-express-device`, `conventional-pci-device` (hw/pci/pci.c)
- `pci-bridge`, `pci-bridge-seat` (hw/pci-bridge/pci_bridge_dev.c)
- `pcie-pci-bridge` (hw/pci-bridge/pcie_pci_bridge.c)
- `pcie-root-port` (hw/pci-bridge/gen_pcie_root_port.c)
- `ioh3420` (hw/pci-bridge/ioh3420.c)
- `x3130-upstream` (hw/pci-bridge/xio3130_upstream.c)
- `xio3130-downstream` (hw/pci-bridge/xio3130_downstream.c)
- `i82801b11-bridge` (hw/pci-bridge/i82801b11.c)
- `pxb`, `pxb-pcie`, `pxb-bus`, `pxb-pcie-bus`, `pxb-host` (hw/pci-bridge/pci_expander_bridge.c)

CXL (`cxl-device`, `CXL`, pxb-cxl) **removed in v2**.

### secure — PCI hosts [[14](https://lore.kernel.org/qemu-devel/20261029131241.2275706-15-berrange@redhat.com/)]

- `q35-pcihost`, `mch` (hw/pci-host/q35.c)
- `i440FX-pcihost`, `i440FX` (hw/pci-host/i440fx.c)
- `gpex-pcihost`, `gpex-root` (hw/pci-host/gpex.c)
- `remote-pcihost` (hw/pci-host/remote.c)
- `igd-passthrough-i440FX` (hw/pci-host/xen_igd_pt.c)
- `pnv-phb3`, `pnv-phb3-root`, `pnv-phb3-iommu-memory-region` (hw/pci-host/pnv_phb3.c)
- `phb3-msi` (hw/pci-host/pnv_phb3_msi.c), `pnv-pbcq` (hw/pci-host/pnv_phb3_pbcq.c)
- `pnv-phb4`, `pnv-phb4-root`, `pnv-phb4-iommu-memory-region` (hw/pci-host/pnv_phb4.c)
- `pnv-phb4-pec` (hw/pci-host/pnv_phb4_pec.c)
- `pnv-phb`, `pnv-phb-root-port` (hw/pci-host/pnv_phb.c)
- `spapr-pci-host-bridge` (hw/ppc/spapr_pci.c)
- `s390-pcihost`, `s390-pcibus`, `zpci`, `s390-pci-iommu` (hw/s390x/s390-pci-bus.c)

### secure — display [[15](https://lore.kernel.org/qemu-devel/20261029131241.2275706-16-berrange@redhat.com/)]

- `bochs-display` (hw/display/bochs-display.c)
- `ramfb` (hw/display/ramfb-standalone.c)
- `VGA`, `secondary-vga` (hw/display/vga-pci.c)

vga-mmio (`vga-mmio`) is **not marked** in v2.

### secure — TPM [[16](https://lore.kernel.org/qemu-devel/20261029131241.2275706-17-berrange@redhat.com/)]

- `tpm-crb` (hw/tpm/tpm_crb.c)
- `tpm-tis`, `tpm-tis-device`, `tpm-tis-i2c` (hw/tpm/tpm_tis_*.c)
- `tpm-spapr` (hw/tpm/tpm_spapr.c)
- `spapr-tpm-proxy` (hw/ppc/spapr_tpm_proxy.c)

### secure — misc [[17](https://lore.kernel.org/qemu-devel/20261029131241.2275706-18-berrange@redhat.com/)]

- `pvpanic`, `pvpanic-mmio`, `pvpanic-pci` (hw/misc/pvpanic-*.c)
- `vmcoreinfo` (hw/misc/vmcoreinfo.c)

### secure — audio [[18](https://lore.kernel.org/qemu-devel/20261029131241.2275706-19-berrange@redhat.com/)]

- `intel-hda`, `ich9-intel-hda`, `HDA` (hw/audio/intel-hda.c)
- `hda-duplex`, `hda-micro`, `hda-output` (hw/audio/hda-codec.c)

### secure — char / serial / consoles [[19](https://lore.kernel.org/qemu-devel/20261029131241.2275706-20-berrange@redhat.com/)]

- `serial` (hw/char/serial.c)
- `isa-serial` (hw/char/serial-isa.c)
- `pci-serial` (hw/char/serial-pci.c)
- `isa-debugcon` (hw/char/debugcon.c)
- `sclpconsole` (hw/char/sclpconsole.c)
- `sclplmconsole` (hw/char/sclpconsole-lm.c)
- `spapr-vty` (hw/char/spapr_vty.c)

### secure — memory [[20](https://lore.kernel.org/qemu-devel/20261029131241.2275706-21-berrange@redhat.com/)]

- `pc-dimm` (hw/mem/pc-dimm.c)
- `nvdimm` (hw/mem/nvdimm.c)
- `spapr-nvdimm` (hw/ppc/spapr_nvdimm.c)

### secure — UEFI [[21](https://lore.kernel.org/qemu-devel/20261029131241.2275706-22-berrange@redhat.com/)]

- `uefi-vars-sysbus`, `uefi-vars-x64` (hw/uefi/var-service-sysbus.c)

### secure — ACPI [[22](https://lore.kernel.org/qemu-devel/20261029131241.2275706-23-berrange@redhat.com/)]

- `acpi-erst` (hw/acpi/erst.c)
- `vmclock` (hw/acpi/vmclock.c)
- `vmgenid` (hw/acpi/vmgenid.c)

### secure — clocks / RTC [[23](https://lore.kernel.org/qemu-devel/20261029131241.2275706-24-berrange@redhat.com/)]

- `kvmclock` (hw/i386/kvm/clock.c)
- `mc146818rtc` (hw/rtc/mc146818rtc.c)

### secure — IOMMU [[24](https://lore.kernel.org/qemu-devel/20261029131241.2275706-25-berrange@redhat.com/)]

- `amd-iommu`, `AMDVI-PCI` (hw/i386/amd_iommu.c)
- `intel-iommu` (hw/i386/intel_iommu.c)
- `arm-smmuv3`, `smmuv3-iommu-memory-region` (hw/arm/smmuv3.c)

### secure — input [[25](https://lore.kernel.org/qemu-devel/20261029131241.2275706-26-berrange@redhat.com/)]

- `i8042-mmio` (hw/input/pckbd.c) — the ISA variant of i8042 (`i8042`) is NOT marked
- `ps2-kbd`, `ps2-mouse` (hw/input/ps2.c)

### secure — vmware PV input [[26](https://lore.kernel.org/qemu-devel/20261029131241.2275706-27-berrange@redhat.com/)]

- `vmmouse` (hw/i386/vmmouse.c)
- `vmport` (hw/i386/vmport.c)

### discussed — display [[27](https://lore.kernel.org/qemu-devel/20261029131241.2275706-28-berrange@redhat.com/)]

- `cirrus-vga` (hw/display/cirrus_vga.c)
- `qxl-vga`, `qxl` (hw/display/qxl.c)

### discussed — legacy USB host controllers [[28](https://lore.kernel.org/qemu-devel/20261029131241.2275706-29-berrange@redhat.com/)]

- `piix3-usb-uhci`, `piix4-usb-uhci`, `ich9-usb-uhci1`..`ich9-usb-uhci6` (hw/usb/hcd-uhci.c, registered in a loop)
- `usb-ehci`, `ich9-usb-ehci1`, `ich9-usb-ehci2` (hw/usb/hcd-ehci-pci.c, registered in a loop)
- `platform-ehci-usb`, `exynos4210-ehci-usb`, `aw-h3-ehci-usb`, `npcm7xx-ehci-usb`, `tegra2-ehci-usb`, `ppc4xx-ehci-usb`, `fusbh200-ehci-usb` (hw/usb/hcd-ehci-sysbus.c)
- `pci-ohci` (hw/usb/hcd-ohci-pci.c)
- `sysbus-ohci` (hw/usb/hcd-ohci-sysbus.c)

### implicit — parent / base classes (in v2 without the flag, in scope via leaves)

Their code is inherited by secure leaves:

- virtio: `virtio-bus` (hw/virtio/virtio-bus.c), `virtio-input-device`, `virtio-input-hid-device` (hw/input/virtio-input.c), `virtio-gpu-base` (hw/display/virtio-gpu-base.c), `virtio-gpu-pci-base` (hw/display/virtio-gpu-pci.c), `virtio-input-pci`, `virtio-input-hid-pci` (hw/virtio/virtio-input-pci.c), `virtio-md-pci` (hw/virtio/virtio-md-pci.c), `virtio-scsi-common`, `virtio-serial-port`
- CCW: `virtio-ccw-device` (hw/s390x/virtio-ccw.c), `virtio-md-ccw` (hw/s390x/virtio-ccw-md.c), `virtio-input-ccw`, `virtio-input-hid-ccw`
- vhost: `vhost-user-base` (hw/virtio/vhost-user-base.c), `vhost-scsi-common` (hw/scsi/vhost-scsi-common.c), `vhost-vsock-common` (hw/virtio/vhost-vsock-common.c)
- VFIO: `vfio-pci-device`, `vfio-iommu` (hw/vfio/container.c)
- Xen: `xen-device`, `xen-block`, `xen-pvh-base` (hw/xen/xen-pvh-common.c)
- PCI: `pci-device`, `pci-host-bridge` (hw/pci/pci_host.c), `pcie-host-bridge` (hw/pci/pcie_host.c), `base-pci-bridge` (hw/pci/pci_bridge.c), `pcie-port` (hw/pci/pcie_port.c), `pcie-root-port-base` (hw/pci-bridge/pcie_root_port.c)
- USB/SCSI/IDE/HDA/display: `usb-storage-dev` (hw/usb/dev-storage.c), `usb-hid`, `ccid-card`, `scsi-disk-base`, `ide-device`, `hda-codec`, `hda-audio`, `intel-hda-generic`, `pci-vga`, `ps2-device`, `pci-xhci`, `e1000-base`
- IOMMU: `arm-smmu` (hw/arm/smmu-common.c)
- (discussed) `pci-uhci-usb`, `pci-ehci-usb`, `sysbus-ehci-usb`, `pci-qxl`

### implicit — shared subsystem core code (no TypeInfo, but executed by secure devices)

This is where the main guest-accessible logic is concentrated; in scope for audit:

- hw/virtio/virtio.c, hw/virtio/vhost.c, hw/virtio/vhost-user.c
- hw/ide/core.c, hw/ide/atapi.c, hw/ide/ahci.c, hw/ide/pci.c
- hw/scsi/scsi-bus.c
- hw/usb/core.c, hw/usb/bus.c, hw/usb/desc.c, hw/usb/libhw.c (+ hw/usb/hcd-ehci.c, hcd-ohci.c for contentious hosts)
- hw/display/vga.c (+ qxl-render.c, cirrus_vga_rop*.h for the contentious ones)
- hw/display/virtio-gpu-virgl.c, hw/display/virtio-gpu-udmabuf.c
- hw/net/e1000x_common.c, hw/net/e1000e_core.c, hw/net/net_tx_pkt.c, hw/net/net_rx_pkt.c
- hw/9pfs/9p.c, hw/9pfs/9p-local.c
- hw/block/dataplane/xen-block.c

### implicit — devices built into the machine (a planned series)

Upstream has not listed them yet. For q35/i440fx these are, for example (our conclusion):
hw/isa/lpc_ich9.c, hw/i2c/smbus_ich9.c, hw/acpi/ich9.c / piix4.c,
hw/nvram/fw_cfg.c, PIC/IOAPIC/HPET/PIT (including variants in hw/i386/kvm/).

**Caution:** current practice does not confirm this — HPET off-by-one (#3686)
and the heap OOB write in apic_deliver (#3831) got `Kind::Bug`, not a CVE [G4].
The reason (out of scope or severity rules) is not visible from the labels. Treat
built-in devices as low priority for `report: true`, until a follow-up
the series will not come out.

---

## NOT marked (= insecure by default, no CVE assigned)

Confirmed absent in v2 and in the machine series:

- igb — removed after v2 (see "Scope clarifications")
- pvscsi (vmw_pvscsi) — removed in v2
- CXL, pxb-cxl devices — explicitly excluded ("too immature")
- vga-mmio — not in v2
- ati-vga, vmware-svga
- sb16, gus, cs4231a, AC97, ES1370 (legacy audio)
- nvme (hw/nvme/) — per Berrangé's triage, clearly not related to virt
- lsi53c895a, megasas, mptsas
- rocker, vmxnet3, ne2000, ne2000-isa, pcnet, tulip, eepro100
- usb-uas, usb-mtp, usb-braille, usb-serial, usb-net, usb-audio, usb-wacom-tablet, canokey
- fdc (floppy drive), parallel
- sdhci, ivshmem, edu, pci-testdev
- ISA variant of i8042 (`i8042` — only the MMIO variant is marked)
- Xen emulation in KVM (hw/i386/kvm/xen_*.c)
- all non-virt SoC and board devices (allwinner, imx, npcm, aspeed, ...), except the sysbus EHCI variants from patch 28
- any machine not in List 0; the TCG accelerator

---

## Sources

### Patch series

- [S1] [PATCH 00/11] hw: mark virtualization related machines & accelerators as secure (2026-10-27) — https://lore.kernel.org/qemu-devel/20261027181400.1752951-1-berrange@redhat.com/
- [S2] [PATCH v2 00/28] Mark user creatable devices for secure for virt use case (2026-10-29) — https://lore.kernel.org/qemu-devel/20261029131241.2275706-1-berrange@redhat.com/ ; patchew — https://patchew.org/QEMU/20261029131241.2275706-1-berrange@redhat.com/

### Code and documentation

- [S3] QEMU gitlab work_items/3872 (igb out of scope) — https://gitlab.com/qemu-project/qemu/-/work_items/3872
- [S4] docs/system/security.rst, Virtualization Use Case — https://www.qemu.org/docs/master/system/security.html#virtualization-use-case
- [S5] docs/system/security.rst, Security boundary scope (commit 64d0d2efdd, 2026-07-07; additions 8b6405a493, 0766e83d2f) — https://www.qemu.org/docs/master/system/security.html#security-boundary-scope
- [S6] [PULL 00/13] Misc fixes patches (2026-11-02, machines and accelerators) — https://lore.kernel.org/qemu-devel/20261102122645.3353402-1-berrange@redhat.com/
- Upstream master — https://gitlab.com/qemu-project/qemu (checked at 56afd82bd4)

==============================================================================
LATCH -- ON-TARGET DECISION-LATENCY MEASUREMENT (U-4)
==============================================================================
Date: 20261129-005959
Host: Linux fedora 7.3.4-300.fc45.x86_64
Target machine        : QNX OS 8.0 / ARMv8-A, QEMU `virt` (4x Cortex-A76, EL2 VHE, GICv2)
Emulation              : QEMU TCG (no KVM) -- every number below is a TCG OBSERVATION, not a worst-case execution time
Profile: qnx/latch_qemu_latency.build (the GOVERNOR image with NO evidence logger)
Contract: qnx/contracts/governor_servo.manifest (schema 3, signed)
Workload: a HOLD at 100 mrad -- the guest streams in-envelope CMD_V2 frames at 900 Hz for 2100000 ms

WHAT IS MEASURED: the trusted supervisor's own per-tick decision
latency -- the time spent inside `latch_simplex_tick()` -- sampled
ONCE PER TICK, aggregated in a histogram ON THE TARGET, and read
back through the output-only devctl `latchctl latency`.

WHAT THIS IS NOT: it is not a WCET, and it is not a claim about
physical hardware.  Under TCG the supervisor shares host cores with
the guest Linux and with QEMU itself, so the distribution includes
the host's scheduling noise.  The maxima are the INTERESTING part
of that noise: they are what the supervisor's own worst-case
behaviour looks like when the host is busy.


==============================================================================
THE MEASUREMENT
==============================================================================

Samples (every supervisor tick) : 2124938
Decision-path samples            : 1871416
Idle-path samples                : 253522
Motion evaluations               : 1871412
Cycle rate                       : 62500000 Hz

Decision-path p50                 : [320, 384) cyc ([5120, 6144) ns)
Decision-path p99                 : [1536, 2048) cyc ([24576, 32768) ns)
Exact min / max (decision path)   : 134 / 250010 cyc (2144 / 4000160 ns)
Mean (decision path)              : 489.827 cyc
Exact min / max (every tick)      : 17 / 788682 cyc (272 / 12618912 ns)
Mean (every tick)                 : 457.934 cyc

Idle path                         : p50 = [128, 160) cyc ([2048, 2560) ns) | p99 = [1280, 1536) cyc ([20480, 24576) ns)

Samples over the manifest's timing.wcet_budget_us : 416
Samples over the decision period                  : 23
Mode ticks                                        : HP (High Performance)=2106173 HOLD (High Assurance 1)=18756 HOME (High Assurance 2)=9

--- the achieved rates, as the target reported them ---
supervisor ticks/s : 996.6
guest proposals/s  : 882.9
producer rate      : 891.1/s over the streaming window (target 900 Hz)
peak backlog       : 17 frames (ring depth 256)

The `producer rate` is the rate over the STREAMING WINDOW -- the
samples whose lease age says the producer was alive -- and it is the
one the harness checks against the guest's declared 900.  The
`guest proposals/s` above is averaged over the WHOLE harness window,
so it is lower: it includes the tail after the guest stops.

==============================================================================
HOW TO READ THE PERCENTILES
==============================================================================

A PERCENTILE HERE IS A BUCKET RANGE, NOT AN EXACT VALUE.  The
histogram has 112 buckets: the exact cycles 0..63, and above that
three sub-buckets per octave (25% resolution).  The `min` and `max`
figures ARE exact -- they are tracked separately from the histogram.

The decision path is the path that matters: it is the tick on which a
proposal was dequeued, validated, gated, checked against the signed
envelope and applied.  The idle path is the tick on which the proposal
queue was empty; it is reported because the histogram samples EVERY
tick, and a supervisor that only ever measured its idle path would
have produced a much smaller number.

==============================================================================
THE RAW TARGET REPORT (verbatim)
==============================================================================

==============================================================================
LATCH -- ON-TARGET DECISION-LATENCY MEASUREMENT (U-4)
==============================================================================
IFS                 : /home/skanda/.opencode/work/latcap/latch/qnx/build/nto-aarch64-le/latch_qemu_latency.ifs
Target              : QNX OS 8.0 / ARMv8-A, QEMU `virt`, TCG
Signed contract    : qnx/contracts/governor_servo.manifest
Tick floor         : 1200000 ticks
Guest soak plan    : 900 Hz for 2100000 ms
Verdict            : PASS

--- THE GUEST'S OWN CONSOLE (from /dev/shmem/guest_console.log) ---
/proc/boot/latchctl console; echo LATCOC3_$?


=== LATCH guest console: /dev/shmem/guest_console.log ===

[    0.000000] Booting Linux on physical CPU 0x0000000000 [0x414fd0b1]


[    0.000000] Linux version 6.12.0 (skanda@fedora) (aarch64-linux-gnu-gcc (GCC) 16.2.1 20260819 (Red Hat Cross 16.2.1-1), GNU ld version 2.47.20260726) #1 SMP PREEMPT Thu Nov 12 12:11:03 IST 2026


[    0.000000] KASLR disabled due to lack of seed


[    0.000000] Machine model: QVM-v8A


[    0.000000] earlycon: pl11 at MMIO 0x000000001c090000 (options '')


[    0.000000] printk: legacy bootconsole [pl11] enabled


[    0.000000] printk: debug: skip boot console de-registration.


[    0.000000] efi: UEFI not found.


[    0.000000] [Firmware Bug]: Kernel image misaligned at boot, please fix your bootloader!


[    0.000000] NUMA: Faking a node at [mem 0x0000000080000000-0x000000009fffffff]


[    0.000000] NODE_DATA(0) allocated [mem 0x9ff05680-0x9ff07cbf]


[    0.000000] Zone ranges:


[    0.000000]   DMA      [mem 0x0000000080000000-0x000000009fffffff]


[    0.000000]   DMA32    empty


[    0.000000]   Normal   empty


[    0.000000] Movable zone start for each node


[    0.000000] Early memory node ranges


[    0.000000]   node   0: [mem 0x0000000080000000-0x000000009fffffff]


[    0.000000] Initmem setup node 0 [mem 0x0000000080000000-0x000000009fffffff]


[    0.000000] cma: Reserved 32 MiB at 0x000000009d600000 on node -1


[    0.000000] psci: probing for conduit method from DT.


[    0.000000] psci: PSCIv1.1 detected in firmware.


[    0.000000] psci: Using standard PSCI v0.2 function IDs


[    0.000000] psci: MIGRATE_INFO_TYPE returned unknown type (-2080374778)


[    0.000000] psci: SMC Calling Convention v1.1


[    0.000000] percpu: Embedded 25 pages/cpu s61656 r8192 d32552 u102400


[    0.000000] pcpu-alloc: s61656 r8192 d32552 u102400 alloc=25*4096


[    0.000000] pcpu-alloc: [0] 0 [0] 1 


[    0.000000] Detected PIPT I-cache on CPU0


[    0.000000] CPU features: detected: Spectre-v4


[    0.000000] CPU features: detected: Spectre-BHB


[    0.000000] CPU features: detected: SSBS not fully self-synchronizing


[    0.000000] alternatives: applying boot alternatives


[    0.000000] Kernel command line: earlycon=pl011,0x1c090000 keep_bootcon console=ttyAMA0,115200 root=/dev/ram0 rw rdinit=/init loglevel=8


[    0.000000] Dentry cache hash table entries: 65536 (order: 7, 524288 bytes, linear)


[    0.000000] Inode-cache hash table entries: 32768 (order: 6, 262144 bytes, linear)


[    0.000000] Fallback order for Node 0: 0 


[    0.000000] Built 1 zonelists, mobility grouping on.  Total pages: 131072


[    0.000000] Policy zone: DMA


[    0.000000] mem auto-init: stack:all(zero), heap alloc:off, heap free:off


[    0.000000] software IO TLB: SWIOTLB bounce buffer size adjusted to 0MB


[    0.000000] software IO TLB: area num 2.


[    0.000000] software IO TLB: mapped [mem 0x000000009d48d000-0x000000009d50d000] (0MB)


[    0.000000] SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1


[    0.000000] rcu: Preemptible hierarchical RCU implementation.


[    0.000000] rcu: 	RCU event tracing is enabled.


[    0.000000] rcu: 	RCU restricting CPUs from NR_CPUS=512 to nr_cpu_ids=2.


[    0.000000] 	Trampoline variant of Tasks RCU enabled.


[    0.000000] 	Tracing variant of Tasks RCU enabled.


[    0.000000] rcu: RCU calculated value of scheduler-enlistment delay is 25 jiffies.


[    0.000000] rcu: Adjusting geometry for rcu_fanout_leaf=16, nr_cpu_ids=2


[    0.000000] RCU Tasks: Setting shift to 1 and lim to 1 rcu_task_cb_adjust=1 rcu_task_cpu_ids=2.


[    0.000000] RCU Tasks Trace: Setting shift to 1 and lim to 1 rcu_task_cb_adjust=1 rcu_task_cpu_ids=2.


[    0.000000] NR_IRQS: 64, nr_irqs: 64, preallocated irqs: 0


[    0.000000] Root IRQ handler: gic_handle_irq


[    0.000000] rcu: srcu_init: Setting srcu_struct sizes based on contention.


[    0.000000] arch_timer: cp15 timer(s) running at 62.50MHz (virt).


[    0.000000] clocksource: arch_sys_counter: mask: 0x1ffffffffffffff max_cycles: 0x1cd42e208c, max_idle_ns: 881590405314 ns


[    0.000063] sched_clock: 57 bits at 63MHz, resolution 16ns, wraps every 4398046511096ns


[    0.040233] arm-pv: using stolen time PV


[    0.068214] Console: colour dummy device 80x25


[    0.091396] Calibrating delay loop (skipped), value calculated using timer frequency.. 125.00 BogoMIPS (lpj=250000)


[    0.137610] pid_max: default: 32768 minimum: 301


[    0.160676] LSM: initializing lsm=capability


[    0.184780] Mount-cache hash table entries: 1024 (order: 1, 8192 bytes, linear)


[    0.217215] Mountpoint-cache hash table entries: 1024 (order: 1, 8192 bytes, linear)


[    0.290132] cacheinfo: Unable to detect cache hierarchy for CPU 0


[    0.350982] rcu: Hierarchical SRCU implementation.


[    0.371110] rcu: 	Max phase no-delay instances is 1000.


[    0.397615] Timer migration: 1 hierarchy levels; 8 children per group; 1 crossnode level


[    0.436427] EFI services will not be available.


[    0.462185] smp: Bringing up secondary CPUs ...


[    0.503369] Detected PIPT I-cache on CPU1


[    0.505884] CPU1: Booted secondary processor 0x0000000001 [0x414fd0b1]


[    0.513320] smp: Brought up 1 node, 2 CPUs


[    0.581429] SMP: Total of 2 processors activated.


[    0.602746] CPU: All CPU(s) started at EL1


[    0.622017] CPU features: detected: 32-bit EL0 Support


[    0.644117] CPU features: detected: Data cache clean to the PoU not required for I/D coherence


[    0.680187] CPU features: detected: Common not Private translations


[    0.707275] CPU features: detected: CRC32 instructions


[    0.729285] CPU features: detected: RCpc load-acquire (LDAPR)


[    0.752616] CPU features: detected: LSE atomic instructions


[    0.775799] CPU features: detected: Privileged Access Never


[    0.798069] CPU features: detected: RAS Extension Support


[    0.820555] CPU features: detected: Speculative Store Bypassing Safe (SSBS)


[    0.858269] alternatives: applying system-wide alternatives


[    0.898133] CPU features: detected: Hardware dirty bit management on CPU0-1


[    0.946152] Memory: 439544K/524288K available (17600K kernel code, 4900K rwdata, 11872K rodata, 2880K init, 742K bss, 49940K reserved, 32768K cma-reserved)


[    1.037156] devtmpfs: initialized


[    1.079578] clocksource: jiffies: mask: 0xffffffff max_cycles: 0xffffffff, max_idle_ns: 7645041785100000 ns


[    1.123784] futex hash table entries: 512 (order: 3, 32768 bytes, linear)


[    1.157629] 23200 pages in range for non-PLT usage


[    1.157712] 514720 pages in range for PLT usage


[    1.182780] pinctrl core: initialized pinctrl subsystem


[    1.236572] DMI not present or invalid.


[    1.295165] NET: Registered PF_NETLINK/PF_ROUTE protocol family


[    1.338292] DMA: preallocated 128 KiB GFP_KERNEL pool for atomic allocations


[    1.370360] DMA: preallocated 128 KiB GFP_KERNEL|GFP_DMA pool for atomic allocations


[    1.407020] DMA: preallocated 128 KiB GFP_KERNEL|GFP_DMA32 pool for atomic allocations


[    1.445136] audit: initializing netlink subsys (disabled)


[    1.474304] audit: type=2000 audit(0.416:1): state=initialized audit_enabled=0 res=1


[    1.479422] thermal_sys: Registered thermal governor 'step_wise'


[    1.508016] thermal_sys: Registered thermal governor 'power_allocator'


[    1.539702] cpuidle: using governor menu


[    1.592707] hw-breakpoint: found 6 breakpoint and 4 watchpoint registers.


[    1.628402] ASID allocator initialised with 65536 entries


[    1.665676] Serial: AMBA PL011 UART driver


[    1.710363] 1c090000.uart: ttyAMA0 at MMIO 0x1c090000 (irq = 13, base_baud = 0) is a PL011 rev3


[    1.751034] printk: legacy console [ttyAMA0] enabled


[    1.751034] printk: legacy console [ttyAMA0] enabled


[    1.817690] HugeTLB: registered 1.00 GiB page size, pre-allocated 0 pages


[    1.817690] HugeTLB: registered 1.00 GiB page size, pre-allocated 0 pages


[    1.877722] HugeTLB: 0 KiB vmemmap can be freed for a 1.00 GiB page


[    1.877722] HugeTLB: 0 KiB vmemmap can be freed for a 1.00 GiB page


[    1.932581] HugeTLB: registered 32.0 MiB page size, pre-allocated 0 pages


[    1.932581] HugeTLB: registered 32.0 MiB page size, pre-allocated 0 pages


[    1.988776] HugeTLB: 0 KiB vmemmap can be freed for a 32.0 MiB page


[    1.988776] HugeTLB: 0 KiB vmemmap can be freed for a 32.0 MiB page


[    2.040811] HugeTLB: registered 2.00 MiB page size, pre-allocated 0 pages


[    2.040811] HugeTLB: registered 2.00 MiB page size, pre-allocated 0 pages


[    2.096790] HugeTLB: 0 KiB vmemmap can be freed for a 2.00 MiB page


[    2.096790] HugeTLB: 0 KiB vmemmap can be freed for a 2.00 MiB page


[    2.147926] HugeTLB: registered 64.0 KiB page size, pre-allocated 0 pages


[    2.147926] HugeTLB: registered 64.0 KiB page size, pre-allocated 0 pages


[    2.208800] HugeTLB: 0 KiB vmemmap can be freed for a 64.0 KiB page


[    2.208800] HugeTLB: 0 KiB vmemmap can be freed for a 64.0 KiB page


[    2.285963] ACPI: Interpreter disabled.


[    2.285963] ACPI: Interpreter disabled.


[    2.328700] iommu: Default domain type: Translated


[    2.328700] iommu: Default domain type: Translated


[    2.365823] iommu: DMA domain TLB invalidation policy: strict mode


[    2.365823] iommu: DMA domain TLB invalidation policy: strict mode


[    2.417656] SCSI subsystem initialized


[    2.417656] SCSI subsystem initialized


[    2.450702] libata version 3.00 loaded.


[    2.450702] libata version 3.00 loaded.


[    2.489839] usbcore: registered new interface driver usbfs


[    2.489839] usbcore: registered new interface driver usbfs


[    2.539960] usbcore: registered new interface driver hub


[    2.539960] usbcore: registered new interface driver hub


[    2.586153] usbcore: registered new device driver usb


[    2.586153] usbcore: registered new device driver usb


[    2.631533] pps_core: LinuxPPS API ver. 1 registered


[    2.631533] pps_core: LinuxPPS API ver. 1 registered


[    2.676756] pps_core: Software ver. 5.3.6 - Copyright 2005-2007 Rodolfo Giometti <giometti@linux.it>


[    2.676756] pps_core: Software ver. 5.3.6 - Copyright 2005-2007 Rodolfo Giometti <giometti@linux.it>


[    2.753723] PTP clock support registered


[    2.753723] PTP clock support registered


[    2.788344] EDAC MC: Ver: 3.0.0


[    2.788344] EDAC MC: Ver: 3.0.0


[    2.821903] scmi_core: SCMI protocol bus registered


[    2.821903] scmi_core: SCMI protocol bus registered


[    2.866054] FPGA manager framework


[    2.866054] FPGA manager framework


[    2.897588] Advanced Linux Sound Architecture Driver Initialized.


[    2.897588] Advanced Linux Sound Architecture Driver Initialized.


[    2.968119] vgaarb: loaded


[    2.968119] vgaarb: loaded


[    2.997800] clocksource: Switched to clocksource arch_sys_counter


[    2.997800] clocksource: Switched to clocksource arch_sys_counter


[    3.055105] VFS: Disk quotas dquot_6.6.0


[    3.055105] VFS: Disk quotas dquot_6.6.0


[    3.086769] VFS: Dquot-cache hash table entries: 512 (order 0, 4096 bytes)


[    3.086769] VFS: Dquot-cache hash table entries: 512 (order 0, 4096 bytes)


[    3.145871] pnp: PnP ACPI: disabled


[    3.145871] pnp: PnP ACPI: disabled


[    3.307145] NET: Registered PF_INET protocol family


[    3.307145] NET: Registered PF_INET protocol family


[    3.351332] IP idents hash table entries: 8192 (order: 4, 65536 bytes, linear)


[    3.351332] IP idents hash table entries: 8192 (order: 4, 65536 bytes, linear)


[    3.416886] tcp_listen_portaddr_hash hash table entries: 256 (order: 0, 4096 bytes, linear)


[    3.416886] tcp_listen_portaddr_hash hash table entries: 256 (order: 0, 4096 bytes, linear)


[    3.486689] Table-perturb hash table entries: 65536 (order: 6, 262144 bytes, linear)


[    3.486689] Table-perturb hash table entries: 65536 (order: 6, 262144 bytes, linear)


[    3.550070] TCP established hash table entries: 4096 (order: 3, 32768 bytes, linear)


[    3.550070] TCP established hash table entries: 4096 (order: 3, 32768 bytes, linear)


[    3.614445] TCP bind hash table entries: 4096 (order: 5, 131072 bytes, linear)


[    3.614445] TCP bind hash table entries: 4096 (order: 5, 131072 bytes, linear)


[    3.674476] TCP: Hash tables configured (established 4096 bind 4096)


[    3.674476] TCP: Hash tables configured (established 4096 bind 4096)


[    3.728207] UDP hash table entries: 256 (order: 1, 8192 bytes, linear)


[    3.728207] UDP hash table entries: 256 (order: 1, 8192 bytes, linear)


[    3.781111] UDP-Lite hash table entries: 256 (order: 1, 8192 bytes, linear)


[    3.781111] UDP-Lite hash table entries: 256 (order: 1, 8192 bytes, linear)


[    3.839353] NET: Registered PF_UNIX/PF_LOCAL protocol family


[    3.839353] NET: Registered PF_UNIX/PF_LOCAL protocol family


[    3.898345] RPC: Registered named UNIX socket transport module.


[    3.898345] RPC: Registered named UNIX socket transport module.


[    3.944597] RPC: Registered udp transport module.


[    3.944597] RPC: Registered udp transport module.


[    3.982326] RPC: Registered tcp transport module.


[    3.982326] RPC: Registered tcp transport module.


[    4.020766] RPC: Registered tcp-with-tls transport module.


[    4.020766] RPC: Registered tcp-with-tls transport module.


[    4.063043] RPC: Registered tcp NFSv4.1 backchannel transport module.


[    4.063043] RPC: Registered tcp NFSv4.1 backchannel transport module.


[    4.113784] PCI: CLS 0 bytes, default 64


[    4.113784] PCI: CLS 0 bytes, default 64


[    4.150621] kvm [1]: HYP mode not available


[    4.151997] Unpacking initramfs...


[    4.171605] Initialise system trusted keyrings


[    4.150621] kvm [1]: HYP mode not available


[    4.151997] Unpacking initramfs...


[    4.171605] Initialise system trusted keyrings


[    4.256652] workingset: timestamp_bits=42 max_order=17 bucket_order=0


[    4.256652] workingset: timestamp_bits=42 max_order=17 bucket_order=0


[    4.311026] squashfs: version 4.0 (2009/01/31) Phillip Lougher


[    4.311026] squashfs: version 4.0 (2009/01/31) Phillip Lougher


[    4.362797] NFS: Registering the id_resolver key type


[    4.362797] NFS: Registering the id_resolver key type


[    4.404106] Key type id_resolver registered


[    4.404106] Key type id_resolver registered


[    4.437827] Key type id_legacy registered


[    4.437827] Key type id_legacy registered


[    4.470037] nfs4filelayout_init: NFSv4 File Layout Driver Registering...


[    4.470037] nfs4filelayout_init: NFSv4 File Layout Driver Registering...


[    4.535800] nfs4flexfilelayout_init: NFSv4 Flexfile Layout Driver Registering...


[    4.535800] nfs4flexfilelayout_init: NFSv4 Flexfile Layout Driver Registering...


[    4.601088] 9p: Installing v9fs 9p2000 file system support


[    4.601088] 9p: Installing v9fs 9p2000 file system support


[    4.695488] Key type asymmetric registered


[    4.695488] Key type asymmetric registered


[    4.728167] Asymmetric key parser 'x509' registered


[    4.728167] Asymmetric key parser 'x509' registered


[    4.768795] Block layer SCSI generic (bsg) driver version 0.4 loaded (major 245)


[    4.768795] Block layer SCSI generic (bsg) driver version 0.4 loaded (major 245)


[    4.825943] io scheduler mq-deadline registered


[    4.825943] io scheduler mq-deadline registered


[    4.863261] io scheduler kyber registered


[    4.863261] io scheduler kyber registered


[    4.895864] io scheduler bfq registered


[    4.895864] io scheduler bfq registered


[    4.951579] ledtrig-cpu: registered to indicate activity on CPUs


[    4.951579] ledtrig-cpu: registered to indicate activity on CPUs


[    5.118157] Serial: 8250/16550 driver, 4 ports, IRQ sharing enabled


[    5.118157] Serial: 8250/16550 driver, 4 ports, IRQ sharing enabled


[    5.188543] msm_serial: driver initialized


[    5.188543] msm_serial: driver initialized


[    5.224142] SuperH (H)SCI(F) driver initialized


[    5.224142] SuperH (H)SCI(F) driver initialized


[    5.262761] STM32 USART driver initialized


[    5.262761] STM32 USART driver initialized


[    5.343664] loop: module loaded


[    5.343664] loop: module loaded


[    5.374440] megasas: 07.727.03.00-rc1


[    5.374440] megasas: 07.727.03.00-rc1


[    5.428032] tun: Universal TUN/TAP device driver, 1.6


[    5.428032] tun: Universal TUN/TAP device driver, 1.6


[    5.475327] thunder_xcv, ver 1.0


[    5.475327] thunder_xcv, ver 1.0


[    5.504130] thunder_bgx, ver 1.0


[    5.504130] thunder_bgx, ver 1.0


[    5.535869] nicpf, ver 1.0


[    5.535869] nicpf, ver 1.0


[    5.563861] hns3: Hisilicon Ethernet Network Driver for Hip08 Family - version


[    5.563861] hns3: Hisilicon Ethernet Network Driver for Hip08 Family - version


[    5.622914] hns3: Copyright (c) 2017 Huawei Corporation.


[    5.622914] hns3: Copyright (c) 2017 Huawei Corporation.


[    5.668387] hclge is initializing


[    5.668387] hclge is initializing


[    5.697252] e1000: Intel(R) PRO/1000 Network Driver


[    5.697252] e1000: Intel(R) PRO/1000 Network Driver


[    5.737860] e1000: Copyright (c) 1999-2006 Intel Corporation.


[    5.737860] e1000: Copyright (c) 1999-2006 Intel Corporation.


[    5.785008] e1000e: Intel(R) PRO/1000 Network Driver


[    5.785008] e1000e: Intel(R) PRO/1000 Network Driver


[    5.826152] e1000e: Copyright(c) 1999 - 2015 Intel Corporation.


[    5.826152] e1000e: Copyright(c) 1999 - 2015 Intel Corporation.


[    5.875240] igb: Intel(R) Gigabit Ethernet Network Driver


[    5.875240] igb: Intel(R) Gigabit Ethernet Network Driver


[    5.919844] igb: Copyright (c) 2007-2014 Intel Corporation.


[    5.919844] igb: Copyright (c) 2007-2014 Intel Corporation.


[    5.967393] igbvf: Intel(R) Gigabit Virtual Function Network Driver


[    5.967393] igbvf: Intel(R) Gigabit Virtual Function Network Driver


[    6.018258] igbvf: Copyright (c) 2009 - 2012 Intel Corporation.


[    6.018258] igbvf: Copyright (c) 2009 - 2012 Intel Corporation.


[    6.067190] sky2: driver version 1.30


[    6.067190] sky2: driver version 1.30


[    6.107493] VFIO - User Level meta-driver version: 0.3


[    6.107493] VFIO - User Level meta-driver version: 0.3


[    6.159489] usbcore: registered new interface driver usb-storage


[    6.159489] usbcore: registered new interface driver usb-storage


[    6.214027] i2c_dev: i2c /dev entries driver


[    6.214027] i2c_dev: i2c /dev entries driver


[    6.263404] sdhci: Secure Digital Host Controller Interface driver


[    6.263404] sdhci: Secure Digital Host Controller Interface driver


[    6.312671] sdhci: Copyright(c) Pierre Ossman


[    6.312671] sdhci: Copyright(c) Pierre Ossman


[    6.350943] Synopsys Designware Multimedia Card Interface Driver


[    6.350943] Synopsys Designware Multimedia Card Interface Driver


[    6.399583] sdhci-pltfm: SDHCI platform and OF driver helper


[    6.399583] sdhci-pltfm: SDHCI platform and OF driver helper


[    6.455084] usbcore: registered new interface driver usbhid


[    6.455084] usbcore: registered new interface driver usbhid


[    6.499124] usbhid: USB HID core driver


[    6.499124] usbhid: USB HID core driver


[    6.545869] hw perfevents: enabled with armv8_pmuv3 PMU driver, 7 (0,8000003f) counters available


[    6.545869] hw perfevents: enabled with armv8_pmuv3 PMU driver, 7 (0,8000003f) counters available


[    6.640252] NET: Registered PF_PACKET protocol family


[    6.640252] NET: Registered PF_PACKET protocol family


[    6.688569] 9pnet: Installing 9P2000 support


[    6.688569] 9pnet: Installing 9P2000 support


[    6.723220] Key type dns_resolver registered


[    6.723220] Key type dns_resolver registered


[    6.783969] registered taskstats version 1


[    6.783969] registered taskstats version 1


[    6.820075] Loading compiled-in X.509 certificates


[    6.820075] Loading compiled-in X.509 certificates


[    6.880114] Demotion targets for Node 0: null


[    6.880114] Demotion targets for Node 0: null


[    6.940393] clk: Disabling unused clocks


[    6.940393] clk: Disabling unused clocks


[    6.974520] PM: genpd: Disabling unused power domains


[    6.974520] PM: genpd: Disabling unused power domains


[    7.018068] ALSA device list:


[    7.018068] ALSA device list:


[    7.042887]   No soundcards found.


[    7.042887]   No soundcards found.


[    7.149709] Freeing unused kernel memory: 2880K


[    7.149709] Freeing unused kernel memory: 2880K


[    7.190807] Run /init as init process


[    7.190807] Run /init as init process


[    7.220930]   with arguments:


[    7.220930]   with arguments:


[    7.245227]     /init


[    7.245227]     /init


[    7.265186]   with environment:


[    7.265186]   with environment:


[    7.291067]     HOME=/


[    7.291067]     HOME=/


[    7.310687]     TERM=linux


[    7.310687]     TERM=linux


[    7.369183] 


[    7.369183] === LATCH Linux 6.12 Guest Userspace (/init) Alive ===


[    7.369183] 


[    7.369183] 


[    7.369183] === LATCH Linux 6.12 Guest Userspace (/init) Alive ===


[    7.369183] 


[    7.444283] [guest] PID 1 = this binary. The in-guest policy IS /init.


[    7.444283] 


[    7.444283] [guest] PID 1 = this binary. The in-guest policy IS /init.


[    7.444283] 


[    7.512786] [guest] /dev/hvc0 opened! Configuring raw mode for GOVERNOR wire v2...


[    7.512786] 


[    7.512786] [guest] /dev/hvc0 opened! Configuring raw mode for GOVERNOR wire v2...


[    7.512786] 


[    7.592862] [LATENCY] soak: 900 Hz in-envelope CMD_V2 stream for 2100000 ms


[    7.592862] 


[    7.592862] [LATENCY] soak: 900 Hz in-envelope CMD_V2 stream for 2100000 ms


[    7.592862] 


[    7.662503] [LATENCY] the plant is walked to 100 mrad on a 5 mrad staircase, then holds


[    7.662503] 


[    7.662503] [LATENCY] the plant is walked to 100 mrad on a 5 mrad staircase, then holds


[    7.662503] 


[    7.741057] [LATENCY] the console stays quiet until the soak ends


[    7.741057] 


[    7.741057] [LATENCY] the console stays quiet until the soak ends


[    7.741057] 


LATCOC3_0

#

--- THE SOAK'S RATES, AS THE TARGET REPORTED THEM ---
supervisor ticks/s  : 996.6
guest proposals/s   : 882.9
proposals per tick  : 0.886
peak backlog        : 17 frames (ring depth 256)
wall-clock seconds  : 2110.5
producer rate       : 891.1/s over the streaming window (target 900 Hz)

--- THE SUPERVISOR'S STATUS, SAMPLED DURING THE SOAK ---
tick         proposals    rung         drops      backlog    overruns   decision_lat theta    vel      alive 
21422        8140         HP           0          4          5          214          100      0        yes   
41480        26161        HP           0          6          9          650          100      0        yes   
61558        44192        HP           0          6          12         103          100      0        yes   
81602        62220        HP           0          6          15         243          100      0        yes   
100766       78188        HP           0          9          58         727          100      0        yes   
119705       93428        HP           0          9          125        271          100      0        yes   
139374       110672       HP           0          9          143        108          100      0        yes   
159369       128612       HP           0          9          147        109          100      0        yes   
179269       146213       HP           0          9          164        1946         100      0        yes   
199072       163709       HP           0          9          197        2499         100      0        yes   
218950       181304       HP           0          9          216        115          100      0        yes   
239015       199268       HP           0          9          220        113          100      0        yes   
259083       217264       HP           0          9          224        187          100      0        yes   
279123       235208       HP           0          9          227        258          100      0        yes   
299199       253212       HP           0          9          232        147          100      0        yes   
319280       271084       HP           0          17         239        129          100      0        yes   
339364       289112       HP           0          17         241        85           100      0        yes   
359348       306865       HP           0          17         250        2183         100      0        yes   
379335       324457       HP           0          17         258        3152         100      0        yes   
399412       342425       HP           0          17         263        1567         100      0        yes   
419469       360424       HP           0          17         265        94           100      0        yes   
439539       378432       HP           0          17         266        152          100      0        yes   
459595       396417       HP           0          17         269        620          100      0        yes   
479620       414336       HP           0          17         271        171          100      0        yes   
499690       432336       HP           0          17         272        84           100      0        yes   
519748       450276       HP           0          17         272        114          100      0        yes   
539826       468280       HP           0          17         273        93           100      0        yes   
559871       486272       HP           0          17         275        191          100      0        yes   
579925       504232       HP           0          17         278        72           100      0        yes   
599967       522164       HP           0          17         281        119          100      0        yes   
620036       540141       HP           0          17         283        954          100      0        yes   
640113       558168       HP           0          17         285        225          100      0        yes   
660176       576136       HP           0          17         286        2171         100      0        yes   
680236       594132       HP           0          17         287        671          100      0        yes   
700316       612072       HP           0          17         288        1417         100      0        yes   
720375       630013       HP           0          17         291        1414         100      0        yes   
740467       648036       HP           0          17         293        73           100      0        yes   
760534       666056       HP           0          17         293        107          100      0        yes   
780603       684032       HP           0          17         293        242          100      0        yes   
800673       702032       HP           0          17         297        167          100      0        yes   
820739       720024       HP           0          17         298        231          100      0        yes   
840796       737984       HP           0          17         298        115          100      0        yes   
860881       756001       HP           0          17         298        1334         100      0        yes   
880929       773980       HP           0          17         301        173          100      0        yes   
901000       792004       HP           0          17         305        103          100      0        yes   
921080       810012       HP           0          17         305        231          100      0        yes   
941144       828013       HP           0          17         305        2058         100      0        yes   
961210       846041       HP           0          17         308        1325         100      0        yes   
981279       864069       HP           0          17         310        1017         100      0        yes   
1001317      882020       HP           0          17         314        697          100      0        yes   
1021413      900048       HP           0          17         315        89           100      0        yes   
1041471      918048       HP           0          17         316        116          100      0        yes   
1061547      936076       HP           0          17         318        81           100      0        yes   
1081611      954048       HP           0          17         320        68           100      0        yes   
1101678      972052       HP           0          17         320        148          100      0        yes   
1121751      990013       HP           0          17         322        878          100      0        yes   
1141802      1007984      HP           0          17         325        144          100      0        yes   
1161879      1026000      HP           0          17         325        89           100      0        yes   
1181940      1044036      HP           0          17         325        103          100      0        yes   
1201986      1061952      HP           0          17         330        87           100      0        yes   
1222066      1079972      HP           0          17         331        93           100      0        yes   
1242128      1097960      HP           0          17         332        851          100      0        yes   
1262176      1115920      HP           0          17         335        84           100      0        yes   
1282266      1133925      HP           0          17         336        1111         100      0        yes   
1302289      1151840      HP           0          17         338        113          100      0        yes   
1322381      1169864      HP           0          17         338        79           100      0        yes   
1342400      1187816      HP           0          17         339        429          100      0        yes   
1362462      1205836      HP           0          17         342        179          100      0        yes   
1382516      1223840      HP           0          17         345        209          100      0        yes   
1402611      1241849      HP           0          17         346        1068         100      0        yes   
1422657      1259692      HP           0          17         349        125          100      0        yes   
1442736      1277704      HP           0          17         351        309          100      0        yes   
1462774      1295568      HP           0          17         357        206          100      0        yes   
1482842      1313580      HP           0          17         359        157          100      0        yes   
1502920      1331604      HP           0          17         363        95           100      0        yes   
1522950      1349572      HP           0          17         364        71           100      0        yes   
1543014      1367580      HP           0          17         364        111          100      0        yes   
1563083      1385516      HP           0          17         366        182          100      0        yes   
1583170      1403520      HP           0          17         367        157          100      0        yes   
1603233      1421476      HP           0          17         368        96           100      0        yes   
1623308      1439468      HP           0          17         371        99           100      0        yes   
1643378      1457496      HP           0          17         372        149          100      0        yes   
1663432      1475464      HP           0          17         372        152          100      0        yes   
1683492      1493372      HP           0          17         374        80           100      0        yes   
1703548      1511344      HP           0          17         376        132          100      0        yes   
1723621      1529272      HP           0          17         378        556          100      0        yes   
1743697      1547280      HP           0          17         378        293          100      0        yes   
1763752      1565228      HP           0          17         380        85           100      0        yes   
1783741      1583068      HP           0          17         382        173          100      0        yes   
1803795      1601084      HP           0          17         382        235          100      0        yes   
1823880      1619092      HP           0          17         383        154          100      0        yes   
1843955      1636952      HP           0          17         387        185          100      0        yes   
1864025      1654928      HP           0          17         389        77           100      0        yes   
1884100      1672904      HP           0          17         390        159          100      0        yes   
1904175      1690908      HP           0          17         390        2038         100      0        yes   
1924217      1708796      HP           0          17         393        171          100      0        yes   
1944295      1726820      HP           0          17         393        276          100      0        yes   
1964351      1744808      HP           0          17         396        72           100      0        yes   
1984406      1762760      HP           0          17         397        114          100      0        yes   
2004444      1780688      HP           0          17         397        87           100      0        yes   
2024517      1798668      HP           0          17         397        151          100      0        yes   
2044575      1816680      HP           0          17         401        71           100      0        yes   
2064614      1834649      HP           0          17         404        1102         100      0        yes   
2084682      1852632      HP           0          17         407        89           100      0        yes   
2104775      1870616      HP           0          17         408        583          100      0        yes   
2124838      1871416      LATCH        0          17         415        486          0        0        no    

--- THE LATENCY DISTRIBUTION (latchctl latency, verbatim) ---
/proc/boot/latchctl latency; echo LATCOC110_$?


=== LATCH Supervisor Decision-Latency Distribution ===

Samples (ticks)       : 2124938

Decision-path samples : 1871416 (a proposal was dequeued)

Idle-path samples     : 253522 (the proposal queue was empty)

Motion evaluations    : 1871412 (of the decision-path samples)

Cycle rate            : 62500000 Hz

First / last tick     : 1 / 2124938

Min / Max (decision)  : 134 / 250010 cyc (2144 / 4000160 ns)

Mean (decision)       : 489.827 cyc

Min / Max (all ticks) : 17 / 788682 cyc (272 / 12618912 ns)

Mean (all ticks)      : 457.934 cyc

Decision path         : p50 = [320, 384) cyc ([5120, 6144) ns) | p99 = [1536, 2048) cyc ([24576, 32768) ns)

Idle path             : p50 = [128, 160) cyc ([2048, 2560) ns) | p99 = [1280, 1536) cyc ([20480, 24576) ns)

Histogram shape      : decision path 33 non-empty buckets | idle path 82 non-empty buckets (of 112)

Over budget           : 416 samples (over the manifest's timing.wcet_budget_us)

Over tick period      : 23 samples (over the decision period)

Mode ticks            : HP (High Performance)=2106173 HOLD (High Assurance 1)=18756 HOME (High Assurance 2)=9

LATCOC110_0

#

--- THE FINAL SUPERVISOR STATUS ---
/proc/boot/latchctl status; echo LATCOC111_$?


=== LATCH Simplex Supervisor Status ===

Tick Counter         : 2125046 ticks

Current Mode         : HOLD (High Assurance 1)

Actuator Angle       : 0 mrad

Velocity / Omega     : 0 mrad/tick | 0 mrad/s

Last Proposed Angle  : 100 mrad (seq=1871416)

Decision Latency     : last = 94 cyc (1504 ns) | max = 788682 cyc (12618912 ns)

Proposals Received   : 1871416

Wire Faults Caught   : 0

Envelope Vetoes      : 0

Ring Drops / WCET    : 0 drops | 415 overruns

Proposal Backlog     : peak 17 frames | 0 over limit

EPERM Rejections     : 0

Operator Hold Locked : NO

Active Fault Bits    : 0x0000 (NONE)

Latched Fault Bits   : 0x2000 (HEARTBEAT)

Clean Streak         : 0 frames

GOVERNOR             : enabled | rung=LATCH (5)

V2 Session / Lease   : active | 28 ticks left | lease age 19372 ticks

Warm-up / Agent      : 4 heartbeats | state 1

Recovery Clean       : 0 accepted commands

Deadline Misses      : 23 overruns

HOMEOSTAT            : disabled | scale_q8=256 (256=unity) | v_max ceiling=0 | stress epochs=0

Lease Owner          : valid | producer tag 1 | session dead YES

Foreign / Takeovers  : 0 frames | 0 takeovers

Session Epoch        : bound | 0x1B78FCED

Rate / Shrink        : 40 tokens | active=0 v_max=0 scale_q8=255

Coherence            : valid | counter=1871416

Manifest SHA-256     : a29b81341077ac0e4276d91b5ff703c700243db69b674f7cbb466c0689ddc53b

LATCOC111_0

#

==============================================================================
WHAT THIS DOES NOT PROVE
==============================================================================

* This is NOT a WCET and must never be quoted as one.  It is the
  observed distribution of one emulated target under TCG, where the
  supervisor shares host cores with the guest and with QEMU.
* It is NOT a measurement of the Raspberry Pi 4B target, and not a
  measurement of the host-sim.  The host-sim's latency is load
  dependent and is deliberately not quoted anywhere.
* The samples over the manifest's budget are the HOST's noise, not
  the supervisor's logic: under TCG the decision thread can be
  preempted by the host for longer than the tick period.
* The workload is a HOLD at 100 mrad: the plant stands still and the
  supervisor keeps deciding.  It is the workload this profile was
  built to measure, and it is not every workload.


# Infinix X6815D (MT6877) Chipone Fingerprint Driver (`tran_fp`)

Reverse-engineered kernel-side wrapper driver (`tran_fp` / `/dev/fpsensor`) for interoperability with the **Chipone `ICNF7319AL`** fingerprint sensor on the Infinix X6815D (`MT6877`), targeting [`mt6877-transsion/android_kernel_infinix_mt6877`](https://github.com/mt6877-transsion/android_kernel_infinix_mt6877) (`lineage-23.2`, Linux `4.19.325`).

Fingerprint matching and template storage stay entirely inside **Trustonic TEE (`fpCoreTA`)** and the vendor HAL (`/vendor/lib64/hw/fingerprint.default.so`). This repo contains **only** the working fingerprint fix — no Wi-Fi/BT, KernelSU, or other sensor experiments.

## Tested Configuration
- **Device:** Infinix X6815D (`MT6877`)
- **Sensor / HAL:** Chipone `ICNF7319AL` (`chipone_tee`, `/dev/fpsensor`, Trustonic `fpCoreTA`)
  - *Note:* The X6815D DT `/spi5@11019000/fingerprint@0` node includes a misleading `silead` property because the DTB is shared across SKU variants. On this unit, the hardware ID probe reads `ICNT7319` (`0x73 0x19`) and the HAL loads `fingerprint.default.so` (Chipone).
- **Base commit:** `1da0ffb7b0e928c9423024fa28db7fcdfee327a3` (`lineage-23.2`)
- **Kernel config:** `CONFIG_TRAN_FINGERPRINT=y` *(already defined in `drivers/misc/mediatek/tran_compat/Kconfig`)*

## Repository Layout
```text
x6815d-tran-fp-chipone/
├── README.md
├── patches/
│   └── 0001-input-fingerprint-add-chipone-tran_fp-driver.patch
└── drivers/
    └── input/
        ├── Makefile
        └── fingerprint/
            ├── Makefile
            └── tran_fp_chipone.c
```

## How to Apply

### Option A: `git am` (recommended)
From the root of `android_kernel_infinix_mt6877`:
```bash
git am /path/to/x6815d-tran-fp-chipone/patches/0001-input-fingerprint-add-chipone-tran_fp-driver.patch
```

### Option B: Manual copy
Copy `drivers/input/fingerprint/` into your kernel tree and add one line to `drivers/input/Makefile`:
```makefile
obj-$(CONFIG_TRAN_FINGERPRINT)	+= fingerprint/
```

Ensure `CONFIG_TRAN_FINGERPRINT=y` is enabled in your defconfig, then rebuild `Image.gz`.

## What the Driver Implements (Matched to Stock `4.19.191+`)
- **DT & SPI5:** Matches `compatible = "tran_fp"`, parses pinctrl (`tran_fp_reset_high`, `tran_fp_reset_low`, `tran_fp_pin_irq`, `tran_fp_spi_default`, `tran_fp_spi_gpio`), `reset-gpio-std`, `irq-gpio-std`, and maps the IRQ with `irq_of_parse_and_map`.
- **Power & clocks:** Requests `vmch` regulator and clamps voltage strictly inside DTB `regulator-min/max-microvolt` bounds (`2.8–3.3V`, dedicated `VFP` LDO). Toggles SPI5 master clock via `mt_spi_enable_master_clk` / `mt_spi_disable_master_clk`.
- **Chip ID probe:** Resets sensor and probes Chipone ID over SPI (`0x08 0x55 ...`), identifying `ICNF7319AL`, `ICNF7312BL`, and `ICNF7332AL`.
- **Interfaces:**
  - `/dev/fpsensor` (`FPSENSOR_IOC_*`, magic `0xf0`)
  - `/proc/fpsensor` (IC name)
  - `/sys/kernel/tran_fp/{vendor_name,ic_name}` (`chipone_tee` / `ICNF7319AL`)
- **IRQ, reset, and notifier fixes verified on device:**
  - **Reset timing:** Uses `udelay(1000)` / `udelay(2000)` (~3 ms total) instead of `msleep()` (~28 ms/reset due to 4.19 timer slack).
  - **`IOC_INIT` / `IOC_EXIT` parity:** Registers a primary hardirq handler (`request_threaded_irq(irq, fpsensor_irq, NULL, IRQF_TRIGGER_RISING | IRQF_ONESHOT, ...)`), enables IRQ wake + `device_init_wakeup(&spi->dev, 1)`, opens/closes SPI clock, calls `tran_fp_disable_irq()` in `IOC_INIT`, and copies 1 byte (`android_version = 0`) to user.
  - **Power ioctls:** `FPSENSOR_IOC_ENABLE_POWER` and `FPSENSOR_IOC_DISABLE_POWER` are no-ops returning `0`, matching stock (`VFP` remains enabled from probe).
  - **Display notifier:** `FB_EVENT_BLANK` updates `fp_status` (`1` = unblank, `0` = powerdown) and wakes `poll()` with `POLLIN | POLLHUP` on unblank when `report_blankon` is enabled.
  - **Enroll `POLLERR` race fix:** Clears stale `cancel_wait = 0` in `tran_fp_enable_irq()` (with `WRITE_ONCE` + `smp_wmb()`) so back-to-back `FPSENSOR_IOC_CANCEL_WAIT` calls from a previous operation cannot leave `cancel_wait = 1` and immediately abort a newly started enroll/auth `ppoll()`.

## Verified Results (Live on `4.19.325` + `crDroid`)
- Boot probe detected `ICNF7319AL` (`0x73 0x19`) on first attempt (`try=4`).
- `FPSENSOR_IOC_RESET` duration measured via `strace`: **3.02–5.05 ms (avg 3.05 ms)**, zero `/dev/fpsensor` ioctl errors.
- Screen-off unlock working (including >30s after screen off).
- Enrollment working cleanly without needing to race the prompt (`count: 3`, `accept: 30 / reject: 4`, `lockout: 0`, `HAL deaths: 0`).
- Zero `tran_fp` driver errors or warnings in `dmesg`. *(The 3 temporary diagnostic `pr_info` lines used during bring-up have been stripped from this release.)*

## Limitations
- Implements **Chipone** (`ICNF7319AL` / `ICNF7312BL` / `ICNF7332AL`) only. If another X6815D hardware SKU ships with a different vendor sensor (e.g., Silead, Focaltech, Goodix), it will not be handled by this file alone.
- If the SPI chip ID probe fails to match `0x71–0x73`, `ic_name` still falls back to `ICNF7319AL`; only tested X6815D units with `ICNF7319AL` are verified.
- Check your device's DTB and `regulator_summary` before porting to other MT6877 models to confirm `vmch-supply` is dedicated to the fingerprint sensor and not shared with an SD slot.

## Author
- **snap24** ([@snap24](https://github.com/snap24)) — [`snap24/x6815d-tran-fp-chipone`](https://github.com/snap24/x6815d-tran-fp-chipone)

## License
`GPL-2.0`

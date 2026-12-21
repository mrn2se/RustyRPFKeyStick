# RP2350 Secure Boot and OTP Lockdown — Implementation Guide

> **Just trying the project out?** You do not need anything on this page:
> follow [QUICKSTART.md](./QUICKSTART.md).  The steps below are for
> hardening a device and most of them are **irreversible**.  After secure
> boot is enabled, the board runs only signed firmware: `flash_usb.sh`,
> `build_uf2.sh` and unsigned builds no longer start on it.

## Overview

Two independent secrets protect a production key:

1. **The firmware signing key** (`keys/signing-key.pem`, off-device). With
   secure boot enabled, the RP2350 boot ROM only runs firmware whose
   secp256k1 signature matches the public key hash stored in OTP.
2. **The device master key** (on-device, OTP page 8). The production firmware
   generates it on its first boot and writes it to OTP rows 0x200–0x20F (plus
   anti-PVC chaff in 0x220–0x22F, see `src/otp_key.rs`). It encrypts the
   credential storage in flash with AES-256-GCM.

Neither the firmware nor the boot ROM locks anything permanently on its own.
The firmware only applies a *volatile* soft lock (`SW_LOCK8`) after reading
the master key; every reset clears it. **Until the steps below are done, anyone
with USB access can enter BOOTSEL and read the master key with `picotool`.**

The master key is only protected when **all three** lockdown steps are done:

| Step | Blocks |
|------|--------|
| Page lock for OTP page 8 (`lock_key_page.sh`) | Reading the key via BOOTSEL/picotool and from Non-secure code |
| Secure boot + unused key slots invalidated (`provision_otp.sh --enable-secure-boot`) | Running own firmware, which could read the key (firmware has Secure read access) |
| Debug disable (`provision_otp.sh --disable-debug`) | Reading OTP, RAM (the unlocked key copy) or flash over SWD |

---

## Prerequisites

| Tool | Location | Purpose |
|------|----------|---------|
| OpenSSL ≥ 3.x | system | secp256k1 key generation |
| `picotool` ≥ 2.2 | `~/.pico-sdk/picotool/` or PATH | `seal`, `otp`, `load` |
| `probe-rs` | cargo bin | SWD flashing (until debug is disabled) |

`picotool` is installed by the **Raspberry Pi Pico VS Code extension** at
`~/.pico-sdk/picotool/<version>/picotool/picotool`. All scripts find it
there automatically.

Every OTP step needs the device in **BOOTSEL** mode: hold BOOTSEL, plug in
USB, release BOOTSEL. The scripts check this before writing anything.

The scripts address exactly one RP2350 in BOOTSEL (USB `2e8a:000f`) by bus
and address, so other Raspberry Pi devices on USB cannot be hit by mistake.
They refuse to run if several RP2350s are in BOOTSEL. On systems without
Linux sysfs, or to choose a device yourself, set `PICOTOOL_BUS` and
`PICOTOOL_ADDRESS` (see `lsusb`).

---

## Production Order (per device)

Every step marked ⚠️ is irreversible. Do them in this order; each step
assumes the previous ones worked.

### Step 1 — Generate the signing keypair (once per key authority)

```bash
bash scripts/gen_signing_keys.sh
```

Creates:
- `keys/signing-key.pem` — secp256k1 private key (**KEEP SECRET**)
- `keys/signing-key-public.pem` — public key (safe to share)
- `keys/signing-key-fingerprint.txt` — SHA-256 of the DER public key

> ⚠️ **Back up `keys/signing-key.pem` to offline encrypted storage
> immediately.** Without it you cannot update firmware on provisioned devices.
> `keys/` is .gitignored and will never be committed.

### Step 2 — Build and seal the firmware

```bash
DEFMT_LOG=off cargo build --release   # no dev features, no debug log
bash scripts/seal_firmware.sh
```

Without `DEFMT_LOG=off` the firmware logs requests, including CTAP messages, to
a debug probe.

Produces:
- `dist/rusty_rpf_key_stick-signed.elf` — the signed+hashed ELF to flash
- `dist/otp.json` — boot key hash rows to burn once per device
- `dist/rusty_rpf_key_stick-signed.elf.sha256` — checksum record

Never use `dev-mode` or `automatic_user_approval` for a production image.
`button_active_low` and the `BUTTON_*` build variables (see README) only
select the button wiring and are fine.  They are part of the signed image,
so the button pin cannot be changed without flashing a new signed build.

### Step 3 — Flash, first boot, functional test

```bash
bash scripts/flash_signed.sh            # SWD
bash scripts/flash_signed.sh --bootsel  # or USB BOOTSEL
```

⚠️ The **first boot writes the device master key into OTP page 8**. From now
on this chip always uses this key.

Test all FIDO2 functions now: register, login, PIN, and that credentials
survive unplugging (flash storage).

### Step 4 — Burn the boot key hash ⚠️

```bash
bash scripts/provision_otp.sh
```

Programs the rows from `dist/otp.json`. Secure boot is **not** enforced yet.
Re-flash and re-test the signed ELF once more.

### Step 5 — Enable secure boot ⚠️

```bash
bash scripts/provision_otp.sh --enable-secure-boot
```

The script:
1. Refuses if `BOOT_FLAGS1.KEY_VALID` is 0. Secure boot without a valid key
   makes the chip refuse every image.
2. Sets `CRIT1.SECURE_BOOT_ENABLE`.
3. Sets `BOOT_FLAGS1.KEY_INVALID` for every **unused** boot-key slot.
   Otherwise someone with BOOTSEL access could burn their own key hash into an
   empty slot, mark it valid and boot their own firmware. This also means you
   cannot add a second signing key later.

Power-cycle and confirm the signed firmware still boots and works.

### Step 6 — Lock the master-key OTP page ⚠️

```bash
bash scripts/lock_key_page.sh --dry-run   # show state and planned change
bash scripts/lock_key_page.sh --sign      # lock (signed helper, secure boot is on)
# replug in BOOTSEL
bash scripts/lock_key_page.sh --verify
```

Sets `PAGE8_LOCK1` permanently to:

| Field | Value | Effect |
|-------|-------|--------|
| `LOCK_S` | 1 — read-only | Firmware (Secure) can still read the key, nobody can write it |
| `LOCK_NS` | 3 — inaccessible | Non-secure code cannot access the page |
| `LOCK_BL` | 3 — inaccessible | The USB bootloader / picotool refuses reads and writes |

Page locks cannot be written directly from picotool on RP2350 A2 (erratum
RP2350-E15). The script therefore uses `picotool otp permissions`, which runs
a small helper from XIP RAM; with secure boot on, the helper must be signed
(`--sign`). The script refuses to lock a page without a provisioned key,
because the firmware could then never write one. It never prints key values.

`--verify` checks the lock value and that BOOTSEL can no longer read the key
rows. Afterwards boot the firmware and confirm existing credentials still work.

### Step 7 — Disable debug access ⚠️ (final step)

```bash
bash scripts/provision_otp.sh --disable-debug
```

Sets `CRIT1.DEBUG_DISABLE`. After this:
- `probe-rs` / OpenOCD can **no longer connect** over SWD
- OTP, RAM and flash can no longer be read through the debug port
- Firmware updates still work over USB:
  `bash scripts/flash_signed.sh --bootsel` (signed images only)
- There is **no recovery**

---

## Regular Update Workflow

```bash
cargo build --release
bash scripts/seal_firmware.sh
bash scripts/flash_signed.sh --bootsel     # device in BOOTSEL
```

The new firmware reads the existing master key from OTP, so credentials in
flash stay valid. A device with secure boot rejects unsigned images.

---

## Threat Model

| Threat | Mitigation |
|--------|-----------|
| Attacker reads the master key via BOOTSEL (`picotool otp get`) | `PAGE8_LOCK1.LOCK_BL` = inaccessible (Step 6) |
| Attacker runs own firmware to read the key | Secure boot (Step 5); unused key slots invalidated so no second key can be added |
| Attacker reads OTP / RAM / flash over SWD | `CRIT1.DEBUG_DISABLE` (Step 7) |
| Attacker dumps flash via BOOTSEL | Credential storage is AES-256-GCM encrypted with the OTP master key |
| Attacker overwrites the key (OTP bits 0 → 1) | `LOCK_S` = read-only; key rows are ECC-protected and checked with guarded reads |
| Passive voltage contrast imaging of OTP | Chaff rows hold the bitwise complement of the key rows |
| Private signing key compromise | Attacker can sign firmware — keep the key in an HSM or air-gapped machine |
| Signing key loss | Cannot update provisioned devices — back up in encrypted offline storage |
| Rollback to old vulnerable firmware | `--rollback <version>` in `picotool seal` (not yet in `seal_firmware.sh`) |

Not covered: **replaying old flash contents.** The PIN retry counter is stored in
flash. Someone who holds the key can copy the encrypted flash, try PINs and write
the copy back, and so gets more than eight attempts. The encryption does not
prevent this, because the copy is a valid older state. Each round is slow: after
three wrong PINs the key must be power-cycled, and the flash rewritten. Use a long
PIN, not four digits, if this matters to you. A real fix needs a counter outside
the flash, and OTP offers only a limited number of permanent bits for one.

Not covered: invasive attacks (decapping, fault injection). The RP2350 glitch
detector (`CRIT1.GLITCH_DETECTOR_*`) is not enabled by these scripts.

---

## Technical Details

### Key Format

secp256k1 (Koblitz curve) EC keypair in PEM format, generated by OpenSSL:

```
openssl ecparam -name secp256k1 -genkey -noout -out keys/signing-key.pem
```

### Signing Block

`picotool seal --hash --sign` appends two blocks to the ELF:
1. **Hash block** — SHA-256 of the image binary
2. **Signature block** — ECDSA signature over the image hash, using secp256k1

The RP2350 boot ROM extracts and verifies both blocks before transfer of control.

### OTP Rows Used

| Row(s) | Name | Written by |
|--------|------|------------|
| 0x040–0x047 | `CRIT1` (8-way redundant) | `provision_otp.sh` |
| 0x04B–0x04D | `BOOT_FLAGS1` (3-way redundant) | `provision_otp.sh` / `dist/otp.json` |
| 0x080–0x0BF | `BOOTKEY0..3` | `dist/otp.json` |
| 0x200–0x20F | Master key (ECC) | Firmware, first boot |
| 0x220–0x22F | Chaff (raw complement) | Firmware, first boot |
| 0xF91 | `PAGE8_LOCK1` (3-way majority) | `lock_key_page.sh` |

`CRIT1` fields:

| Bit | Field | Effect |
|-----|-------|--------|
| 0 | `SECURE_BOOT_ENABLE` | Boot ROM enforces signature verification |
| 1 | `SECURE_DEBUG_DISABLE` | Disables debug access for the Secure world only |
| 2 | `DEBUG_DISABLE` | Disables all SWD/JTAG access permanently |
| 3 | `BOOT_ARCH` | Default CPU architecture (Arm=0 / RISC-V=1) |
| 4–6 | `GLITCH_DETECTOR_*` | Voltage glitch detection |

`provision_otp.sh` sets fields with `picotool otp set CRIT1.<FIELD> 0x1`;
picotool writes all redundant copies.

Inspect a device in BOOTSEL (read-only):

```bash
picotool otp get CRIT1 BOOT_FLAGS1 PAGE8_LOCK1
```

### Rollback Protection

To prevent downgrade attacks, pass a monotonically increasing rollback version
to `picotool seal`:

```bash
picotool seal --hash --sign --rollback <version> \
    target/.../rusty_rpf_key_stick dist/rusty_rpf_key_stick-signed.elf \
    keys/signing-key.pem dist/otp.json
```

(Not yet integrated into `seal_firmware.sh`.)

---

## Files Reference

```
scripts/
    gen_signing_keys.sh   Generate secp256k1 keypair
    seal_firmware.sh      Hash + sign built ELF with picotool
    flash_signed.sh       Flash dist/rusty_rpf_key_stick-signed.elf (SWD or --bootsel)
    provision_otp.sh      Boot key hash, secure boot, debug disable (irreversible)
    lock_key_page.sh      Permanent lock of the master-key OTP page (irreversible)
    picotool_common.sh    Shared helpers: find picotool, select the BOOTSEL device
keys/                     .gitignored — private key lives here
dist/                     .gitignored — signed ELFs and OTP JSON
```

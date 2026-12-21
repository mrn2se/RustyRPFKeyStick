# System Architecture

This document describes the overall architecture of the rustyRPFKey FIDO2 authenticator
running on the Raspberry Pi RP2350 microcontroller.

## Hardware Platform

The RP2350 is a dual-core ARM Cortex-M33 microcontroller. rustyRPFKey exploits both
cores to achieve a strict separation between user-facing I/O and security-sensitive
cryptographic operations.

## High-Level Block Diagram

```mermaid
graph TB
    subgraph HOST["Host Computer"]
        Browser["Browser / WebAuthn Client"]
    end

    subgraph USB["USB Interface (USB HID CTAPHID)"]
        direction TB
        USB_IN["USB IN Packets\n(64-byte HID reports)"]
        USB_OUT["USB OUT Packets\n(64-byte HID reports)"]
    end

    subgraph RP2350["RP2350 Microcontroller"]
        direction TB

        subgraph Core0["Core 0 — USB + UI"]
            direction TB
            UsbCtap["usb_ctap\n(USB HID driver)"]
            CtapHid["ctaphid\n(CTAPHID assembler/parser)"]
            AppLoop["app\n(main orchestration loop)"]
            UiModule["ui\n(OLED display + button + LED)"]
        end

        subgraph SharedMem["Shared Memory (critical-section protected)"]
            direction LR
            CtapBuf["CtapBuffer\n(request / response)"]
            SharedState["SharedState\n(user_present, credential_count)"]
            FlashBuf["FLASH_WRITE_BUFFER\n(about 2.2 KB serialised state)"]
        end

        subgraph SIO["SIO FIFO (u32 messages)"]
            direction LR
            Fifo["Core0→Core1 FIFO\nCore1→Core0 FIFO"]
        end

        subgraph Core1["Core 1 — Security Operations"]
            direction TB
            SecCore["security_core\n(command dispatcher)"]
            CtapProc["ctap\n(CTAP2 protocol processor)"]
            Storage["storage\n(AES-256-GCM credential store)"]
            RngProv["rng\n(TRNG + ChaCha20 CSPRNG)"]
            Commission["commissioning\n(device identity)"]
        end

        subgraph Flash["Internal Flash (32 KB dual-slot)"]
            Slot0["Slot 0\n(16 KB — 4 × 4 KB sectors)"]
            Slot1["Slot 1\n(16 KB — 4 × 4 KB sectors)"]
        end

        subgraph Peripherals["Peripherals"]
            TRNG["TRNG\n(hardware RNG)"]
            I2C["I2C1\n(OLED display)"]
            GPIO["GPIO\n(button, WS2812 LED)"]
        end
    end

    Browser -- "USB HID" --> USB_IN
    USB_OUT -- "USB HID" --> Browser
    USB_IN --> UsbCtap
    UsbCtap --> CtapHid
    CtapHid --> AppLoop
    AppLoop --> UiModule
    AppLoop <--> CtapBuf
    AppLoop <--> SharedState
    AppLoop <--> FlashBuf
    AppLoop <--> Fifo
    Fifo <--> SecCore
    SecCore <--> CtapBuf
    SecCore --> CtapProc
    SecCore --> Storage
    SecCore --> RngProv
    SecCore --> Commission
    SecCore <--> SharedState
    Storage <--> Flash
    RngProv --- TRNG
    UiModule --- I2C
    UiModule --- GPIO
    AppLoop --> USB_OUT
```

## Core Responsibilities

| Concern | Core 0 | Core 1 |
|---|---|---|
| **USB HID transport** | ✅ | ❌ |
| **CTAPHID packet assembly** | ✅ | ❌ |
| **OLED display** | ✅ | ❌ |
| **Button / user presence** | ✅ | ❌ |
| **WS2812 RGB LED** | ✅ | ❌ |
| **Flash write** | ✅ (executes) | ❌ |
| **CTAP2 protocol processing** | ❌ | ✅ |
| **Cryptographic operations** | ❌ | ✅ |
| **Credential storage management** | ❌ | ✅ |
| **TRNG access** | ❌ | ✅ |
| **Device commissioning** | ❌ | ✅ |

## Module Overview

| Module | File | Description |
|---|---|---|
| `main` | `src/main.rs` | Entry point — launches Core 1, then Core 0 `App` |
| `app` | `src/app.rs` | Core 0 orchestration loop, USB polling, FIFO dispatch |
| `usb_ctap` | `src/usb_ctap.rs` | USB HID device driver (usb-device + usbd-hid) |
| `ctaphid` | `src/ctaphid.rs` | CTAPHID packet parser / response builder |
| `ctap` | `src/ctap.rs` | CTAP2 v2.2 command processor (makeCredential, getAssertion …) |
| `security_core` | `src/security_core.rs` | Core 1 command dispatcher — receives messages via SIO FIFO |
| `multicore` | `src/multicore.rs` | Shared memory structures and FIFO message protocol |
| `storage` | `src/storage.rs` | AES-256-GCM encrypted flash-backed credential store |
| `rng` | `src/rng.rs` | TRNG health tests + ChaCha20 CSPRNG |
| `ui` | `src/ui.rs` | SSD1306 OLED display (optional), GPIO button, WS2812 LED |
| `commissioning` | `src/commissioning.rs` | First-run device identity initialisation |
| `cbor` | `src/cbor.rs` (lib) | Lightweight CBOR writer (no heap) |

## Inter-Core Communication Protocol

Communication between Core 0 and Core 1 uses two complementary channels:

1. **SIO FIFO** – 32-bit message words signalling that data is ready or an operation
   should begin.  The upper 8 bits identify the message type; the lower 24 bits carry
   optional context data.

2. **Shared memory** – `CtapBuffer` (request/response), `SharedState`
   (user-presence flag, credential count), and `FLASH_WRITE_BUFFER` are protected
   by `critical_section` (disabling interrupts on the accessing core) and atomic flags.

See [`docs/DUAL_CORE_SEQUENCE.md`](./DUAL_CORE_SEQUENCE.md) for detailed sequence diagrams.

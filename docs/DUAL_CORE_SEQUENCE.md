# Dual-Core Sequence Diagrams

This document shows the message sequences between **Core 0** (USB + UI) and
**Core 1** (Security) for every inter-core operation.

All signalling uses the **SIO FIFO** (32-bit u32 words).  Payload data is
exchanged via **shared memory** (`CtapBuffer`, `FLASH_WRITE_BUFFER`) which is
protected with `critical_section`.

---

## FIFO Message Reference

| Constant | Value | Direction | Description |
|---|---|---|---|
| `MSG_CMD_PROCESS_CTAP` | `0x01______` | Core 0 → Core 1 | Process a CTAP2 CBOR request |
| `MSG_CMD_GET_COUNT` | `0x02______` | Core 0 → Core 1 | Request current credential count |
| `MSG_CMD_FLUSH` | `0x03______` | Core 0 → Core 1 | Flush dirty storage to flash |
| `MSG_CMD_SET_UP` | `0x04______` | Core 0 → Core 1 | Directly set user-presence flag (legacy) |
| `MSG_CMD_PING` | `0x05______` | Core 0 → Core 1 | Health-check ping |
| `MSG_CMD_WRITE_FLASH` | `0x06______` | Core 1 → Core 0 | Request Core 0 to write flash |
| `MSG_REQ_USER_PRESENCE` | `0x07______` | Core 1 → Core 0 | Request user-presence ceremony from Core 0 |
| `MSG_RESP_CTAP_READY` | `0x81______` | Core 1 → Core 0 | CTAP response ready in shared buffer |
| `MSG_RESP_COUNT` | `0x82cccccc` | Core 1 → Core 0 | Credential count (lower 24 bits) |
| `MSG_RESP_FLUSHED` | `0x83______` | Core 1 → Core 0 | Storage flush complete |
| `MSG_RESP_UP_SET` | `0x84______` | Core 1 → Core 0 | User-presence flag updated (legacy) |
| `MSG_RESP_PONG` | `0x85______` | Core 1 → Core 0 | Ping response |
| `MSG_RESP_FLASH_WRITTEN` | `0x86______` | Core 0 → Core 1 | Flash write complete |
| `MSG_REQ_FLUSH_NEEDED` | `0x87______` | Core 1 → Core 0 | Unsolicited: dirty storage needs flush |
| `MSG_RESP_USER_PRESENT` | `0x88______` | Core 0 → Core 1 | User confirmed presence (button press+release) |
| `MSG_RESP_USER_ABSENT` | `0x89dddddd` | Core 0 → Core 1 | User denied/timed out (data: 0=timeout, 1=cancelled) |
| `MSG_RESP_ERROR` | `0xFF______` | Core 1 → Core 0 | Error — operation failed |

---

## 1. Startup Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Main as main() (Core 0)
    participant Core1 as Core 1 thread

    Main->>Core1: spawn(security_core_entry)
    activate Core1
    Note over Core1: SecurityCore::init()<br/>TRNG init, Storage load,<br/>Commissioning
    Core1->>Main: CORE1_READY.store(true)
    deactivate Core1

    Note over Main: App::init()<br/>USB, clocks, display, button, timer
    Main->>Main: wait until CORE1_READY == true
    Note over Main: Enter main loop (app.tick())
    Note over Core1: Enter tick() loop
```

---

## 2. CTAP2 Request Processing (Normal Flow)

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host (Browser)
    participant Core0 as Core 0 (app.tick)
    participant SHM as Shared Memory
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core.tick)

    Host->>Core0: USB HID packet(s)
    Core0->>Core0: ctaphid.push_packet() — assemble frames
    Note over Core0: CMD_CBOR detected
    Core0->>SHM: ctap_buffer.write_request(cid, cbor_data)
    Core0->>FIFO: write MSG_CMD_PROCESS_CTAP
    Core0->>Core0: sev() — wake Core 1

    activate Core1
    Core1->>FIFO: read MSG_CMD_PROCESS_CTAP
    Core1->>SHM: ctap_buffer.read_request() → (cid, data)
    Core1->>Core1: ctap.set_user_present(false)<br/>ctap.handle_cbor(request, storage, rng)
    alt Result == CTAP2_ERR_UP_REQUIRED
        Core1->>FIFO: write MSG_REQ_USER_PRESENCE
        Core1->>Core1: sev() — wake Core 0<br/>block in wait_for_user_presence()
        Core0->>Core0: run button-press ceremony<br/>(see User Presence sequence below)
        Core0->>FIFO: write MSG_RESP_USER_PRESENT or MSG_RESP_USER_ABSENT
        Core0->>Core1: sev()
        Core1->>FIFO: read MSG_RESP_USER_PRESENT / MSG_RESP_USER_ABSENT
        alt MSG_RESP_USER_PRESENT
            Core1->>Core1: ctap.set_user_present(true)<br/>retry ctap.handle_cbor()
        else MSG_RESP_USER_ABSENT
            Core1->>Core1: return CTAP2_ERR_USER_ACTION_TIMEOUT<br/>or CTAP2_ERR_KEEPALIVE_CANCEL
        end
    end
    Core1->>SHM: ctap_buffer.write_response(response)
    Core1->>FIFO: write MSG_RESP_CTAP_READY
    deactivate Core1

    Core0->>FIFO: read MSG_RESP_CTAP_READY
    Core0->>SHM: ctap_buffer.read_response()
    Core0->>Core0: ctaphid.build_response_packets()
    Core0->>Host: USB HID response packet(s)
```

---

## 3. Flash Write Coordination

Flash on RP2350 cannot be read (XIP) while it is being programmed.
Core 1 therefore delegates all flash writes to Core 0 and parks itself in RAM.

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant SHM as Shared Memory
    participant Core1 as Core 1 (security_core)
    participant Flash as Internal Flash

    Note over Core1: Storage is dirty<br/>(new credential or PIN change)
    Core1->>Core1: storage.prepare_flash_write() → (buffer, slot)
    Core1->>SHM: FLASH_WRITE_BUFFER ← serialised state
    Core1->>SHM: FLASH_WRITE_SLOT ← slot number
    Core1->>SHM: FLASH_WRITE_PENDING.store(true)
    Core1->>FIFO: write MSG_CMD_WRITE_FLASH
    Note over Core1: wait_for_flash_write_completion()<br/>(loops in RAM, calls wfe())

    Core0->>FIFO: read MSG_CMD_WRITE_FLASH
    Core0->>SHM: read FLASH_WRITE_BUFFER + FLASH_WRITE_SLOT
    Core0->>Flash: erase sector + write pages (XIP safe from Core 0)
    Core0->>SHM: FLASH_WRITE_PENDING.store(false)
    Core0->>FIFO: write MSG_RESP_FLASH_WRITTEN
    Core0->>Core1: sev()

    Note over Core1: Wakes from wfe()<br/>reads MSG_RESP_FLASH_WRITTEN
    Core1->>Core1: storage.mark_persisted()
```

---

## 4. User Presence Update

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core.tick)

    Note over Core0: Button state changed
    Core0->>FIFO: write MSG_CMD_SET_UP | (present ? 1 : 0)
    Core0->>Core1: sev()
    Core1->>FIFO: read MSG_CMD_SET_UP
    Core1->>Core1: ctap.set_user_present(present)
    Core1->>FIFO: write MSG_RESP_UP_SET
```

---

## 5. Credential Count Query

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core.tick)

    Core0->>FIFO: write MSG_CMD_GET_COUNT
    Core0->>Core1: sev()
    Core1->>FIFO: read MSG_CMD_GET_COUNT
    Core1->>Core1: count = storage.credential_count()
    Core1->>Core1: shared_state.set_credential_count(count)
    Core1->>FIFO: write MSG_RESP_COUNT | count
    Core0->>FIFO: read MSG_RESP_COUNT
    Core0->>Core0: credential_count ← lower 24 bits
```

---

## 6. Storage Flush (Explicit)

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant SHM as Shared Memory
    participant Core1 as Core 1 (security_core.tick)
    participant Flash as Internal Flash

    Core0->>FIFO: write MSG_CMD_FLUSH
    Core0->>Core1: sev()
    Core1->>FIFO: read MSG_CMD_FLUSH
    alt Storage is dirty
        Core1->>Core1: storage.prepare_flash_write()
        Core1->>SHM: fill FLASH_WRITE_BUFFER + FLASH_WRITE_SLOT
        Core1->>SHM: FLASH_WRITE_PENDING ← true
        Core1->>FIFO: write MSG_CMD_WRITE_FLASH
        Note over Core1: parks in RAM (wfe loop)
        Core0->>FIFO: read MSG_CMD_WRITE_FLASH
        Core0->>Flash: erase + program flash slot
        Core0->>FIFO: write MSG_RESP_FLASH_WRITTEN
        Core1->>Core1: storage.mark_persisted()
    end
    Core1->>FIFO: write MSG_RESP_FLUSHED
    Core1->>FIFO: write MSG_RESP_COUNT | count
    Core0->>FIFO: read MSG_RESP_FLUSHED
    Core0->>FIFO: read MSG_RESP_COUNT
```

---

## 7. Unsolicited Flush Request from Core 1

After a `makeCredential` or `authenticatorReset` command Core 1 can signal Core 0
that storage needs flushing without waiting for an explicit `MSG_CMD_FLUSH`.

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core.tick)

    Note over Core1: makeCredential completed<br/>storage.is_dirty() == true
    Core1->>FIFO: write MSG_RESP_CTAP_READY  (response already in buffer)
    Core1->>FIFO: write MSG_REQ_FLUSH_NEEDED
    Core0->>FIFO: read MSG_RESP_CTAP_READY
    Core0->>Core0: send CTAP response to host
    Core0->>FIFO: read MSG_REQ_FLUSH_NEEDED
    Core0->>Core0: flush_requested ← true
    Note over Core0: On next tick: sends MSG_CMD_FLUSH<br/>(see Explicit Flush diagram above)
```

---

## 8. User Presence Ceremony

When Core 1 processes a CTAP request that requires user presence, it sends
`MSG_REQ_USER_PRESENCE` and **blocks** in `wait_for_user_presence()` (looping in
RAM on `wfe()`).  Core 0 runs the full button-press-and-release ceremony,
sending keepalive packets to the host throughout, and then signals Core 1 with
either `MSG_RESP_USER_PRESENT` or `MSG_RESP_USER_ABSENT`.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host (Browser)
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core)

    Note over Core1: ctap.handle_cbor → CTAP2_ERR_UP_REQUIRED
    Core1->>FIFO: write MSG_REQ_USER_PRESENCE
    Core1->>Core0: sev()
    Note over Core1: blocks in wait_for_user_presence() (wfe loop in RAM)

    Core0->>FIFO: read MSG_REQ_USER_PRESENCE
    Note over Core0: start UP ceremony<br/>phase = WaitingPress<br/>keepalive_status = UP_NEEDED

    loop Every 100 ms while waiting
        Core0->>Host: CTAPHID KEEPALIVE (status=UP_NEEDED)
    end

    alt Button pressed then released (or auto_approve)
        Core0->>Core0: phase WaitingPress → WaitingRelease → confirmed
        Core0->>FIFO: write MSG_RESP_USER_PRESENT
        Core0->>Core1: sev()
        Core1->>FIFO: read MSG_RESP_USER_PRESENT
        Core1->>Core1: ctap.set_user_present(true)<br/>retry ctap.handle_cbor()
    else Timeout (30 s press / 10 s release)
        Core0->>FIFO: write MSG_RESP_USER_ABSENT (data=0)
        Core0->>Core1: sev()
        Core1->>FIFO: read MSG_RESP_USER_ABSENT
        Core1->>Core1: return CTAP2_ERR_USER_ACTION_TIMEOUT
    else CMD_CANCEL received from host
        Core0->>FIFO: write MSG_RESP_USER_ABSENT (data=1)
        Core0->>Core1: sev()
        Core1->>FIFO: read MSG_RESP_USER_ABSENT
        Core1->>Core1: return CTAP2_ERR_KEEPALIVE_CANCEL
    end

    Core1->>FIFO: write MSG_RESP_CTAP_READY
    Core0->>FIFO: read MSG_RESP_CTAP_READY
    Core0->>Host: CTAPHID CBOR response
```

---

## 9. Ping Health Check

```mermaid
sequenceDiagram
    autonumber
    participant Core0 as Core 0 (app.tick)
    participant FIFO as SIO FIFO
    participant Core1 as Core 1 (security_core.tick)

    Core0->>FIFO: write MSG_CMD_PING
    Core0->>Core1: sev()
    Core1->>FIFO: read MSG_CMD_PING
    Core1->>FIFO: write MSG_RESP_PONG
    Core0->>FIFO: read MSG_RESP_PONG
    Note over Core0: Core 1 confirmed alive
```

# CTAP2 / FIDO2 Process Flows

This document describes the end-to-end process flows for the main FIDO2/CTAP2
operations implemented by rustyRPFKey.

---

## 1. Boot & Initialisation

```mermaid
flowchart TD
    A([Power On / Reset]) --> B[main: take PAC peripherals]
    B --> C[Setup stack limit MSPLIM on Core 0]
    C --> D[Init SIO + Multicore]
    D --> E[Spawn Core 1 thread]

    E --> F1[Core 1: SecurityCore::init]
    F1 --> G1[Init TRNG + health tests]
    G1 --> G2{Seed\navailable?}
    G2 -- No --> X1([Report startup error:\nCore 0 shows it and\nrejects all requests])
    G2 -- Yes --> H1[Seed ChaCha20 CSPRNG]
    H1 --> M1[Commissioning: read or provision OTP key]
    M1 --> I1[Storage::new_flash_with_device_key]
    I1 --> J1{Valid flash slot\nfound?}
    J1 -- Yes --> K1[Load credentials from flash]
    J1 -- No --> L1[Start with empty storage]
    K1 --> O1([Core 1: enter tick loop])
    L1 --> O1

    E --> F0[Core 0: App::init]
    F0 --> G0[Init watchdog + clocks]
    G0 --> H0[Init USB HID device]
    H0 --> I0[Init OLED display via I2C]
    I0 --> J0[Init GPIO button + WS2812 LED]
    J0 --> K0[Init timer]
    K0 --> L0{CORE1_READY?}
    L0 -- No --> L0
    L0 -- Yes --> M0([Core 0: enter app.tick loop])
```

---

## 2. USB CTAPHID Packet Handling (Core 0)

```mermaid
flowchart TD
    A([app.tick called]) --> B[usb.poll — handle USB events]
    B --> C{USB packet\nreceived?}
    C -- No --> Z([return])
    C -- Yes --> D[ctaphid.push_packet]
    D --> E{Message\ncomplete?}
    E -- No --> Z
    E -- Yes --> F{CMD type?}

    F -- CMD_INIT --> G[Allocate channel ID CID\nbuild_init_response\nenqueue response packets]
    F -- CMD_PING --> H[build_response_packets PING\nenqueue]
    F -- CMD_WINK --> I[ui.wink\nbuild_response_packets WINK\nenqueue]
    F -- CMD_CBOR --> J[Dispatch CTAP2 CBOR\nsee CTAP2 Dispatch flow]
    F -- CMD_CANCEL --> K[Cancel in-flight CTAP\nbuild error response]
    F -- Other --> L[build_error_response ERR_INVALID_CMD]

    G --> Z
    H --> Z
    I --> Z
    J --> Z
    K --> Z
    L --> Z
```

---

## 3. CTAP2 CBOR Command Dispatch (Core 1)

```mermaid
flowchart TD
    A([security_core.tick: MSG_CMD_PROCESS_CTAP]) --> B[Read CtapBuffer: cid + cbor_bytes]
    B --> C[ctap.set_user_present false\nthen ctap.handle_cbor]
    C --> E{First byte\ncommand?}

    E -- 0x01 makeCredential --> F[handle_make_credential]
    E -- 0x02 getAssertion --> G[handle_get_assertion]
    E -- 0x04 getInfo --> I[handle_get_info]
    E -- 0x06 clientPIN --> J[handle_client_pin]
    E -- 0x07 reset --> K[handle_reset]
    E -- 0x08 getNextAssertion --> H[handle_get_next_assertion]
    E -- Other --> L[Return CTAP2_ERR_INVALID_COMMAND]

    F --> M{Result ==\nUP_REQUIRED?}
    G --> M
    H --> M
    I --> M
    J --> M
    K --> M
    L --> M

    M -- Yes --> UP[FIFO: MSG_REQ_USER_PRESENCE\nblock in wait_for_user_presence]
    UP -- MSG_RESP_USER_PRESENT --> Retry[ctap.set_user_present true\nretry handle_cbor → write response]
    UP -- MSG_RESP_USER_ABSENT --> Deny[Return CTAP2_ERR_USER_ACTION_TIMEOUT\nor CTAP2_ERR_KEEPALIVE_CANCEL]
    Retry --> N
    Deny --> N
    M -- No --> N[Write response to CtapBuffer\nFIFO: MSG_RESP_CTAP_READY]
    N --> O{Storage\ndirty?}
    O -- Yes --> P[Write state to flash via Core 0,\nthen send the response]
    O -- No --> Q([done])
    P --> Q
```

---

## 4. authenticatorMakeCredential

```mermaid
flowchart TD
    A([handle_make_credential called]) --> B[Decode CBOR parameters:\nclientDataHash, rp, user,\npubKeyCredParams, excludeList …]
    B --> C{UP required\nin options?}
    C -- Yes --> D{user_present?}
    D -- No --> E[Return CTAP2_ERR_UP_REQUIRED]
    D -- Yes --> F
    C -- No --> F[Check excludeList]
    F --> G{Excluded\ncredential found?}
    G -- Yes --> H[Return CTAP2_ERR_CREDENTIAL_EXCLUDED]
    G -- No --> I{PIN required\nand not verified?}
    I -- Yes --> J[Return CTAP2_ERR_PIN_REQUIRED]
    I -- No --> K{Storage\nfull?}
    K -- Yes --> L[Return CTAP2_ERR_KEY_STORE_FULL]
    K -- No --> M[Generate keypair\nECDSA P-256 or Ed25519]
    M --> N[Generate random private key,\nstore it AES-256-GCM encrypted]
    N --> O[Build authenticatorData\nRPIDHash + flags + counter +\nattStmt + AAGUID + credId + pubKey]
    O --> P[Sign authenticatorData\nwith new private key]
    P --> Q[Store credential in storage]
    Q --> R[storage.is_dirty = true]
    R --> S[Encode CBOR response\nfmt=none, authData, attStmt]
    S --> T([Return response bytes])
```

---

## 5. authenticatorGetAssertion

```mermaid
flowchart TD
    A([handle_get_assertion called]) --> B[Decode CBOR parameters:\nclientDataHash, rpId, allowList …]
    B --> C[Compute rpIdHash = SHA-256 rpId]
    C --> D[Scan allowList against stored credentials]
    D --> E{Matching\ncredentials found?}
    E -- No --> F[Return CTAP2_ERR_NO_CREDENTIALS]
    E -- Yes --> G{UP required?}
    G -- Yes --> H{user_present?}
    H -- No --> I[Return CTAP2_ERR_UP_REQUIRED]
    H -- Yes --> J
    G -- No --> J[Check PIN / UV if required]
    J --> K{PIN check\npassed?}
    K -- No --> L[Return CTAP2_ERR_PIN_INVALID etc.]
    K -- Yes --> M[Select first matching credential]
    M --> N[Increment signature counter\nin storage]
    N --> O[Build authenticatorData\nRPIDHash + flags + counter]
    O --> P[Sign clientDataHash || authenticatorData\nwith stored private key]
    P --> Q[Save remaining matched creds\nfor getNextAssertion]
    Q --> R[Encode CBOR response\nauthData, signature, user, credentialId]
    R --> S([Return response bytes])
```

---

## 6. authenticatorGetInfo

```mermaid
flowchart TD
    A([handle_get_info called]) --> B[Build CBOR map]
    B --> C[versions: FIDO_2_0 FIDO_2_1]
    C --> D[aaguid: 16-byte device UUID]
    D --> E[options: rk=false up=true uv=true plat=false]
    E --> F[pinUvAuthProtocols: 1]
    F --> G[maxCredentialCountInList: 16]
    G --> H[maxCredentialIdLength: 128]
    H --> I[transports: usb]
    I --> J([Return CBOR response])
```

---

## 7. authenticatorClientPIN

```mermaid
flowchart TD
    A([handle_client_pin called]) --> B[Decode CBOR: subCommand, pinUvAuthProtocol,\nkeyAgreement, pinUvAuthParam, newPinEnc …]
    B --> C{subCommand?}

    C -- getPinRetries 0x01 --> D[Return pin_retries from storage]
    C -- getKeyAgreement 0x02 --> E[Return device ECDH public key]
    C -- setPIN 0x03 --> F[Verify no PIN set\nDecrypt + set new PIN hash\nstorage.is_dirty = true]
    C -- changePIN 0x04 --> G[Verify current PIN HMAC\nDecrypt + set new PIN hash\nstorage.is_dirty = true]
    C -- getPinToken 0x05 --> H[Verify PIN HMAC\nDecrement pin_retries on failure\nReturn encrypted PIN token\nstorage.is_dirty = true]
    C -- getPinUvAuthTokenUsingPinWithPermissions 0x09 --> P[Verify PIN HMAC\nScope token permissions + optional rpId\nReturn encrypted PIN token]
    C -- Other --> I[Return CTAP2_ERR_INVALID_OPTION]

    D --> J([Return CBOR response])
    E --> J
    F --> Z{is_client_pin_cmd\n&& dirty?}
    G --> Z
    H --> Z
    Z -- Yes --> AA[Synchronous flash flush\nbefore returning response]
    P --> J
    Z -- No --> J
    AA --> J
    I --> J
```

---

## 8. authenticatorReset

```mermaid
flowchart TD
    A([handle_reset called]) --> B{user_present?}
    B -- No --> C[Return CTAP2_ERR_UP_REQUIRED]
    B -- Yes --> D[storage.clear_all_credentials]
    D --> E[storage.clear_pin]
    E --> F[storage.is_dirty = true]
    F --> G[Return CTAP2_OK]
    G --> H([Core 1 writes both flash slots\nbefore returning the response])
```

---

## 9. Encrypted Credential Storage

```mermaid
flowchart TD
    subgraph Write["Store Credential"]
        A1[Generate 12-byte nonce] --> B1[Plaintext = rp_id_hash + user_id + private_key + counter]
        B1 --> C1[Load device key from OTP\n(random key burned to OTP rows 0x200-0x20F on first boot)]
        C1 --> D1[AES-256-GCM encrypt plaintext with nonce + device key]
        D1 --> E1[Store nonce + ciphertext + tag in credential slot]
    end

    subgraph Read["Load Credential"]
        A2[Read nonce + ciphertext + tag from slot] --> B2[Load device key from OTP\n(same random key read back and OTP page locked)]
        B2 --> C2[AES-256-GCM decrypt with nonce + device key]
        C2 --> D2{Tag valid?}
        D2 -- Yes --> E2[Return plaintext credential]
        D2 -- No --> F2[Discard — slot invalid]
    end

    subgraph FlashWrite["Persist to Flash (dual-slot)"]
        A3[Serialise all credential slots + metadata] --> B3[Generate outer nonce]
        B3 --> C3[AES-256-GCM encrypt full state]
        C3 --> D3[Increment persist_counter]
        D3 --> E3{Active slot?}
        E3 -- Slot 0 --> F3[Erase + write Flash Slot 1\nSwitch active slot to 1]
        E3 -- Slot 1 --> G3[Erase + write Flash Slot 0\nSwitch active slot to 0]
    end
```

---

## 10. TRNG & RNG Initialisation (Core 1)

```mermaid
flowchart TD
    A([RngProvider::new]) --> B[Configure TRNG registers]
    B --> C[Enable health tests:\nVon-Neumann, CRNGT, Autocorrelation]
    C --> D[Wait for TRNG FIFO to fill]
    D --> E[Read 32 bytes of TRNG entropy]
    E --> F{Health tests\npassed?}
    F -- No --> G[Panic — hardware fault]
    F -- Yes --> H[Seed ChaCha20Rng with 32 entropy bytes]
    H --> I([RNG ready for crypto operations])
```

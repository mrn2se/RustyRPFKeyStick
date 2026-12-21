# Quick start

This guide takes you from a bare RP2350 board to a working USB security key
that you can register on a website and log in with.  It skips the
production hardening (secure boot, OTP locks, signed firmware): that is
covered in [SECURE_BOOT.md](./SECURE_BOOT.md) once you want it.

> This is an educational proof of concept, not a certified authenticator.
> Use it for test accounts only, never as the only key for an account that
> matters.

## 1. What you need

| Part | Notes |
|------|-------|
| RP2350 board | e.g. Waveshare RP2350-Zero or Raspberry Pi Pico 2. RP2040 boards (Pico 1) do **not** work. |
| SSD1306 OLED, 128×64, I²C | Optional: without it, the LED shows when to press the button. |
| Push button (or a touch module) | Confirms each registration and login ("user presence"). |
| USB cable | Data cable, not charge-only. |
| Linux, macOS or Windows computer | Commands below are for Linux/macOS shells. |

A debug probe is **not** needed.

## 2. Wire it up

### Display (optional)

| OLED pin | RP2350 GPIO |
|----------|-------------|
| SDA | GPIO10 |
| SCL | GPIO11 |
| VCC | GPIO12 (the firmware switches it on) |
| GND | GPIO13 (the firmware drives it low) |

The firmware powers the display from GPIO12/13, so a module whose pins read
`GND VCC SCL SDA` can sit directly on four neighbouring pins GPIO13…GPIO10
if your board has them next to each other.  You can also wire VCC to 3V3 and
GND to GND instead.  Other pins are possible, see the
[README](../README.md#display-wiring).

### Button

The easiest setup is a plain push button between a free GPIO and GND.  Pick
any GPIO except 10–13 and 16 (display and LED; without a display, 10–13 are
free if you build with `OLED=none`).  In this guide we use
**GPIO15**; you tell the firmware about it when you build (step 4).

```
GPIO15 ──┤ button ├── GND
```

The firmware's built-in default is a touch module (TTP223 style) on GPIO27
(GND), GPIO28 (VCC) and GPIO29 (signal).  That fits boards such as the
RP2350-Zero.  The Pico 2 does not bring GPIO29 out to a pin, so use a push
button there.

### LED (optional)

On boards with a WS2812 RGB LED on GPIO16 (e.g. RP2350-Zero) the LED shows
the state:

| Colour | Meaning |
|--------|---------|
| dim green | idle, ready |
| orange | **press the button now** |
| bright green | confirmed |
| cyan | working |
| red | error or timeout |
| blinking blue | "wink" (a website asked the key to identify itself) |

## 3. Install the tools

1. Install Rust: <https://rustup.rs>
2. In the project folder run:

   ```bash
   ./setup_development.sh
   ```

   This adds the RP2350 Rust target and checks for the flashing tools.
3. Install **picotool**, the Raspberry Pi tool that flashes over USB.  Use
   your distribution's package if it has version 2.x, build it from
   <https://github.com/raspberrypi/picotool>, or install the Raspberry Pi
   Pico VS Code extension (the scripts find its copy in `~/.pico-sdk`).

   Not needed if you build the firmware on another computer and only copy
   the UF2 file (step 5, option B).
4. **Linux only:** let your user access the key and the board without root:

   ```bash
   ./scripts/create_udev_rule.sh
   ```

   Then unplug and replug the board.

## 4. Choose the build settings

The button is configured with environment variables at build time.  For the
push button on GPIO15 from step 2:

```bash
export BUTTON_GPIO=15 BUTTON_ACTIVE=low BUTTON_GND_GPIO=none BUTTON_VCC_GPIO=none
```

Keep this terminal open: the flash scripts in step 5 use these settings.
With the default touch module on GPIO27–29 you can skip this step.  The full
list of options is in the [README](../README.md#button-wiring).

Without a display nothing needs to be set: the firmware notices that none is
connected.

### Normal build or dev-mode?

| | Normal build (recommended) | dev-mode |
|-|----------------------------|----------|
| How | as below | add `--features dev-mode` to the commands below |
| Credentials after unplugging | kept | **lost**: websites will no longer accept the key |
| Permanent change to the chip | writes a random 32-byte key into the chip's OTP memory on first start | none |

**About OTP:** the RP2350 has one-time-programmable (OTP) memory.  On the
first start a normal build stores its encryption key there; that cannot be
undone.  It uses 32 of the chip's OTP rows (0x200–0x20F for the key and
0x220–0x22F for its complement) and locks nothing: you can still
flash any other firmware onto the board afterwards.  This guide does **not**
lock the key away; anyone with the board and picotool can read it.
Protecting the key is part of [SECURE_BOOT.md](./SECURE_BOOT.md).

If you want the chip left exactly as it was, use dev-mode.

## 5. Build and flash

First put the board into **BOOTSEL mode**: hold the **BOOT** button (named
BOOTSEL on the Pico 2) while you plug in USB, then let go.  On boards with a
RESET button you can instead hold BOOT, press and release RESET, then let go
of BOOT.  The board now appears as a USB drive called `RP2350`.

### Option A: one command (needs picotool)

```bash
./flash_usb.sh                       # normal build
./flash_usb.sh --features dev-mode   # or: dev-mode
```

This builds the firmware, flashes it and restarts the board.

### Option B: UF2 file (drag and drop)

```bash
./build_uf2.sh                       # writes dist/rusty_rpf_key_stick.uf2
```

Copy `dist/rusty_rpf_key_stick.uf2` onto the `RP2350` drive.  The board
restarts into the firmware on its own.  You can also copy the file to
another computer and flash from there: copying needs no tools.

> The UF2 file is not signed.  Any board in BOOTSEL mode accepts it, so
> anyone with USB access to a board can put other firmware on it the same
> way.  That is fine for trying the project out.  Only secure boot
> (SECURE_BOOT.md) stops it.

### Check that it runs

After a few seconds:

- the display (if any) shows **rustyRPFkey Stick**, **Waiting...** and the number of
  stored credentials (`Creds: 0`),
- the LED (if any) is dim green,
- the computer sees a new USB device `rustyRPFkey` (ID `1209:0009`).

## 6. Try it

### On a public test site

1. Open <https://webauthn.io> in Chrome, Edge or Firefox.
2. Enter any user name and click **Register**.  Choose "security key" or
   "USB key" if the browser asks.
3. The display shows **Press button** and the LED turns orange: press the
   button within 30 seconds and release it.
4. Click **Authenticate** and press the button again.  You are logged in.

The key does not support discoverable credentials ("passkeys" stored on the
key).  If registration fails, open the advanced settings and set
**Discoverable Credential** to **Discouraged**.  Browsers may ask you to set
a PIN for the key; that works (at least 4 characters).

### With the local demo page

The repository has a small page that registers and logs in without any
server:

```bash
./start_server.sh
```

Open <http://localhost:8000/fido2_demo.html> (it must be `localhost`, not
`127.0.0.1`), click **Register**, press the button, then **Login**.

## 7. Troubleshooting

| Problem | Try this |
|---------|----------|
| `No RP2350 in BOOTSEL mode found` | Put the board into BOOTSEL mode again (step 5).  On Linux, run `./scripts/create_udev_rule.sh` so picotool may access the board without root. |
| `picotool not found` | Install picotool (step 3) or set `PICOTOOL=/path/to/picotool`. |
| No `RP2350` drive appears | Use a data USB cable; hold BOOT *before* plugging in. |
| Display stays dark, but the key works | The firmware found no display at power-up.  Check the wiring and the `OLED_*` settings, then replug the key. |
| Browser says no key found / key not allowed (Linux) | Run `./scripts/create_udev_rule.sh`, then replug the key. |
| "Press button" never ends, or it times out | Check the button GPIO and the `BUTTON_*` settings you built with; for a button to GND use `BUTTON_ACTIVE=low`. |
| Login fails after unplugging | You built with `dev-mode`; credentials are kept only in RAM there. |
| Build error `can't find crate for core` | Run `./setup_development.sh` (adds the `thumbv8m.main-none-eabihf` target). |

## Next steps

- Debug log while it runs (needs an SWD debug probe): `./flash_debug.sh`
- How the firmware is built: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Production hardening: [SECURE_BOOT.md](./SECURE_BOOT.md)

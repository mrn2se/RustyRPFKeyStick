//! Display + button handling.

use arrayvec::ArrayVec;
use cortex_m::asm::delay;
use defmt::*;
use embedded_graphics::{
    mono_font::{MonoTextStyleBuilder, ascii::FONT_6X10},
    pixelcolor::BinaryColor,
    prelude::*,
    text::{Baseline, Text},
};
use embedded_hal::digital::{InputPin, OutputPin};
use embedded_hal::i2c::I2c;
use ssd1306::{I2CDisplayInterface, Ssd1306, prelude::*};

use hal::pac;
use hal::pio::{PIOBuilder, PIOExt, PinDir, SM0, ShiftDirection, Tx};
use pio::{PioVersion, Program, SideSet, Wrap};
use rp235x_hal as hal;
use rp235x_hal::clocks::Clock;

/// Display resources
pub type DisplayType = Ssd1306<
    I2CInterface<
        hal::I2C<
            hal::pac::I2C1,
            (
                hal::gpio::Pin<hal::gpio::bank0::Gpio10, hal::gpio::FunctionI2c, hal::gpio::PullUp>,
                hal::gpio::Pin<hal::gpio::bank0::Gpio11, hal::gpio::FunctionI2c, hal::gpio::PullUp>,
            ),
            hal::i2c::Controller,
        >,
    >,
    DisplaySize128x64,
    ssd1306::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

/// Button wiring, chosen at build time (see `button_config` in build.rs).
mod button_config {
    use rp235x_hal as hal;
    include!(concat!(env!("OUT_DIR"), "/button_config.rs"));
}
use button_config::*;

/// Button input pin type.  The GPIO number is a build-time setting, so the
/// pin is a dynamic one.
pub type ButtonType = hal::gpio::Pin<
    hal::gpio::DynPinId,
    hal::gpio::FunctionSio<hal::gpio::SioInput>,
    hal::gpio::DynPullType,
>;

/// Take ownership of a bank 0 GPIO by number.
///
/// # Safety
/// No other handle to this GPIO may exist.  `Ui::init` guarantees this: it
/// drops every typed `Pins` handle except the display and LED pins before
/// calling this, and build.rs rejects button GPIOs that overlap with each
/// other or with the display and LED pins.
unsafe fn take_gpio(
    num: u8,
) -> hal::gpio::Pin<hal::gpio::DynPinId, hal::gpio::DynFunction, hal::gpio::DynPullType> {
    unsafe {
        hal::gpio::new_pin(hal::gpio::DynPinId {
            bank: hal::gpio::DynBankId::Bank0,
            num,
        })
    }
}

/// Drive a button supply GPIO to a fixed level.
fn drive_gpio(num: u8, high: bool) {
    // Safety: see `take_gpio`.
    let pin = unsafe { take_gpio(num) };
    let mut out = pin
        .try_into_function::<hal::gpio::FunctionSioOutput>()
        .ok()
        .expect("SIO is valid on every bank 0 GPIO");
    if high {
        out.set_high().unwrap();
    } else {
        out.set_low().unwrap();
    }
}

pub struct Ui {
    display: DisplayType,
    button: ButtonType,
    led: Ws2812,
}

struct Ws2812 {
    tx: Tx<(pac::PIO0, SM0)>,
}

// WS2812 single-wire program (matches ws2812.pio.h)
//            //     .wrap_target
//    0x6321, //  0: out    x, 1            side 0 [3]
//    0x1223, //  1: jmp    !x, 3           side 1 [2]
//    0x1200, //  2: jmp    0               side 1 [2]
//    0xa242, //  3: nop                    side 0 [2]
//            //     .wrap
const WS2812_PROGRAM: [u16; 4] = [0x6321, 0x1223, 0x1200, 0xa242];

fn ws2812_program() -> Program<32> {
    let mut code = ArrayVec::<u16, 32>::new();
    for instr in WS2812_PROGRAM {
        code.push(instr);
    }
    Program {
        code,
        origin: None,
        wrap: Wrap {
            source: 3,
            target: 0,
        },
        side_set: SideSet::new(false, 1, false),
        // Uses no RP2350-only PIO instructions.
        version: PioVersion::V0,
    }
}

impl Ws2812 {
    fn new(
        pio: hal::pac::PIO0,
        resets: &mut hal::pac::RESETS,
        clocks: &hal::clocks::ClocksManager,
        pin: hal::gpio::Pin<hal::gpio::bank0::Gpio16, hal::gpio::FunctionPio0, hal::gpio::PullDown>,
    ) -> Self {
        let (mut pio, sm0, _, _, _) = pio.split(resets);

        // Load program into PIO instruction memory
        let program = ws2812_program();
        let installed = pio
            .install(&program)
            .expect("failed to install ws2812 PIO program");

        // WS2812 timing: 800kHz, 10 cycles per bit (T1+T2+T3)
        let sys_hz: u32 = clocks.system_clock.freq().to_Hz();
        let cycles_per_bit: u32 = 3 + 3 + 4;
        let target_bit_hz: u32 = 800_000 * cycles_per_bit;
        let div_int: u16 = (sys_hz / target_bit_hz) as u16;
        let div_frac: u8 = ((sys_hz % target_bit_hz) * 256 / target_bit_hz) as u8;
        debug!(
            "WS2812 clk={}Hz div_int={} div_frac={} target_bit_hz={}",
            sys_hz, div_int, div_frac, target_bit_hz
        );

        // Configure SM0
        let (mut sm, _, tx) = PIOBuilder::from_installed_program(installed)
            .set_pins(pin.id().num, 1)
            .side_set_pin_base(pin.id().num)
            .autopull(true)
            .pull_threshold(24)
            .out_shift_direction(ShiftDirection::Left)
            .clock_divisor_fixed_point(div_int, div_frac)
            .build(sm0);

        sm.set_pindirs([(pin.id().num, PinDir::Output)]);
        sm.start();

        Self { tx }
    }

    fn write_color(&mut self, r: u8, g: u8, b: u8) {
        // PIO program expects 24-bit RGB word
        let word = u32::from_be_bytes([r, g, b, 0]);
        // Transmit; autopull handles shifting
        let _ = self.tx.write(word);
        // let just continue the program; no need to wait
    }
}

impl Ui {
    pub fn init(
        pins: hal::gpio::Pins,
        pac_i2c1: hal::pac::I2C1,
        pac_pio0: hal::pac::PIO0,
        pac_resets: &mut hal::pac::RESETS,
        clocks: &hal::clocks::ClocksManager,
    ) -> Self {
        // Keep only the typed pins used below; the other handles are dropped
        // here so the button GPIOs can be taken by number (see `take_gpio`).
        let (gpio10, gpio11, gpio12, gpio13, gpio16) = {
            let hal::gpio::Pins {
                gpio10,
                gpio11,
                gpio12,
                gpio13,
                gpio16,
                ..
            } = pins;
            (gpio10, gpio11, gpio12, gpio13, gpio16)
        };

        // Configure I2C pins for I2C1
        // SDA = GP10, SCL = GP11
        let sda_pin = gpio10.reconfigure::<hal::gpio::FunctionI2c, hal::gpio::PullUp>();
        let scl_pin = gpio11.reconfigure::<hal::gpio::FunctionI2c, hal::gpio::PullUp>();

        let mut display_gnd = gpio13.into_push_pull_output();
        let mut display_vcc = gpio12.into_push_pull_output();
        display_gnd.set_low().unwrap(); // Connect GND
        display_vcc.set_high().unwrap(); // Connect VCC

        // Initialize I2C1
        let mut i2c = hal::I2C::i2c1(
            pac_i2c1,
            sda_pin,
            scl_pin,
            hal::fugit::RateExtU32::kHz(400),
            pac_resets,
            &clocks.peripheral_clock,
        );

        let probe_addresses = [0x3C, 0x3D];
        let mut address = 0x3C;

        // check if a simple i2c read command gets a response from the display at either address
        for &addr in &probe_addresses {
            // Try to read a byte from the display's address; if it fails, we assume the address is not present
            if i2c.read(addr, &mut [0]).is_ok() {
                address = addr;
                info!("Found display at I2C address 0x{:02X}", addr);
                break;
            }
        }

        // check all addresses from 0x08 to 0x77 to see if any other devices respond, and log them for debugging
        for addr_probe in 0x08..=0x77 {
            // NOTE: Avoid reserved addresses (0x00–0x07 and 0x78–0x7F).
            let probe = i2c.write(addr_probe as u8, &[]);

            if probe.is_ok() {
                info!("Found I2C device at 0x{:02X}", addr_probe);
                // Optional: flush or small delay
                // rtt_target::rtt_flush!();
                cortex_m::asm::delay(20_000);
            }
            cortex_m::asm::delay(5_000);
        }

        info!("Using display I2C address 0x{:02X}", address);

        // Initialize the SSD1306 display
        let interface = I2CDisplayInterface::new_custom_address(i2c, address);
        let mut display = Ssd1306::new(interface, DisplaySize128x64, DisplayRotation::Rotate0)
            .into_buffered_graphics_mode();
        display.init().unwrap();
        display.clear(BinaryColor::Off).unwrap();
        display.flush().unwrap();

        // Optional supply pins for a touch module (or a GND next to the input).
        if let Some(num) = BUTTON_GND_GPIO {
            drive_gpio(num, false);
        }
        if let Some(num) = BUTTON_VCC_GPIO {
            drive_gpio(num, true);
        }
        // Safety: see `take_gpio`.
        let mut button = unsafe { take_gpio(BUTTON_GPIO) }
            .try_into_function::<hal::gpio::FunctionSioInput>()
            .ok()
            .expect("SIO is valid on every bank 0 GPIO");
        button.set_pull_type(BUTTON_PULL);
        info!(
            "Button: GPIO{} active-{} gnd={} vcc={}",
            BUTTON_GPIO,
            if BUTTON_ACTIVE_LOW { "low" } else { "high" },
            BUTTON_GND_GPIO,
            BUTTON_VCC_GPIO
        );

        let led_pin = gpio16.into_function::<hal::gpio::FunctionPio0>();
        let mut led = Ws2812::new(pac_pio0, pac_resets, clocks, led_pin);
        led.write_color(0, 0, 0);
        //led.self_test();

        info!("Display initialized");
        Self {
            display,
            button,
            led,
        }
    }

    pub fn is_user_present(&mut self) -> bool {
        if BUTTON_ACTIVE_LOW {
            // Plain push button to GND: the pull-up keeps the pin high
            // until the button is pressed.
            self.button.is_low().unwrap_or(false)
        } else {
            // Touch module (or button to 3V3) drives the pin high when
            // touched.
            self.button.is_high().unwrap_or(false)
        }
    }

    pub fn set_led_idle(&mut self) {
        self.led.write_color(0, 2, 0);
    }

    pub fn set_led_user_needed(&mut self) {
        self.led.write_color(12, 6, 0);
    }

    pub fn set_led_user_confirmed(&mut self) {
        self.led.write_color(0, 20, 0);
    }

    pub fn set_led_activity(&mut self) {
        self.led.write_color(0, 6, 8);
    }

    pub fn set_led_error(&mut self) {
        self.led.write_color(24, 0, 0);
    }

    /// Show animated user-presence prompt.
    ///
    /// `frame` selects the animation step (caller increments over time).
    /// Draws a spinner and "Press button" text so the user knows the device
    /// is waiting for a touch.
    pub fn show_up_prompt(&mut self, frame: u8) {
        let text_style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(BinaryColor::On)
            .build();

        if self.display.clear(BinaryColor::Off).is_err() {
            warn!("Display clear failed");
            return;
        }

        // Title
        if Text::with_baseline(
            "rustyRPFkey Stick",
            Point::new(10, 10),
            text_style,
            Baseline::Top,
        )
        .draw(&mut self.display)
        .is_err()
        {
            return;
        }

        // "Press button" prompt
        if Text::with_baseline(
            "Press button",
            Point::new(10, 25),
            text_style,
            Baseline::Top,
        )
        .draw(&mut self.display)
        .is_err()
        {
            return;
        }

        // Simple spinner animation
        let spinner = match frame % 8 {
            0 => "[*         ]",
            1 => "[ *        ]",
            2 => "[  *       ]",
            3 => "[   *      ]",
            4 => "[    *     ]",
            5 => "[     *    ]",
            6 => "[      *   ]",
            _ => "[       *  ]",
        };
        if Text::with_baseline(spinner, Point::new(10, 45), text_style, Baseline::Top)
            .draw(&mut self.display)
            .is_err()
        {
            return;
        }

        if self.display.flush().is_err() {
            warn!("Display flush failed");
        }
    }

    /// Update display with status information
    pub fn show_status(&mut self, title: &str, status: &str, credential_count: Option<u8>) {
        let text_style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(BinaryColor::On)
            .build();

        // Use Result instead of unwrap to prevent panics
        if self.display.clear(BinaryColor::Off).is_err() {
            warn!("Display clear failed");
            return;
        }

        // Title
        if Text::with_baseline(title, Point::new(10, 10), text_style, Baseline::Top)
            .draw(&mut self.display)
            .is_err()
        {
            warn!("Display draw title failed");
            return;
        }

        // Status
        if Text::with_baseline(status, Point::new(10, 25), text_style, Baseline::Top)
            .draw(&mut self.display)
            .is_err()
        {
            warn!("Display draw status failed");
            return;
        }

        // Credential count - log for debugging
        if let Some(count) = credential_count {
            debug!("UI: Displaying credential count: {}", count);
        } else {
            debug!("UI: Credential count is None");
        }

        // Credential count
        let mut buf = heapless::String::<32>::new();
        use core::fmt::Write as FmtWrite;
        if let Some(credential_count_value) = credential_count {
            let _ =
                FmtWrite::write_fmt(&mut buf, format_args!("Creds: {}", credential_count_value));
        } else {
            let _ = FmtWrite::write_fmt(&mut buf, format_args!("Creds: N/A"));
        }
        if Text::with_baseline(buf.as_str(), Point::new(10, 40), text_style, Baseline::Top)
            .draw(&mut self.display)
            .is_err()
        {
            warn!("Display draw count failed");
            return;
        }

        if self.display.flush().is_err() {
            warn!("Display flush failed");
        }
    }

    pub fn show_wink(&mut self) {
        let text_style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(BinaryColor::On)
            .build();

        for frame in 0..2 {
            self.display.clear(BinaryColor::Off).unwrap();
            Text::with_baseline(
                "rustyRPFkey Stick",
                Point::new(10, 10),
                text_style,
                Baseline::Top,
            )
            .draw(&mut self.display)
            .unwrap();

            let icon = if frame == 0 { "o/" } else { "\\o" };
            Text::with_baseline(icon, Point::new(58, 30), text_style, Baseline::Top)
                .draw(&mut self.display)
                .unwrap();

            Text::with_baseline("WINK", Point::new(40, 45), text_style, Baseline::Top)
                .draw(&mut self.display)
                .unwrap();

            self.display.flush().unwrap();
            if frame == 0 {
                self.led.write_color(0, 0, 32);
            } else {
                self.led.write_color(0, 0, 0);
            }
            delay(12_000_000);
        }
    }
}

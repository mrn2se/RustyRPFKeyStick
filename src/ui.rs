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
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::{InputPin, OutputPin};
use embedded_hal::i2c::I2c;
use ssd1306::{I2CDisplayInterface, Ssd1306, prelude::*};

use hal::pac;
use hal::pio::{PIOBuilder, PIOExt, PinDir, SM0, ShiftDirection, Tx};
use pio::{PioVersion, Program, SideSet, Wrap};
use rp235x_hal as hal;
use rp235x_hal::clocks::Clock;

/// Display and button wiring, chosen at build time (see `wiring_config` in
/// build.rs).
mod wiring_config {
    use rp235x_hal as hal;

    /// A pin as `Pins::new` hands it out.
    type DefaultPin<I> = hal::gpio::Pin<I, hal::gpio::FunctionNull, hal::gpio::PullDown>;
    type Led = hal::gpio::bank0::Gpio16;

    include!(concat!(env!("OUT_DIR"), "/wiring_config.rs"));
}
pub use wiring_config::select_i2c;
use wiring_config::*;

type I2cPin<I> = hal::gpio::Pin<I, hal::gpio::FunctionI2c, hal::gpio::PullUp>;
type OledBus = hal::I2C<OledI2c, (I2cPin<OledSda>, I2cPin<OledScl>), hal::i2c::Controller>;

/// Display resources
pub type DisplayType = Ssd1306<
    I2CInterface<OledBus>,
    DisplaySize128x64,
    ssd1306::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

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
/// calling this, and build.rs rejects GPIOs that are used twice.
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

/// Drive a supply GPIO of the display or button to a fixed level.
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

/// Find and start the display.  Returns `None` if none answers; the key works
/// without it, and the LED still shows its state.
fn init_display(
    mut i2c: OledBus,
    timer: &hal::Timer<hal::timer::CopyableTimer0>,
) -> Option<DisplayType> {
    // The display may just have been switched on; give it 100 ms to answer.
    // Probe with a read: rp235x-hal 0.4 does not report a missing device on a
    // write, and a later write could then wait forever.
    let address = (0..10).find_map(|_| {
        let found = [0x3C, 0x3D]
            .into_iter()
            .find(|&addr| i2c.read(addr, &mut [0]).is_ok());
        if found.is_none() {
            timer.clone().delay_ms(10);
        }
        found
    });
    let Some(address) = address else {
        warn!("No display found, continuing without it");
        return None;
    };
    info!("Found display at I2C address 0x{:02X}", address);

    let interface = I2CDisplayInterface::new_custom_address(i2c, address);
    let mut display = Ssd1306::new(interface, DisplaySize128x64, DisplayRotation::Rotate0)
        .into_buffered_graphics_mode();
    if display.init().is_err() || display.flush().is_err() {
        warn!("Display does not start, continuing without it");
        return None;
    }
    Some(display)
}

pub struct Ui {
    /// `None` if the build has no display or none is connected.
    display: Option<DisplayType>,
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
        oled_i2c: OledI2c,
        pac_pio0: hal::pac::PIO0,
        pac_resets: &mut hal::pac::RESETS,
        clocks: &hal::clocks::ClocksManager,
        timer: &hal::Timer<hal::timer::CopyableTimer0>,
    ) -> Self {
        // Keep only the typed pins used below; the other handles are dropped
        // here so the other GPIOs can be taken by number (see `take_gpio`).
        let (sda, scl, led_pin) = split_pins(pins);

        let display = if OLED_ENABLED {
            if let Some(num) = OLED_GND_GPIO {
                drive_gpio(num, false);
            }
            if let Some(num) = OLED_VCC_GPIO {
                drive_gpio(num, true);
            }
            let i2c = hal::I2C::new_controller(
                oled_i2c,
                sda.reconfigure(),
                scl.reconfigure(),
                hal::fugit::RateExtU32::kHz(400),
                pac_resets,
                clocks.peripheral_clock.freq(),
            );
            init_display(i2c, timer)
        } else {
            // The button may use these pins.
            drop((sda, scl));
            None
        };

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

        let mut led = Ws2812::new(pac_pio0, pac_resets, clocks, led_pin.into_function());
        led.write_color(0, 0, 0);
        //led.self_test();

        info!("UI initialized (display={=bool})", display.is_some());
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

    /// Replace the display content with texts at the given positions.
    /// Does nothing without a display.
    fn draw(&mut self, texts: &[(&str, i32, i32)]) {
        let Some(display) = self.display.as_mut() else {
            return;
        };
        let style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(BinaryColor::On)
            .build();
        // Drawing only changes the frame buffer; `flush` sends it.
        let _ = display.clear(BinaryColor::Off);
        for &(text, x, y) in texts {
            let _ = Text::with_baseline(text, Point::new(x, y), style, Baseline::Top).draw(display);
        }
        if display.flush().is_err() {
            warn!("Display flush failed");
        }
    }

    /// Show animated user-presence prompt.
    ///
    /// `frame` selects the animation step (caller increments over time).
    /// Draws a spinner and "Press button" text so the user knows the device
    /// is waiting for a touch.
    pub fn show_up_prompt(&mut self, frame: u8) {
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
        self.draw(&[
            ("rustyRPFkey Stick", 10, 10),
            ("Press button", 10, 25),
            (spinner, 10, 45),
        ]);
    }

    /// Update display with status information
    pub fn show_status(&mut self, title: &str, status: &str, credential_count: Option<u8>) {
        let mut count = heapless::String::<32>::new();
        use core::fmt::Write as FmtWrite;
        let _ = match credential_count {
            Some(n) => FmtWrite::write_fmt(&mut count, format_args!("Creds: {}", n)),
            None => FmtWrite::write_str(&mut count, "Creds: N/A"),
        };
        self.draw(&[(title, 10, 10), (status, 10, 25), (count.as_str(), 10, 40)]);
    }

    pub fn show_wink(&mut self) {
        for (icon, blue) in [("o/", 32), ("\\o", 0)] {
            self.draw(&[
                ("rustyRPFkey Stick", 10, 10),
                (icon, 58, 30),
                ("WINK", 40, 45),
            ]);
            self.led.write_color(0, 0, blue);
            delay(12_000_000);
        }
    }
}

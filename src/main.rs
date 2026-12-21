//! # Security Stick Firmware
//!
//! This firmware implements a FIDO2/WebAuthn authenticator on RP2350.
//! Features:
//! - FIDO2/CTAP2 protocol support
//! - Secure credential storage
//! - Secure boot preparation (disabled by default for development)
//! - PIN protection
//! - User presence detection via button
//! - OLED display for status
//! - USB HID CTAPHID interface

#![no_std]
#![no_main]

use core::arch::asm;
use defmt::*;
use defmt_rtt as _;
use minicbor::decode::info;
use panic_probe as _;

// Alias for our HAL crate - RP2350 only
use hal::entry;
use rp235x_hal::{self as hal};

mod app;
mod cbor;
mod commissioning;
mod ctap;
mod ctaphid;
mod multicore;
mod otp_key;
mod rng;
mod security_core;
mod storage;
mod ui;
mod usb_ctap;

/// Tell the Boot ROM about our application
/// Safety: Using link_section to place this in the correct flash location
/// is required by the RP2350 boot ROM. The section name ".start_block"
/// is defined in the linker script and ensures proper device initialization.
#[unsafe(link_section = ".start_block")]
#[used]
pub static IMAGE_DEF: hal::block::ImageDef = hal::block::ImageDef::secure_exe();

/// External crystal frequency for RP2350 boards.
const XTAL_FREQ_HZ: u32 = 12_000_000u32;

#[unsafe(link_section = ".data.ram_func")]
#[inline(never)]
fn core0_main(mut app: app::App) -> ! {
    let mut loop_count = 0u32;
    loop {
        loop_count = loop_count.wrapping_add(1);
        if loop_count % 10000 == 0 {
            debug!("Core 0: main loop iteration {}", loop_count / 10000);
            // Simulate gradual stack consumption for testing
            // recursive_function(loop_count / 100000); // Adjust depth for testing
        }
        app.tick();
    }
}

/// Core 1 main function — runs security operations on the second core.
/// Marked to execute from RAM for better performance and to isolate
/// cryptographic operations from flash-access side-channels.
///
/// Safety: This function runs from RAM (via #[link_section]) and
/// is only called once during Core 1 initialization.
#[unsafe(link_section = ".data.ram_func")]
#[inline(never)]
fn core1_main(
    trng: hal::pac::TRNG,
    resets: &mut hal::pac::RESETS,
    timer: hal::Timer<hal::timer::CopyableTimer0>,
) -> ! {
    let mut security_core = match security_core::SecurityCore::init(trng, resets, timer) {
        Ok(core) => core,
        Err(e) => {
            error!("Core 1: Startup failed: {:?}", e);
            multicore::set_startup_error(e);
            loop {
                cortex_m::asm::wfe();
            }
        }
    };

    let mut loop_count = 0u32;
    loop {
        security_core.tick();

        // Periodic debug output
        loop_count = loop_count.wrapping_add(1);
        if loop_count % 100000 == 0 {
            debug!("Core 1: Alive (loop {})", loop_count / 100000);
        }

        // Small yield to prevent busy-waiting but don't sleep deeply
        // wfi() would put core to sleep and might not wake up properly
        cortex_m::asm::wfe();
    }
}

/// Entry point to our bare-metal application.
///
/// Initializes FIDO2 subsystems, display, and user presence detection.
/// Core 0: USB + UI
/// Core 1: Security operations
#[entry]
fn main() -> ! {
    // Grab our singleton objects - take peripherals ONCE
    let mut pac = hal::pac::Peripherals::take().unwrap();

    info!("Core 0: Starting FIDO2 Security Stick");

    setup_stack_limit::<0>();
    info!("Core 0: Hardware stack limit configured");

    // Initialise clocks and the TIMER0 hardware before spawning Core 1 so both
    // cores can use the same 1 MHz hardware counter.
    // Timer<CopyableTimer0> is a zero-sized Copy type — both cores receive an
    // independent typed accessor to the already-running hardware register.
    let mut watchdog = hal::Watchdog::new(pac.WATCHDOG);
    let clocks = hal::clocks::init_clocks_and_plls(
        XTAL_FREQ_HZ,
        pac.XOSC,
        pac.CLOCKS,
        pac.PLL_SYS,
        pac.PLL_USB,
        &mut pac.RESETS,
        &mut watchdog,
    )
    .unwrap();
    let timer = hal::Timer::new_timer0(pac.TIMER0, &mut pac.RESETS, &clocks);

    // Set up SIO first (needed for multicore)
    let mut sio = hal::Sio::new(pac.SIO);

    // Initialize multicore before anything else
    let mut mc = hal::multicore::Multicore::new(&mut pac.PSM, &mut pac.PPB, &mut sio.fifo);
    let cores = mc.cores();
    let core1 = &mut cores[1];

    info!("Core 0: Launching Core 1 for security operations");

    // Spawn Core 1 - it will handle all security operations
    // Core 1 will steal TRNG and RESETS since it's the only core using them
    // Safety: CORE1_STACK is a mutable static that is only accessed here once
    // during initialization before Core 1 starts executing.
    let stack_alloc = unsafe {
        core::ptr::addr_of_mut!(CORE1_STACK)
            .as_mut()
            .unwrap()
            .take()
            .unwrap()
    };

    let mut resets = pac.RESETS;

    // Core 1 steals its own peripherals (TRNG and RESETS)
    // This is safe because:
    // 1. Core 0 never uses TRNG - it's exclusive to Core 1 for RNG operations
    // 2. RESETS is only used during initialization on each core for different peripherals
    // 3. No conflicts between cores

    let _core1_handle = core1.spawn(stack_alloc, move || {
        setup_stack_limit::<1>();
        core1_main(pac.TRNG, &mut resets, timer);
    });

    info!("Core 0: Core 1 launched successfully");

    info!("Core 0: About to call App::init");
    let app = app::App::init(timer, clocks);
    info!("Core 0: App::init returned successfully!");

    // Main loop - handle USB and UI on Core 0
    info!("Core 0: Entering main loop - ready for USB CTAPHID requests");
    info!("Core 0: About to start infinite loop");
    core0_main(app);
}

// test function to test buffer overflow and stack limit - not called in normal operation
fn recursive_function(depth: u32) {
    if depth > 1000 {
        return; // Prevent infinite recursion in this test function
    }

    if depth == 0 {
        struct Foo {}
        let _z = Foo {};
        let x = 42;
        let ptr = &x as *const i32;

        // print raw address of the array for debugging
        debug!("Stack array allocated at: {=usize:x}", ptr as usize);
        // Fill the array to prevent optimization
        return;
    }

    let mut somarray = [0u8; 1024]; // Allocate 1KB on the stack
    // Fill the array to prevent optimization
    for i in 0..somarray.len() {
        somarray[i] = (i % 256) as u8;
    }
    // mark the array as used to prevent optimization
    core::hint::black_box(&somarray);

    // some nops to consume stack without optimizing away
    unsafe {
        asm!("nop");
    }

    recursive_function(depth - 1);
}

// take memory between __stack_core0_start and __stack_core0_end for stack usage

// set const for stack size
const CORE_STACK_SIZE: usize = 0x4000; // 16k x  32 bit words = 64KB

// Stack for Core 1 (64KB for crypto operations with safety margin)
static mut CORE1_STACK: hal::multicore::Stack<CORE_STACK_SIZE> = hal::multicore::Stack::new();

// Stack boundaries defined by the linker script for Core 0
unsafe extern "C" {
    static _stack_end: u8;
    static _stack_start: u8;
}

/// Set up hardware stack limit using ARMv8-M MSPLIM register
/// This provides hardware-based stack overflow protection
fn setup_stack_limit<const CORE: u8>() {
    // Safety: This is inline assembly to configure ARM Cortex-M stack protection.
    // MSPLIM (Main Stack Pointer Limit) is a hardware register that triggers
    // a fault if the stack pointer goes below this limit.
    //
    // For RP2350 Cortex-M33, we need to be careful with MSPLIM:
    // - MSPLIM must be less than current MSP
    // - Setting it too high can cause immediate fault
    // - Must be 8-byte aligned
    unsafe {
        // Get current stack pointer
        let mut sp: u32;
        asm!("mrs {}, msp", out(reg) sp, options(nomem, nostack));

        info!(
            "Configuring stack limit for Core {}: Current SP={=u32:x}",
            CORE, sp
        );

        // stack is reverse growing, so start is higher address and end is lower address
        let core0_stack_start = &_stack_start as *const u8 as u32;
        let core0_stack_end = &_stack_end as *const u8 as u32;

        let core1_stack_end = core::ptr::addr_of!(CORE1_STACK) as u32;
        let core1_stack_start =
            core1_stack_end + (CORE_STACK_SIZE as u32) * (core::mem::size_of::<u32>() as u32);

        let stack_start = match CORE {
            0 => core0_stack_start,
            1 => core1_stack_start,
            _ => defmt::panic!("Invalid CORE value for stack limit setup"),
        };
        let stack_end = match CORE {
            0 => core0_stack_end,
            1 => core1_stack_end,
            _ => defmt::panic!("Invalid CORE value for stack limit setup"),
        };

        info!(
            "Core {} Start={=u32:x} End={=u32:x}, Current={=u32:x}",
            CORE, stack_start, stack_end, sp
        );

        // set stack limit to 60KB below current SP
        let stack_limit = stack_end + 0xF;

        // print log
        info!(
            "Core {} Configuring stack limit: SP={=u32:x} Limit={=u32:x}",
            CORE, sp, stack_limit
        );

        // Ensure 8-byte alignment (required by ARM spec)
        let stack_limit = stack_limit & !0x7;

        // check the stack_limit is below stack_start and above stack_end to avoid immediate fault
        if stack_limit > stack_start || stack_limit < stack_end {
            defmt::panic!(
                "Invalid stack limit configuration for Core {}: limit={=u32:x} is outside of stack bounds (start={=u32:x}, end={=u32:x})",
                CORE,
                stack_limit,
                stack_start,
                stack_end
            );
        }

        // Write to MSPLIM register (Main Stack Pointer Limit)
        asm!("msr msplim, {}", in(reg) stack_limit, options(nomem, nostack));
    }
}

/// Program metadata for `picotool info`
/// Safety: Using link_section to place metadata in the correct location
/// for the picotool utility. The section ".bi_entries" is defined in
/// the linker script and does not affect program execution.
#[unsafe(link_section = ".bi_entries")]
#[used]
pub static PICOTOOL_ENTRIES: [hal::binary_info::EntryAddr; 5] = [
    hal::binary_info::rp_cargo_bin_name!(),
    hal::binary_info::rp_cargo_version!(),
    hal::binary_info::rp_program_description!(c"FIDO2 Security Stick"),
    hal::binary_info::rp_cargo_homepage_url!(),
    hal::binary_info::rp_program_build_attribute!(),
];

// End of file

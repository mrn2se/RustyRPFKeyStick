//! USB CTAPHID placeholder implementation.

use core::cell::UnsafeCell;

use usb_device::class_prelude::*;
use usb_device::device::UsbRev;
use usb_device::prelude::*;
use usbd_hid::hid_class::HIDClass;

use core::cell::RefCell;
use cortex_m::peripheral::NVIC;
use critical_section::Mutex;
use heapless::Deque;
use rp235x_hal as hal;

type UsbReport = [u8; 64];

// USB VID/PID generated at build time by build.rs.
// Default: pid.codes open-source VID 0x1209 / PID 0x0009 (https://pid.codes/pids/)
// Override at build time: USB_VID=1209 USB_PID=0009 cargo build
include!(concat!(env!("OUT_DIR"), "/usb_ids.rs"));

/// How often the host polls the endpoints; one 64-byte report per interval.
const POLL_INTERVAL_MS: u8 = 5;

// Queue for USB reports received in interrupt handler.  While it is full the
// USB interrupt stays masked: the report then waits in the endpoint and the
// hardware makes the host retry, so nothing is lost.
static USB_REPORT_QUEUE: Mutex<RefCell<Deque<UsbReport, 4>>> =
    Mutex::new(RefCell::new(Deque::new()));

/// A cell type that allows static mutable access via unsafe getter.
///
/// Safety invariants:
/// 1. Must only be initialized once during device startup
/// 2. Must use critical sections or other synchronization for multi-core access
/// 3. The pattern here is safe because USB is initialized once on Core 0 before
///    any concurrent access, and subsequent access is synchronized via interrupts
///    being masked during critical operations.
struct StaticCell<T>(UnsafeCell<T>);

// Safety: Access is synchronized via critical sections and interrupt masking
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    /// Get a mutable reference to the inner value.
    ///
    /// # Safety
    /// Caller must ensure exclusive access through external synchronization.
    /// In this module, safety is ensured by:
    /// - Single-time initialization before any concurrent access
    /// - Interrupt masking during access from main loop
    /// - Critical sections in the interrupt handler
    unsafe fn get(&self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

static USB_BUS: StaticCell<Option<UsbBusAllocator<hal::usb::UsbBus>>> = StaticCell::new(None);
static USB_DEV: StaticCell<Option<UsbDevice<'static, hal::usb::UsbBus>>> = StaticCell::new(None);
static USB_STRINGS: StaticCell<Option<[StringDescriptors; 3]>> = StaticCell::new(None);
static USB_HID: StaticCell<Option<HIDClass<'static, hal::usb::UsbBus>>> = StaticCell::new(None);

// Flag to track if interrupt-based polling should be active
static USB_INTERRUPT_ACTIVE: Mutex<RefCell<bool>> = Mutex::new(RefCell::new(false));

pub struct UsbCtap {
    usb_dev: &'static mut UsbDevice<'static, hal::usb::UsbBus>,
    hid: &'static mut HIDClass<'static, hal::usb::UsbBus>,
}

// FIDO CTAPHID report descriptor (64-byte in/out)
const FIDO_HID_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (U2F HID Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, // Usage (Input Report Data)
    0x15, 0x00, // Logical Minimum (0)
    0x26, 0xFF, 0x00, // Logical Maximum (255)
    0x75, 0x08, // Report Size (8)
    0x95, 0x40, // Report Count (64)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x09, 0x21, // Usage (Output Report Data)
    0x15, 0x00, // Logical Minimum (0)
    0x26, 0xFF, 0x00, // Logical Maximum (255)
    0x75, 0x08, // Report Size (8)
    0x95, 0x40, // Report Count (64)
    0x91, 0x02, // Output (Data,Var,Abs)
    0xC0, // End Collection
];

impl UsbCtap {
    pub fn init(
        usb: hal::pac::USB,
        usb_dpram: hal::pac::USB_DPRAM,
        usb_clock: hal::clocks::UsbClock,
        resets: &mut hal::pac::RESETS,
    ) -> Self {
        let usb_bus = hal::usb::UsbBus::new(usb, usb_dpram, usb_clock, true, resets);

        // Safety: USB is initialized exactly once during device startup on Core 0.
        // After this initialization, access is synchronized through:
        // 1. Main loop (Core 0) calls poll() with interrupts enabled
        // 2. USB interrupt handler uses critical sections
        // 3. No concurrent mutable access to the same USB state
        unsafe {
            let bus_slot = USB_BUS.get();
            *bus_slot = Some(UsbBusAllocator::new(usb_bus));
            let allocator = bus_slot.as_ref().unwrap();

            let hid_slot = USB_HID.get();
            *hid_slot = Some(HIDClass::new(
                allocator,
                FIDO_HID_REPORT_DESCRIPTOR,
                POLL_INTERVAL_MS,
            ));
            let hid = hid_slot.as_mut().unwrap();

            let strings_slot = USB_STRINGS.get();
            *strings_slot = Some([
                StringDescriptors::new(LangID::EN)
                    .manufacturer("rustyRPFkey Stick")
                    .product("rustyRPFkey")
                    .serial_number("000001"),
                StringDescriptors::new(LangID::EN_US)
                    .manufacturer("rustyRPFkey Stick (EN_US)")
                    .product("rustyRPFkey (EN_US)")
                    .serial_number("000001"),
                StringDescriptors::new(LangID::EN_GB)
                    .manufacturer("rustyRPFkey Stick (EN_GB)")
                    .product("rustyRPFkey (EN_GB)")
                    .serial_number("000001"),
            ]);
            let strings = strings_slot.as_ref().unwrap();

            let dev_slot = USB_DEV.get();
            *dev_slot = Some(
                // VID/PID from build.rs (default: pid.codes 0x1209:0x0009)
                UsbDeviceBuilder::new(allocator, UsbVidPid(USB_VID, USB_PID))
                    .max_packet_size_0(64)
                    .unwrap()
                    .strings(&strings[..])
                    .unwrap()
                    .device_class(0x00)
                    .usb_rev(UsbRev::Usb210)
                    .build(),
            );

            let usb_dev = dev_slot.as_mut().unwrap();

            // Enable USB interrupt
            NVIC::unmask(hal::pac::Interrupt::USBCTRL_IRQ);

            // Activate interrupt-based polling
            critical_section::with(|cs| {
                *USB_INTERRUPT_ACTIVE.borrow_ref_mut(cs) = true;
            });

            Self { usb_dev, hid }
        }
    }

    /// Poll USB device - called from main loop for compatibility
    /// The interrupt handler also polls for time-critical operations
    pub fn poll(&mut self) {
        // Polling is needed even with interrupts active for proper HID report handling
        // The interrupt handles protocol-level operations, main loop handles report I/O
        let hid_ref: &mut HIDClass<'static, hal::usb::UsbBus> = self.hid;
        let _ = self.usb_dev.poll(&mut [hid_ref]);
    }

    pub fn read_report(&mut self, buf: &mut [u8; 64]) -> Result<usize, UsbError> {
        // Read from the queue populated by the interrupt handler
        let report_opt = critical_section::with(|cs| {
            let mut queue = USB_REPORT_QUEUE.borrow_ref_mut(cs);
            queue.pop_front()
        });
        if report_opt.is_some() {
            unmask_usb_interrupt();
        }

        if let Some(report) = report_opt {
            let len = report
                .iter()
                .rposition(|&x| x != 0)
                .map(|i| i + 1)
                .unwrap_or(64);
            buf.copy_from_slice(&report);
            Ok(len)
        } else {
            Ok(0)
        }
    }

    pub fn write_report(&mut self, buf: &[u8]) -> Result<usize, UsbError> {
        // Mask USB interrupt to prevent data race with dev.poll() in the
        // interrupt handler. Both push_raw_input() and poll() access shared
        // endpoint state that is not internally synchronized.
        NVIC::mask(hal::pac::Interrupt::USBCTRL_IRQ);
        cortex_m::asm::dsb(); // Ensure mask takes effect before endpoint access

        let result = (self.hid).push_raw_input(buf);

        unmask_usb_interrupt();

        if let Ok(len) = result {
            defmt::debug!("USB: Wrote {} bytes to host", len);
        }
        result
    }
}

fn report_queue_full() -> bool {
    critical_section::with(|cs| USB_REPORT_QUEUE.borrow_ref(cs).is_full())
}

/// Re-enable the USB interrupt, unless there is no room for another report.
fn unmask_usb_interrupt() {
    if !report_queue_full() {
        // Safety: the interrupt was enabled during init; the handler only
        // relies on state that is initialized before that.
        unsafe { NVIC::unmask(hal::pac::Interrupt::USBCTRL_IRQ) };
    }
}

/// Poll USB stack from IRQ context. Safe to call from the USB interrupt.
pub fn usb_interrupt() {
    // Safety: This function is called from USB interrupt context.
    // Access to USB_DEV and USB_HID is safe because:
    // 1. They are initialized before enabling interrupts
    // 2. Interrupt handler and main loop don't access same fields simultaneously
    // 3. USB hardware ensures proper sequencing of operations
    unsafe {
        let dev_slot = USB_DEV.get();
        let hid_slot = USB_HID.get();

        if let (Some(dev), Some(hid)) = (dev_slot.as_mut(), hid_slot.as_mut()) {
            let poll_result = dev.poll(&mut [hid]);
            if poll_result {
                // Try to read a report and queue it
                let mut report = [0u8; 64];
                if let Ok(len) = hid.pull_raw_output(&mut report) {
                    if len > 0 {
                        critical_section::with(|cs| {
                            let mut queue = USB_REPORT_QUEUE.borrow_ref_mut(cs);
                            let _ = queue.push_back(report);
                        });
                        if report_queue_full() {
                            NVIC::mask(hal::pac::Interrupt::USBCTRL_IRQ);
                        }
                    }
                }
            }
        }
    }
}

use rp235x_hal::pac::interrupt;

// Export a symbol that can be used as the USB IRQ handler name in the vector table.
// On RP chips this is commonly `USBCTRL_IRQ`. If your board/RT requires a different
// name, adapt the export accordingly.
#[interrupt]
fn USBCTRL_IRQ() {
    usb_interrupt();
}

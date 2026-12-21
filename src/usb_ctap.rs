//! USB device with the FIDO HID interface.

use usb_device::class_prelude::*;
use usb_device::device::UsbRev;
use usb_device::prelude::*;
use usbd_hid::hid_class::HIDClass;

use core::cell::RefCell;
use cortex_m::peripheral::NVIC;
use cortex_m::singleton;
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

type Bus = hal::usb::UsbBus;

/// USB device and HID class.  Both the main loop and the USB interrupt use
/// them, always inside a critical section.
struct UsbStack {
    dev: UsbDevice<'static, Bus>,
    hid: HIDClass<'static, Bus>,
}

static USB_STACK: Mutex<RefCell<Option<UsbStack>>> = Mutex::new(RefCell::new(None));

/// Report I/O for the main loop.  Create it with `init`, once.
pub struct UsbCtap(());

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

        let allocator: &'static UsbBusAllocator<Bus> =
            singleton!(: UsbBusAllocator<Bus> = UsbBusAllocator::new(usb_bus)).unwrap();
        let strings: &'static [StringDescriptors<'static>; 3] =
            singleton!(: [StringDescriptors<'static>; 3] = [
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
            ])
            .unwrap();

        let hid = HIDClass::new(allocator, FIDO_HID_REPORT_DESCRIPTOR, POLL_INTERVAL_MS);
        // VID/PID from build.rs (default: pid.codes 0x1209:0x0009)
        let dev = UsbDeviceBuilder::new(allocator, UsbVidPid(USB_VID, USB_PID))
            .max_packet_size_0(64)
            .unwrap()
            .strings(&strings[..])
            .unwrap()
            .device_class(0x00)
            .usb_rev(UsbRev::Usb210)
            .build();

        critical_section::with(|cs| {
            USB_STACK.borrow_ref_mut(cs).replace(UsbStack { dev, hid });
        });
        // Safety: the interrupt handler only uses USB_STACK, which is ready.
        unsafe { NVIC::unmask(hal::pac::Interrupt::USBCTRL_IRQ) };

        Self(())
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
        let result = critical_section::with(|cs| match USB_STACK.borrow_ref_mut(cs).as_mut() {
            Some(usb) => usb.hid.push_raw_input(buf),
            None => Err(UsbError::InvalidState),
        });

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

/// Poll the USB stack from the USB interrupt and queue a received report.
fn usb_interrupt() {
    critical_section::with(|cs| {
        let mut stack = USB_STACK.borrow_ref_mut(cs);
        let Some(UsbStack { dev, hid }) = stack.as_mut() else {
            return;
        };
        if !dev.poll(&mut [hid]) {
            return;
        }
        let mut report = [0u8; 64];
        if matches!(hid.pull_raw_output(&mut report), Ok(len) if len > 0) {
            let mut queue = USB_REPORT_QUEUE.borrow_ref_mut(cs);
            let _ = queue.push_back(report);
            if queue.is_full() {
                NVIC::mask(hal::pac::Interrupt::USBCTRL_IRQ);
            }
        }
    });
}

use rp235x_hal::pac::interrupt;

// Export a symbol that can be used as the USB IRQ handler name in the vector table.
// On RP chips this is commonly `USBCTRL_IRQ`. If your board/RT requires a different
// name, adapt the export accordingly.
#[interrupt]
fn USBCTRL_IRQ() {
    usb_interrupt();
}

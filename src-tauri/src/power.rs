use std::sync::{
    atomic::{AtomicBool, Ordering},
    OnceLock,
};
use tauri::Manager;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static DISPLAY_OFF: AtomicBool = AtomicBool::new(false);
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
static ON_EVENT: OnceLock<Box<dyn Fn(&'static str) + Send + Sync>> = OnceLock::new();

pub fn set_active(active: bool) {
    ACTIVE.store(active, Ordering::SeqCst);
}
fn suspend() {
    if let Some(handler) = ON_EVENT.get() {
        handler("powerSuspend");
    }
}
fn display_off() {
    if !DISPLAY_OFF.swap(true, Ordering::SeqCst) {
        if let Some(handler) = ON_EVENT.get() {
            handler("powerDisplayOff");
        }
    }
}
fn display_on() {
    if DISPLAY_OFF.swap(false, Ordering::SeqCst) {
        if let Some(handler) = ON_EVENT.get() {
            handler("powerDisplayOn");
        }
    }
}
fn wake() {
    DISPLAY_OFF.store(false, Ordering::SeqCst);
    if let Some(handler) = ON_EVENT.get() {
        handler("powerWake");
    }
    if let Some(window) = APP.get().and_then(|app| app.get_webview_window("main")) {
        let _ = window.eval("window.dispatchEvent(new Event('checkcc:resume'))");
    }
}
pub fn start<F>(app: tauri::AppHandle, on_event: F)
where
    F: Fn(&'static str) + Send + Sync + 'static,
{
    let _ = APP.set(app);
    let _ = ON_EVENT.set(Box::new(on_event));
    #[cfg(target_os = "macos")]
    unsafe {
        mac_observers();
    }
    std::thread::spawn(platform_loop);
}

#[cfg(windows)]
fn platform_loop() {
    use std::{ptr::null, thread, time::Duration};
    use windows_sys::{
        core::GUID,
        Win32::{
            Foundation::HANDLE,
            System::{
                LibraryLoader::GetModuleHandleW,
                Power::{
                    RegisterPowerSettingNotification, RegisterSuspendResumeNotification,
                    SetThreadExecutionState, UnregisterPowerSettingNotification,
                    UnregisterSuspendResumeNotification, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
                    POWERBROADCAST_SETTING,
                },
                RemoteDesktop::{WTSRegisterSessionNotification, WTSUnRegisterSessionNotification},
            },
            UI::WindowsAndMessaging::*,
        },
    };
    const GUID_CONSOLE_DISPLAY_STATE: GUID = GUID {
        data1: 0x6fe69556,
        data2: 0x704a,
        data3: 0x47a0,
        data4: [0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47],
    };
    const PBT_POWERSETTINGCHANGE_W: usize = 0x8013;
    const WTS_SESSION_LOCK_W: usize = 7;
    const WTS_SESSION_UNLOCK_W: usize = 8;

    unsafe extern "system" fn procedure(
        hwnd: windows_sys::Win32::Foundation::HWND,
        message: u32,
        w: usize,
        l: isize,
    ) -> isize {
        if message == WM_POWERBROADCAST {
            if w == 4 {
                suspend();
            } else if matches!(w, 7 | 18) {
                wake();
            } else if w == PBT_POWERSETTINGCHANGE_W && l != 0 {
                let setting = &*(l as *const POWERBROADCAST_SETTING);
                let is_display_guid = setting.PowerSetting.data1 == GUID_CONSOLE_DISPLAY_STATE.data1
                    && setting.PowerSetting.data2 == GUID_CONSOLE_DISPLAY_STATE.data2
                    && setting.PowerSetting.data3 == GUID_CONSOLE_DISPLAY_STATE.data3
                    && setting.PowerSetting.data4 == GUID_CONSOLE_DISPLAY_STATE.data4;
                if is_display_guid && setting.DataLength >= 4 {
                    let state = u32::from_ne_bytes([
                        *setting.Data.as_ptr(),
                        *setting.Data.as_ptr().add(1),
                        *setting.Data.as_ptr().add(2),
                        *setting.Data.as_ptr().add(3),
                    ]);
                    if state == 0 {
                        display_off();
                    } else if state == 1 {
                        display_on();
                    }
                }
            }
        } else if message == WM_WTSSESSION_CHANGE {
            if w == WTS_SESSION_LOCK_W {
                display_off();
            } else if w == WTS_SESSION_UNLOCK_W {
                wake();
            }
        }
        unsafe { DefWindowProcW(hwnd, message, w, l) }
    }
    unsafe {
        let class: Vec<u16> = "EnvGuardCCPower\0".encode_utf16().collect();
        let instance = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        // An invisible top-level window receives power broadcasts; message-only windows do not.
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            null(),
        );
        let mut suspend_notify = 0;
        let mut display_notify = 0;
        if !hwnd.is_null() {
            WTSRegisterSessionNotification(hwnd, 0);
            // Required on Windows 10/11 Modern Standby (S0ix) so PBT_APMSUSPEND/PBT_APMRESUME* are delivered.
            suspend_notify = RegisterSuspendResumeNotification(hwnd as HANDLE, DEVICE_NOTIFY_WINDOW_HANDLE);
            display_notify = RegisterPowerSettingNotification(
                hwnd as HANDLE,
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            );
        }
        let mut previous = false;
        loop {
            let active = ACTIVE.load(Ordering::SeqCst);
            if active != previous {
                SetThreadExecutionState(if active {
                    ES_CONTINUOUS | ES_SYSTEM_REQUIRED
                } else {
                    ES_CONTINUOUS
                });
                previous = active;
            }
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if APP.get().is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        SetThreadExecutionState(ES_CONTINUOUS);
        if display_notify != 0 {
            UnregisterPowerSettingNotification(display_notify);
        }
        if suspend_notify != 0 {
            UnregisterSuspendResumeNotification(suspend_notify);
        }
        if !hwnd.is_null() {
            WTSUnRegisterSessionNotification(hwnd);
            DestroyWindow(hwnd);
        }
    }
}

#[cfg(target_os = "macos")]
unsafe fn mac_observers() {
    use objc::{
        class,
        declare::ClassDecl,
        msg_send,
        runtime::{Object, Sel},
        sel, sel_impl,
    };
    extern "C" fn suspended(_: &Object, _: Sel, _: *mut Object) {
        suspend();
    }
    extern "C" fn resumed(_: &Object, _: Sel, _: *mut Object) {
        wake();
    }
    extern "C" fn screen_slept(_: &Object, _: Sel, _: *mut Object) {
        display_off();
    }
    extern "C" fn screen_woke(_: &Object, _: Sel, _: *mut Object) {
        display_on();
    }
    let mut declaration = ClassDecl::new("EnvGuardCCPowerObserver", class!(NSObject)).unwrap();
    declaration.add_method(
        sel!(suspended:),
        suspended as extern "C" fn(&Object, Sel, *mut Object),
    );
    declaration.add_method(
        sel!(resumed:),
        resumed as extern "C" fn(&Object, Sel, *mut Object),
    );
    declaration.add_method(
        sel!(screenSlept:),
        screen_slept as extern "C" fn(&Object, Sel, *mut Object),
    );
    declaration.add_method(
        sel!(screenWoke:),
        screen_woke as extern "C" fn(&Object, Sel, *mut Object),
    );
    let observer: *mut Object = msg_send![declaration.register(), new];
    let workspace: *mut Object = msg_send![class!(NSWorkspace), sharedWorkspace];
    let center: *mut Object = msg_send![workspace, notificationCenter];
    let sleep_name: *mut Object = msg_send![class!(NSString), stringWithUTF8String: b"NSWorkspaceWillSleepNotification\0".as_ptr()];
    let _: () = msg_send![center, addObserver: observer selector: sel!(suspended:) name: sleep_name object: std::ptr::null_mut::<Object>()];
    let screen_sleep: *mut Object = msg_send![class!(NSString), stringWithUTF8String: b"NSWorkspaceScreensDidSleepNotification\0".as_ptr()];
    let _: () = msg_send![center, addObserver: observer selector: sel!(screenSlept:) name: screen_sleep object: std::ptr::null_mut::<Object>()];
    let screen_wake: *mut Object = msg_send![class!(NSString), stringWithUTF8String: b"NSWorkspaceScreensDidWakeNotification\0".as_ptr()];
    let _: () = msg_send![center, addObserver: observer selector: sel!(screenWoke:) name: screen_wake object: std::ptr::null_mut::<Object>()];
    for name in [
        "NSWorkspaceDidWakeNotification\0",
        "NSWorkspaceSessionDidBecomeActiveNotification\0",
    ] {
        let name: *mut Object = msg_send![class!(NSString), stringWithUTF8String: name.as_ptr()];
        let _: () = msg_send![center, addObserver: observer selector: sel!(resumed:) name: name object: std::ptr::null_mut::<Object>()];
    }
    // Ordinary screen unlock does not always activate a different workspace session.
    let distributed: *mut Object =
        msg_send![class!(NSDistributedNotificationCenter), defaultCenter];
    let unlock: *mut Object =
        msg_send![class!(NSString), stringWithUTF8String: b"com.apple.screenIsUnlocked\0".as_ptr()];
    let _: () = msg_send![distributed, addObserver: observer selector: sel!(resumed:) name: unlock object: std::ptr::null_mut::<Object>()];
}

#[cfg(target_os = "macos")]
fn platform_loop() {
    use core_foundation::{
        base::TCFType,
        string::{CFString, CFStringRef},
    };
    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOPMAssertionCreateWithName(
            kind: CFStringRef,
            level: u32,
            name: CFStringRef,
            id: *mut u32,
        ) -> i32;
        fn IOPMAssertionRelease(id: u32) -> i32;
    }
    // Apple IOKit kIOPMAssertionLevelOn == 255 (1 is kIOPMAssertionLevelOff == 0 vs 255).
    const K_IOPM_ASSERTION_LEVEL_ON: u32 = 255;
    let mut assertion = None;
    loop {
        let active = ACTIVE.load(Ordering::SeqCst);
        if active && assertion.is_none() {
            let kind = CFString::new("PreventUserIdleSystemSleep");
            let name = CFString::new("EnvGuardCC protection");
            let mut id = 0;
            if unsafe {
                IOPMAssertionCreateWithName(
                    kind.as_concrete_TypeRef(),
                    K_IOPM_ASSERTION_LEVEL_ON,
                    name.as_concrete_TypeRef(),
                    &mut id,
                )
            } == 0
            {
                assertion = Some(id);
            }
        } else if !active {
            if let Some(id) = assertion.take() {
                unsafe {
                    IOPMAssertionRelease(id);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform_loop() {}

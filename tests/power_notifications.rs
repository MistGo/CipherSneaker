#![cfg(windows)]

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ciphersneaker::win_security::{observe_window_message, LockTrigger, SessionEvents};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    PostMessageW, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
    WTS_SESSION_LOCK,
};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::platform::windows::EventLoopBuilderExtWindows;
use winit::window::{Window, WindowAttributes, WindowId};

#[derive(Debug)]
enum Wake {
    MessagesPosted,
}

struct Harness {
    window: Option<Arc<Window>>,
    hwnd: Arc<AtomicIsize>,
    events: SessionEvents,
    observed: Arc<Mutex<Vec<LockTrigger>>>,
    deadline: Instant,
}

impl Harness {
    fn drain(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(trigger) = self.events.take_lock_trigger() {
            self.observed
                .lock()
                .expect("observed trigger lock")
                .push(trigger);
            event_loop.exit();
        } else if Instant::now() >= self.deadline {
            event_loop.exit();
        } else {
            event_loop.set_control_flow(ControlFlow::WaitUntil(self.deadline));
        }
    }
}

impl ApplicationHandler<Wake> for Harness {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }
        let window = event_loop
            .create_window(WindowAttributes::default().with_visible(false))
            .expect("hidden test window");
        let handle = window.window_handle().expect("window handle");
        let RawWindowHandle::Win32(handle) = handle.as_raw() else {
            panic!("expected a Win32 window handle");
        };
        self.hwnd.store(handle.hwnd.get(), Ordering::Release);
        self.window = Some(Arc::new(window));
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.deadline));
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, _event: Wake) {
        self.drain(event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.drain(event_loop);
    }

    fn window_event(&mut self, _event_loop: &ActiveEventLoop, _id: WindowId, _event: WindowEvent) {}
}

#[test]
fn actual_winit_message_hook_collects_posted_windows_notifications() {
    let events = SessionEvents::new();
    let hook_events = events.clone();
    let mut builder = EventLoop::<Wake>::with_user_event();
    builder.with_any_thread(true).with_msg_hook(move |message| {
        // SAFETY: winit supplies a valid MSG pointer for the duration of this
        // callback. The hook only records the request and never dispatches
        // the message itself.
        unsafe { observe_window_message(message, &hook_events) };
        false
    });
    let event_loop = builder.build().expect("test event loop");
    let proxy = event_loop.create_proxy();
    let hwnd = Arc::new(AtomicIsize::new(0));
    let poster_hwnd = Arc::clone(&hwnd);

    let poster = thread::spawn(move || -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let raw_handle = loop {
            let value = poster_hwnd.load(Ordering::Acquire);
            if value != 0 {
                break value;
            }
            if Instant::now() >= deadline {
                return Err("hidden test window was not created".to_owned());
            }
            thread::sleep(Duration::from_millis(10));
        };
        let window = HWND(raw_handle as *mut core::ffi::c_void);
        // SAFETY: the HWND belongs to the live hidden test window and carries
        // no pointers in lParam for these notifications.
        unsafe {
            PostMessageW(
                Some(window),
                WM_POWERBROADCAST,
                WPARAM(PBT_APMSUSPEND as usize),
                LPARAM(0),
            )
            .map_err(|error| format!("post suspend: {error}"))?;
            PostMessageW(
                Some(window),
                WM_POWERBROADCAST,
                WPARAM(PBT_APMRESUMEAUTOMATIC as usize),
                LPARAM(0),
            )
            .map_err(|error| format!("post resume: {error}"))?;
            PostMessageW(
                Some(window),
                WM_WTSSESSION_CHANGE,
                WPARAM(WTS_SESSION_LOCK as usize),
                LPARAM(0),
            )
            .map_err(|error| format!("post session lock: {error}"))?;
        }
        proxy
            .send_event(Wake::MessagesPosted)
            .map_err(|error| format!("wake event loop: {error}"))
    });

    let observed = Arc::new(Mutex::new(Vec::new()));
    let mut harness = Harness {
        window: None,
        hwnd,
        events,
        observed: Arc::clone(&observed),
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let loop_result = event_loop.run_app(&mut harness);
    poster
        .join()
        .expect("poster thread must not panic")
        .expect("post synthetic notifications");
    loop_result.expect("winit event loop must finish cleanly");

    assert_eq!(
        *observed.lock().expect("observed trigger lock"),
        vec![LockTrigger::Suspend]
    );
}

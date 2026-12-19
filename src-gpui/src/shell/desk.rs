//! The desktop monitor's window, as the system sees it: never activated by
//! a click, dragged by any point unless locked and never past its
//! display's work area, a double click showing
//! Argus and a right click opening its menu; above other windows or among
//! them, translucent or not, and passing clicks through when asked. The
//! interface draws its content (`frontend::monitors`).
//!
//! The pointer is handled here, before GPUI sees it: a drag moves the window
//! by the pointer's travel on the screen, which stays right however fast the
//! pointer goes, and the menu runs its own message loop outside GPUI's event
//! handling, as the tray's menu does. Resting on a group of readings opens
//! the card of its device beside the window (`hover`).
mod hover;

pub(crate) use hover::{Placed, Spot, hovered, set_spots, shown_rect, spot, spot_count};

use super::{RUNTIME, show_main, wide};
use crate::settings::{DeskLayout, DesktopMonitor};
use argus_core::tr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::{
    ClientToScreen, GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL,
    MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint, MonitorFromRect, MonitorFromWindow,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetDoubleClickTime, ReleaseCapture, SetCapture};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

/// The window cannot be dragged.
static LOCKED: AtomicBool = AtomicBool::new(false);
/// Last layered alpha applied to the desktop monitor window (`0` when unset).
static APPLIED_ALPHA: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// A press on the window: where the pointer and the window's client area
/// were (screen pixels), and whether it has moved the window yet.
static PRESS: Mutex<Option<Press>> = Mutex::new(None);
/// When the last click without a drag ended, for a double click.
static CLICKED: Mutex<Option<Instant>> = Mutex::new(None);
/// Wake the view even if neither the readings nor the window size changed.
/// A burst of broadcasts only needs the latest display layout.
static DISPLAY_CHANGES: Mutex<Option<(isize, smol::channel::Sender<()>)>> = Mutex::new(None);

/// Bounded rechecks after foreground and minimize transitions: the first
/// event of a batch fixes these deadlines, later events only mark a trailing
/// recheck. `ORDER_TAIL_TIMER` runs once after a busy batch and then stops.
const ORDER_TIMERS: [(usize, u32); 3] = [(0x4453_4B11, 80), (0x4453_4B12, 200), (0x4453_4B13, 380)];
const ORDER_TAIL_TIMER: usize = 0x4453_4B14;
const ORDER_TAIL_DELAY: u32 = 80;
const ORDER_ALL_TIMERS: [usize; 4] = [
    ORDER_TIMERS[0].0,
    ORDER_TIMERS[1].0,
    ORDER_TIMERS[2].0,
    ORDER_TAIL_TIMER,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerPhase {
    Idle,
    Batch,
    Tail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerStep {
    Ignore,
    Settle,
    SettleAndTail,
    SettleAndStop,
}

struct ReorderTimers {
    hwnd: isize,
    phase: TimerPhase,
    trailing: bool,
}

impl ReorderTimers {
    const fn new() -> Self {
        Self {
            hwnd: 0,
            phase: TimerPhase::Idle,
            trailing: false,
        }
    }

    /// The first event of a batch arms its fixed timers; later events only
    /// mark a needed trailing recheck and never move the deadlines.
    fn event(&mut self, hwnd: isize) -> bool {
        if self.hwnd == hwnd && self.phase == TimerPhase::Batch {
            self.trailing = true;
            return false;
        }
        if self.hwnd == hwnd && self.phase == TimerPhase::Tail {
            return false;
        }
        self.hwnd = hwnd;
        self.phase = TimerPhase::Batch;
        self.trailing = false;
        true
    }

    fn timer(&mut self, hwnd: isize, id: usize) -> TimerStep {
        if self.hwnd != hwnd || self.phase == TimerPhase::Idle {
            return TimerStep::Ignore;
        }
        match (self.phase, id) {
            (TimerPhase::Batch, id) if id == ORDER_TIMERS[2].0 => {
                if self.trailing {
                    self.trailing = false;
                    self.phase = TimerPhase::Tail;
                    TimerStep::SettleAndTail
                } else {
                    self.phase = TimerPhase::Idle;
                    TimerStep::SettleAndStop
                }
            }
            (TimerPhase::Batch, id) if id == ORDER_TIMERS[0].0 || id == ORDER_TIMERS[1].0 => {
                TimerStep::Settle
            }
            (TimerPhase::Tail, id) if id == ORDER_TAIL_TIMER => {
                self.trailing = false;
                self.phase = TimerPhase::Idle;
                TimerStep::SettleAndStop
            }
            _ => TimerStep::Ignore,
        }
    }

    fn clear(&mut self, hwnd: isize) -> bool {
        if self.hwnd != hwnd {
            return false;
        }
        self.hwnd = 0;
        self.phase = TimerPhase::Idle;
        self.trailing = false;
        true
    }

    fn tail_failed(&mut self, hwnd: isize) {
        if self.hwnd == hwnd && self.phase == TimerPhase::Tail {
            self.phase = TimerPhase::Idle;
            self.trailing = false;
        }
    }
}

static REORDER_TIMERS: Mutex<ReorderTimers> = Mutex::new(ReorderTimers::new());

#[derive(Clone, Copy)]
struct Order {
    hwnd: isize,
    topmost: bool,
    test: bool,
}

/// The open desktop monitor whose ordinary z-order follows the desktop.
static ORDER: Mutex<Option<Order>> = Mutex::new(None);

#[derive(Clone, Copy)]
struct Press {
    pointer: POINT,
    origin: POINT,
    moved: bool,
}

/// How far the pointer travels before a press becomes a drag.
fn drag_threshold() -> (i32, i32) {
    unsafe {
        (
            GetSystemMetrics(SM_CXDRAG).max(1),
            GetSystemMetrics(SM_CYDRAG).max(1),
        )
    }
}

fn cursor() -> POINT {
    let mut point = POINT::default();
    let _ = unsafe { GetCursorPos(&mut point) };
    point
}

/// The client area's top-left corner on the screen.
fn client_origin(hwnd: HWND) -> POINT {
    let mut origin = POINT::default();
    let _ = unsafe { ClientToScreen(hwnd, &mut origin) };
    origin
}

fn emit(event: crate::native_runtime::DesktopMonitorEvent) {
    if let Some(app) = RUNTIME.host.get() {
        app.emit(crate::native_runtime::HostEvent::DesktopMonitor(event));
    }
}

fn is_test() -> bool {
    std::env::args().any(|arg| arg == "--test")
}

fn progman() -> Option<HWND> {
    let shell = unsafe { GetShellWindow() };
    if shell.0.is_null() || !unsafe { IsWindow(Some(shell)).as_bool() } {
        return None;
    }
    (class_name(shell) == "Progman").then_some(shell)
}

fn desktop_owner_of(hwnd: HWND) -> isize {
    unsafe { GetWindowLongPtrW(hwnd, GWLP_HWNDPARENT) }
}

fn owner_window(hwnd: HWND) -> Option<HWND> {
    unsafe { GetWindow(hwnd, GW_OWNER) }
        .ok()
        .filter(|owner| !owner.0.is_null())
}

fn detach_desktop_owner(hwnd: HWND) -> bool {
    if desktop_owner_of(hwnd) == 0 && owner_window(hwnd).is_none() {
        return true;
    }
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_HWNDPARENT, 0);
    }
    desktop_owner_of(hwnd) == 0 && owner_window(hwnd).is_none()
}

fn attach_desktop_owner(hwnd: HWND, progman: HWND) -> bool {
    if desktop_owner_of(hwnd) != progman.0 as isize || owner_window(hwnd) != Some(progman) {
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_HWNDPARENT, progman.0 as isize);
        }
    }
    desktop_owner_of(hwnd) == progman.0 as isize && owner_window(hwnd) == Some(progman)
}

fn main_window() -> Option<HWND> {
    RUNTIME.host.get()?.get_window("main")?.hwnd().ok()
}

fn class_name(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let length = unsafe { GetClassNameW(hwnd, &mut buf) } as usize;
    String::from_utf16_lossy(&buf[..length.min(buf.len())])
}

fn is_shell_class(class: &str) -> bool {
    matches!(
        class,
        "Progman"
            | "WorkerW"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "Windows.UI.Core.CoreWindow"
            | "NarratorHelperWindow"
            | "IME"
            | "MSCTFIME UI"
    )
}

fn ordinary_parts(
    visible: bool,
    iconic: bool,
    ex_style: u32,
    class: &str,
    style: u32,
    titled: bool,
    main: bool,
) -> bool {
    if !visible || iconic {
        return false;
    }
    if ex_style & (WS_EX_TOPMOST.0 | WS_EX_TOOLWINDOW.0) != 0 {
        return false;
    }
    if is_shell_class(class) {
        return false;
    }
    let has_frame = style & (WS_CAPTION.0 | WS_THICKFRAME.0) != 0;
    has_frame || titled || main
}

/// Whether `hwnd` is an ordinary application window that covers the desktop.
fn ordinary_window(hwnd: HWND, main: Option<HWND>, class: &str) -> bool {
    if crate::activation::cloaked(hwnd) {
        return false;
    }
    unsafe {
        ordinary_parts(
            IsWindowVisible(hwnd).as_bool(),
            IsIconic(hwnd).as_bool(),
            GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32,
            class,
            GetWindowLongPtrW(hwnd, GWL_STYLE) as u32,
            GetWindowTextLengthW(hwnd) > 0,
            main == Some(hwnd),
        )
    }
}

fn desktop_worker_parts(
    class: &str,
    visible: bool,
    cloaked: bool,
    same_process: bool,
    def_view: bool,
) -> bool {
    class == "WorkerW" && visible && !cloaked && same_process && def_view
}

/// Whether `hwnd` is a WorkerW that actually hosts the shell's desktop view.
/// Other applications' WorkerW windows and empty wallpaper WorkerWs do not
/// belong to the desktop layer.
fn desktop_worker(hwnd: HWND, class: &str, shell_pid: u32) -> bool {
    if shell_pid == 0 || class != "WorkerW" {
        return false;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    let def_view =
        unsafe { FindWindowExW(Some(hwnd), None, w!("SHELLDLL_DefView"), PCWSTR::null()) }
            .is_ok_and(|child| !child.0.is_null());
    let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
    desktop_worker_parts(
        class,
        visible,
        crate::activation::cloaked(hwnd),
        pid == shell_pid,
        def_view,
    )
}

#[derive(Clone, Copy)]
struct DesktopState {
    /// No visible ordinary window sits above the desktop layer.
    shown: bool,
    /// The monitor sits above the desktop layer.
    above: bool,
    /// The monitor sits directly above the desktop layer with no ordinary
    /// window between.
    clear: bool,
    /// First window above the desktop layer other than the monitor itself.
    predecessor: Option<HWND>,
}

/// Reads the desktop layer and the monitor's relation to it in one upward pass
/// from `progman`. A confirmed desktop WorkerW above `progman` becomes the
/// anchor; otherwise `progman` is kept. Returns `None` when the order cannot be
/// read and must be left alone.
fn desktop_state(hwnd: HWND, progman: HWND, main: Option<HWND>) -> Option<DesktopState> {
    if !unsafe { IsWindow(Some(progman)).as_bool() } {
        return None;
    }
    let mut shell_pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(progman, Some(&mut shell_pid));
    }
    let mut state = DesktopState {
        shown: true,
        above: false,
        clear: false,
        predecessor: None,
    };
    let mut ordinary_since_anchor = false;
    let mut cursor = unsafe { GetWindow(progman, GW_HWNDPREV) }.ok();
    let mut guard = 0;
    while let Some(window) = cursor {
        if guard >= 4096 {
            return None;
        }
        guard += 1;
        let class = class_name(window);
        if desktop_worker(window, &class, shell_pid) {
            state = DesktopState {
                shown: true,
                above: false,
                clear: false,
                predecessor: None,
            };
            ordinary_since_anchor = false;
        } else {
            if ordinary_window(window, main, &class) {
                state.shown = false;
                ordinary_since_anchor = true;
            }
            if window == hwnd {
                state.above = true;
                state.clear = !ordinary_since_anchor;
            } else if state.predecessor.is_none() {
                state.predecessor = Some(window);
            }
        }
        cursor = unsafe { GetWindow(window, GW_HWNDPREV) }.ok();
    }
    Some(state)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    Keep,
    Raise,
    AboveDesktop,
}

/// The z-order change needed in ordinary mode: keep the monitor above the
/// raised desktop while the desktop shows, otherwise just above the desktop
/// so ordinary windows cover it. Only changes the order when it is wrong.
fn placement(desktop_shown: bool, above_desktop: bool, clear_below: bool) -> Placement {
    if desktop_shown {
        if above_desktop {
            Placement::Keep
        } else {
            Placement::Raise
        }
    } else if clear_below {
        Placement::Keep
    } else {
        Placement::AboveDesktop
    }
}

fn is_order_event(event: u32) -> bool {
    matches!(
        event,
        EVENT_SYSTEM_FOREGROUND | EVENT_SYSTEM_MINIMIZESTART | EVENT_SYSTEM_MINIMIZEEND
    )
}

fn request_reorder(hwnd: HWND) {
    let arm = REORDER_TIMERS.lock().unwrap().event(hwnd.0 as isize);
    if arm {
        unsafe {
            for (id, delay) in ORDER_TIMERS {
                let _ = SetTimer(Some(hwnd), id, delay, None);
            }
        }
    }
}

fn clear_order_timers(hwnd: HWND, kill: bool) {
    let mine = REORDER_TIMERS.lock().unwrap().clear(hwnd.0 as isize);
    if mine && kill && unsafe { IsWindow(Some(hwnd)).as_bool() } {
        unsafe {
            for id in ORDER_ALL_TIMERS {
                let _ = KillTimer(Some(hwnd), id);
            }
        }
    }
}

fn reorder_timer(hwnd: HWND, id: usize) {
    let step = REORDER_TIMERS.lock().unwrap().timer(hwnd.0 as isize, id);
    match step {
        TimerStep::Ignore => {}
        TimerStep::Settle => {
            settle_order(hwnd);
        }
        TimerStep::SettleAndTail => {
            settle_order(hwnd);
            let started = unsafe { SetTimer(Some(hwnd), ORDER_TAIL_TIMER, ORDER_TAIL_DELAY, None) };
            if started == 0 {
                REORDER_TIMERS.lock().unwrap().tail_failed(hwnd.0 as isize);
            }
        }
        TimerStep::SettleAndStop => {
            settle_order(hwnd);
        }
    }
}

fn set_order(hwnd: HWND, after: HWND) -> bool {
    unsafe {
        SetWindowPos(
            hwnd,
            Some(after),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER,
        )
        .is_ok()
    }
}

/// Puts `hwnd` in its desktop-following place against the desktop layer:
/// owned by `progman` and above the layer while the desktop shows, or directly
/// above it below ordinary windows. Returns whether the order now holds.
fn place_in_desktop_order(hwnd: HWND, progman: HWND, main: Option<HWND>) -> bool {
    if !attach_desktop_owner(hwnd, progman) {
        return false;
    }
    let Some(state) = desktop_state(hwnd, progman, main) else {
        return false;
    };
    match placement(state.shown, state.above, state.clear) {
        Placement::Keep => true,
        Placement::Raise => set_order(hwnd, HWND_TOP),
        Placement::AboveDesktop => set_order(hwnd, state.predecessor.unwrap_or(HWND_TOP)),
    }
}

/// Re-checks the monitor's place among ordinary windows. Returns false when
/// the foreground hook or Progman is unavailable (ordinary behavior stays).
fn settle_order(hwnd: HWND) -> bool {
    let Some(order) = *ORDER.lock().unwrap() else {
        return false;
    };
    if order.hwnd != hwnd.0 as isize
        || order.test
        || order.topmost
        || !unsafe { IsWindowVisible(hwnd).as_bool() }
        || !super::foreground::hook_installed()
    {
        return false;
    }
    let Some(progman) = progman() else {
        return false;
    };
    place_in_desktop_order(hwnd, progman, main_window())
}

fn follow_desktop(hwnd: HWND) {
    if super::foreground::hook_installed() && !settle_order(hwnd) {
        request_reorder(hwnd);
    }
}

/// Foreground or minimize transitions, including events from Argus's main
/// window, ask for bounded coalesced rechecks while the monitor follows the
/// desktop.
pub(super) fn window_event(event: u32) {
    if !is_order_event(event) {
        return;
    }
    let Some(order) = *ORDER.lock().unwrap() else {
        return;
    };
    if order.test || order.topmost || !super::foreground::hook_installed() {
        return;
    }
    let hwnd = HWND(order.hwnd as *mut core::ffi::c_void);
    if unsafe { IsWindow(Some(hwnd)).as_bool() } && unsafe { IsWindowVisible(hwnd).as_bool() } {
        request_reorder(hwnd);
    }
}

/// Explorer recreated the shell: associate with its new Progman, if the
/// monitor window was not destroyed along with the old owner.
fn explorer_recreated(hwnd: HWND) {
    let Some(order) = *ORDER.lock().unwrap() else {
        return;
    };
    if order.hwnd != hwnd.0 as isize || order.test {
        return;
    }
    if order.topmost {
        detach_desktop_owner(hwnd);
        return;
    }
    if !unsafe { IsWindowVisible(hwnd).as_bool() } {
        return;
    }
    detach_desktop_owner(hwnd);
    follow_desktop(hwnd);
}

/// Stops following the desktop when the monitor is closed, before GPUI
/// destroys its native window.
pub(crate) fn forget(window: super::WindowHandle) {
    let hwnd = window.0;
    let mine = stop_ordering(hwnd);
    if mine {
        clear_order_timers(hwnd, true);
        if unsafe { IsWindow(Some(hwnd)).as_bool() } {
            detach_desktop_owner(hwnd);
        }
    }
}

fn stop_ordering(hwnd: HWND) -> bool {
    let mut order = ORDER.lock().unwrap();
    if order.is_some_and(|order| order.hwnd == hwnd.0 as isize) {
        *order = None;
        true
    } else {
        false
    }
}

/// Handles the pointer, rounded corners and activation of the monitor's window before GPUI.
pub(crate) fn install(
    window: &gpui_kit::gpui::Window,
) -> (super::WindowHandle, smol::channel::Receiver<()>) {
    let hwnd = super::hwnd_of(window);
    let (wake, changes) = smol::channel::bounded(1);
    *DISPLAY_CHANGES.lock().unwrap() = Some((hwnd.0 as isize, wake));
    APPLIED_ALPHA.store(0, Ordering::Relaxed);
    *ORDER.lock().unwrap() = Some(Order {
        hwnd: hwnd.0 as isize,
        topmost: false,
        test: is_test(),
    });
    let taskbar_created = super::taskbar_created_message();
    if taskbar_created != 0 {
        let _ = unsafe { ChangeWindowMessageFilterEx(hwnd, taskbar_created, MSGFLT_ALLOW, None) };
    }
    super::round_corners(hwnd);
    unsafe {
        let _ = SetWindowSubclass(hwnd, Some(procedure), 0x44_534B, 0);
    }
    hover::installed(hwnd);
    (super::WindowHandle(hwnd), changes)
}

unsafe extern "system" fn procedure(
    hwnd: HWND,
    message: u32,
    w: WPARAM,
    l: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    let _work = gpui_windows::ui_activity::subclass_dispatch(message);
    if super::ignores_pointer(message) {
        return super::ignored_pointer(message);
    }
    if message != 0 && message == super::taskbar_created_message() {
        explorer_recreated(hwnd);
        return unsafe { DefSubclassProc(hwnd, message, w, l) };
    }
    match message {
        WM_TIMER if ORDER_ALL_TIMERS.contains(&w.0) => {
            unsafe {
                let _ = KillTimer(Some(hwnd), w.0);
            }
            reorder_timer(hwnd, w.0);
            return LRESULT(0);
        }
        // Clicks leave the active window active.
        WM_MOUSEACTIVATE => return LRESULT(MA_NOACTIVATE as isize),
        WM_LBUTTONDOWN => {
            hover::pressed();
            *PRESS.lock().unwrap() = Some(Press {
                pointer: cursor(),
                origin: client_origin(hwnd),
                moved: false,
            });
            unsafe { SetCapture(hwnd) };
            return LRESULT(0);
        }
        // Without a press, GPUI sees the move first: the request for the
        // pointer resting comes after its own for the pointer leaving.
        WM_MOUSEMOVE if PRESS.lock().unwrap().is_none() => {
            let result = unsafe { DefSubclassProc(hwnd, message, w, l) };
            hover::moved(hwnd, l);
            return result;
        }
        WM_MOUSEMOVE => {
            let mut press = PRESS.lock().unwrap();
            if let Some(press) = press.as_mut()
                && !LOCKED.load(Ordering::Relaxed)
            {
                let now = cursor();
                let (dx, dy) = (now.x - press.pointer.x, now.y - press.pointer.y);
                let (tx, ty) = drag_threshold();
                if (press.moved || dx.abs() >= tx || dy.abs() >= ty)
                    && let Some(work) = work_area(now.x, now.y)
                {
                    press.moved = true;
                    // Inside the work area of the display under the pointer.
                    let mut client = RECT::default();
                    let _ = unsafe { GetClientRect(hwnd, &mut client) };
                    let (x, y) = inside(
                        press.origin.x + dx,
                        press.origin.y + dy,
                        client.right,
                        client.bottom,
                        work,
                    );
                    move_client(hwnd, x, y);
                }
                return LRESULT(0);
            }
        }
        WM_LBUTTONUP => {
            let press = PRESS.lock().unwrap().take();
            unsafe {
                let _ = ReleaseCapture();
            }
            match press {
                Some(press) if press.moved => {
                    let origin = client_origin(hwnd);
                    emit(crate::native_runtime::DesktopMonitorEvent::Moved([
                        origin.x, origin.y,
                    ]));
                }
                Some(_) => {
                    let mut clicked = CLICKED.lock().unwrap();
                    let double = unsafe { GetDoubleClickTime() } as u128;
                    if clicked.is_some_and(|at| at.elapsed().as_millis() <= double) {
                        *clicked = None;
                        drop(clicked);
                        if let Some(app) = RUNTIME.host.get() {
                            show_main(app);
                        }
                    } else {
                        *clicked = Some(Instant::now());
                    }
                }
                None => {}
            }
            return LRESULT(0);
        }
        WM_CAPTURECHANGED => {
            // Lost to another window mid-drag: where it got to stays.
            if let Some(press) = PRESS.lock().unwrap().take()
                && press.moved
            {
                let origin = client_origin(hwnd);
                emit(crate::native_runtime::DesktopMonitorEvent::Moved([
                    origin.x, origin.y,
                ]));
            }
        }
        WM_RBUTTONDOWN => {
            hover::pressed();
            return LRESULT(0);
        }
        WM_LBUTTONDBLCLK | WM_RBUTTONDBLCLK => return LRESULT(0),
        // Passed on: GPUI learns of the pointer leaving from it too.
        windows::Win32::UI::Controls::WM_MOUSELEAVE => hover::left(),
        windows::Win32::UI::Controls::WM_MOUSEHOVER => {
            if PRESS.lock().unwrap().is_none() {
                hover::rested(hwnd, l);
            }
            return LRESULT(0);
        }
        WM_RBUTTONUP => {
            menu(hwnd);
            return LRESULT(0);
        }
        WM_DISPLAYCHANGE => {
            super::displays::forget();
            if let Some((owner, wake)) = &*DISPLAY_CHANGES.lock().unwrap()
                && *owner == hwnd.0 as isize
            {
                let _ = wake.try_send(());
            }
        }
        WM_NCDESTROY => {
            DISPLAY_CHANGES
                .lock()
                .unwrap()
                .take_if(|(owner, _)| *owner == hwnd.0 as isize);
            *PRESS.lock().unwrap() = None;
            *CLICKED.lock().unwrap() = None;
            hover::destroyed(hwnd);
            APPLIED_ALPHA.store(0, Ordering::Relaxed);
            let open = stop_ordering(hwnd);
            clear_order_timers(hwnd, false);
            if open {
                emit(crate::native_runtime::DesktopMonitorEvent::Gone(
                    hwnd.0 as isize,
                ));
            }
            let result = unsafe { DefSubclassProc(hwnd, message, w, l) };
            unsafe {
                let _ = RemoveWindowSubclass(hwnd, Some(procedure), 0x44_534B);
            }
            crate::memory_pressure::decommit_unused_heaps();
            return result;
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, message, w, l) }
}

/// Moves the window so that its client area's top-left corner is at (x, y).
fn move_client(hwnd: HWND, x: i32, y: i32) {
    let origin = client_origin(hwnd);
    let mut frame = RECT::default();
    let _ = unsafe { GetWindowRect(hwnd, &mut frame) };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            frame.left + x - origin.x,
            frame.top + y - origin.y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// The monitor's menu at the pointer. Showing Argus happens here; the
/// interface changes the settings for the other items.
fn menu(hwnd: HWND) {
    let Some(app) = RUNTIME.host.get() else {
        return;
    };
    let monitor = app.settings().get().desktop_monitor;
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let check = |on: bool| if on { MF_CHECKED } else { MF_UNCHECKED };
        // How it looks: a panel in one of its styles, or a strip.
        let Ok(looks) = CreatePopupMenu() else {
            let _ = DestroyMenu(menu);
            return;
        };
        let look_items = [
            (10, tr!("components.desktop.menu.list"), MF_STRING),
            (11, tr!("components.desktop.menu.curves"), MF_STRING),
            (12, tr!("components.desktop.menu.gauges"), MF_STRING),
            (0, String::new(), MF_SEPARATOR),
            (13, tr!("components.desktop.menu.strip"), MF_STRING),
        ];
        let look_texts: Vec<Vec<u16>> = look_items.iter().map(|(_, text, _)| wide(text)).collect();
        for ((id, _, flags), text) in look_items.iter().zip(&look_texts) {
            let text = if *flags == MF_SEPARATOR {
                PCWSTR::null()
            } else {
                PCWSTR(text.as_ptr())
            };
            let _ = AppendMenuW(looks, *flags, *id, text);
        }
        let chosen = match (monitor.layout, monitor.style) {
            (DeskLayout::Strip, _) => 13,
            (DeskLayout::Panel, DeskStyle::List) => 10,
            (DeskLayout::Panel, DeskStyle::Curves) => 11,
            (DeskLayout::Panel, DeskStyle::Gauges) => 12,
        };
        let _ = CheckMenuRadioItem(looks, 10, 13, chosen, MF_BYCOMMAND.0);
        let items = [
            (1, tr!("components.desktop.menu.open"), MF_STRING),
            (0, String::new(), MF_SEPARATOR),
            (
                looks.0 as usize,
                tr!("components.desktop.menu.look"),
                MF_POPUP,
            ),
            (
                2,
                tr!("components.desktop.menu.topmost"),
                MF_STRING | check(monitor.topmost),
            ),
            (
                3,
                tr!("components.desktop.menu.locked"),
                MF_STRING | check(monitor.locked),
            ),
            (0, String::new(), MF_SEPARATOR),
            (4, tr!("components.desktop.menu.settings"), MF_STRING),
            (5, tr!("components.desktop.menu.hide"), MF_STRING),
        ];
        let texts: Vec<Vec<u16>> = items.iter().map(|(_, text, _)| wide(text)).collect();
        for ((id, _, flags), text) in items.iter().zip(&texts) {
            let text = if *flags == MF_SEPARATOR {
                PCWSTR::null()
            } else {
                PCWSTR(text.as_ptr())
            };
            let _ = AppendMenuW(menu, *flags, *id, text);
        }
        let point = cursor();
        let _ = SetForegroundWindow(hwnd);
        let idle = gpui_windows::ui_activity::enter(gpui_windows::ui_activity::Stage::Idle);
        let selected = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            None,
            hwnd,
            None,
        )
        .0;
        drop(idle);
        let _ = DestroyMenu(menu);
        use crate::native_runtime::DeskMenuAction;
        use argus_app::settings::DeskStyle;
        let item = match selected {
            1 => {
                show_main(app);
                return;
            }
            2 => DeskMenuAction::Topmost,
            3 => DeskMenuAction::Locked,
            4 => DeskMenuAction::Settings,
            5 => DeskMenuAction::Hide,
            10 => DeskMenuAction::LookPanel(DeskStyle::List),
            11 => DeskMenuAction::LookPanel(DeskStyle::Curves),
            12 => DeskMenuAction::LookPanel(DeskStyle::Gauges),
            13 => DeskMenuAction::LookStrip,
            _ => return,
        };
        emit(crate::native_runtime::DesktopMonitorEvent::Menu(item));
    }
}

/// Restore the saved client origin if its display is back. Otherwise keep
/// the live window on the nearest work area, without reporting a drag.
/// The first move lets GPUI adopt the destination DPI before the view
/// fits its measured content at the saved position again.
pub(crate) fn reposition(window: super::WindowHandle, saved: Option<[i32; 2]>) -> bool {
    let hwnd = window.0;
    let (x, y) = position(window);
    let mut client = RECT::default();
    if x <= -16_000
        || y <= -16_000
        || unsafe { GetClientRect(hwnd, &mut client) }.is_err()
        || client.right <= 0
        || client.bottom <= 0
    {
        return false;
    }
    let Some((target, restore)) = after_display_change(
        saved,
        (x, y),
        (client.right, client.bottom),
        saved_work,
        work_area,
    ) else {
        return false;
    };
    if target != (x, y) {
        move_client(hwnd, target.0, target.1);
    }
    restore && visible(window)
}

fn after_display_change(
    saved: Option<[i32; 2]>,
    (x, y): (i32, i32),
    (width, height): (i32, i32),
    connected: impl FnOnce(i32, i32) -> Option<RECT>,
    nearest: impl FnOnce(i32, i32) -> Option<RECT>,
) -> Option<((i32, i32), bool)> {
    if let Some([left, top]) = saved
        && let Some(work) = connected(left, top)
    {
        return Some((inside(left, top, width, height, work), true));
    }
    let work = nearest(x + width / 2, y)?;
    Some((inside(x, y, width, height, work), false))
}

/// Look up the saved point itself. A window measured at another DPI may
/// extend across a display boundary even when its origin is still missing.
fn saved_work(x: i32, y: i32) -> Option<RECT> {
    monitor_work(unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONULL) })
}

/// The measured content in physical pixels at the window's current DPI.
pub(crate) fn client_size(width: f32, height: f32, scale: f32) -> (i32, i32) {
    (
        (width * scale).round() as i32,
        (height * scale).round() as i32,
    )
}

/// Where the monitor opens, physical pixels: where it was left, if that is
/// still on a display, or else `margin` inside the top-right corner of the
/// primary display's work area. `width` and `height` are its client size.
pub fn origin(position: Option<[i32; 2]>, width: i32, height: i32, margin: i32) -> (i32, i32) {
    if let Some([x, y]) = position {
        if let Some(work) = saved_work(x, y) {
            return inside(x, y, width, height, work);
        }
        // Keep partially visible placements from earlier layouts usable.
        let rect = RECT {
            left: x,
            top: y,
            right: x.saturating_add(width.max(1)),
            bottom: y.saturating_add(height.max(1)),
        };
        if let Some(work) = monitor_work(unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONULL) }) {
            return inside(x, y, width, height, work);
        }
    }
    let monitor = unsafe { MonitorFromPoint(POINT::default(), MONITOR_DEFAULTTOPRIMARY) };
    let Some(work) = monitor_work(monitor) else {
        return (0, 0);
    };
    inside(
        work.right - width - margin,
        work.top + margin,
        width,
        height,
        work,
    )
}

/// The work area of the display nearest (x, y), physical pixels.
fn work_area(x: i32, y: i32) -> Option<RECT> {
    let monitor = unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST) };
    monitor_work(monitor)
}

/// A display's work area, physical pixels.
fn monitor_work(monitor: HMONITOR) -> Option<RECT> {
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if monitor.is_invalid() || !unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() {
        return None;
    }
    let work = info.rcWork;
    (work.right > work.left && work.bottom > work.top).then_some(work)
}

/// The width of the work area of the display at `at`, or the primary
/// display's, physical pixels.
pub fn work_width(at: Option<(i32, i32)>) -> i32 {
    let work = match at {
        Some((x, y)) => work_area(x, y),
        None => {
            monitor_work(unsafe { MonitorFromPoint(POINT::default(), MONITOR_DEFAULTTOPRIMARY) })
        }
    };
    work.map_or_else(
        || unsafe { GetSystemMetrics(SM_CXSCREEN) },
        |r| r.right - r.left,
    )
}

/// A client area of `width` × `height` at (x, y) moved the least to lie
/// inside `work`; at its top-left corner when it is larger.
pub fn inside(x: i32, y: i32, width: i32, height: i32, work: RECT) -> (i32, i32) {
    (
        x.min(work.right - width).max(work.left),
        y.min(work.bottom - height).max(work.top),
    )
}

/// Where a window at (x, y) goes as its client area turns from
/// `old_width` wide to `width` × `height`: it keeps its right edge when
/// its middle is on the right half of its display, its left edge
/// otherwise, and stays inside that display's work area.
pub fn resized(x: i32, y: i32, old_width: i32, width: i32, height: i32) -> (i32, i32) {
    let Some(work) = work_area(x + old_width / 2, y) else {
        return (x, y);
    };
    inside(kept(x, old_width, width, work), y, width, height, work)
}

/// The left edge of a window `old_width` wide at `x` that turns `width`
/// wide, its right edge kept on the right half of `work`.
pub fn kept(x: i32, old_width: i32, width: i32, work: RECT) -> i32 {
    if x + old_width / 2 > work.left + (work.right - work.left) / 2 {
        x + old_width - width
    } else {
        x
    }
}

/// The window's client area lies inside its display's work area.
pub(crate) fn on_screen(window: super::WindowHandle) -> bool {
    let hwnd = window.0;
    let Some(work) = monitor_work(unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) })
    else {
        return false;
    };
    let origin = client_origin(hwnd);
    let mut client = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut client) };
    origin.x >= work.left
        && origin.y >= work.top
        && origin.x + client.right <= work.right
        && origin.y + client.bottom <= work.bottom
}

/// Gives the window a client area of `width` × `height` at (x, y) and the
/// monitor's settings, and shows it without activating it.
pub(crate) fn show(
    window: super::WindowHandle,
    monitor: &DesktopMonitor,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) {
    let hwnd = window.0;
    LOCKED.store(monitor.locked, Ordering::Relaxed);
    let test = is_test();
    let requested_topmost = !test && monitor.topmost;
    // Promoting an owned window to topmost would drag Progman with it; only
    // promote after the owner is confirmed detached.
    let topmost = requested_topmost && detach_desktop_owner(hwnd);
    if test || topmost {
        clear_order_timers(hwnd, true);
    }
    if let Some(order) = ORDER
        .lock()
        .unwrap()
        .as_mut()
        .filter(|order| order.hwnd == hwnd.0 as isize)
    {
        order.topmost = topmost;
        order.test = test;
    }
    let alpha = (f32::from(monitor.opacity.clamp(10, 100)) * 2.55).round() as u8;
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let through = WS_EX_TRANSPARENT.0 as isize;
        let layered = WS_EX_LAYERED.0 as isize;
        // Clicks pass through a layered window marked transparent.
        let wanted = if monitor.click_through {
            style | through | layered
        } else if alpha < 255 {
            (style & !through) | layered
        } else {
            style & !through & !layered
        };
        let style_changed = wanted != style;
        if style_changed {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, wanted);
        }
        if wanted & layered != 0 {
            let prev = APPLIED_ALPHA.swap(alpha, Ordering::Relaxed);
            if style_changed || prev != alpha {
                let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), alpha, LWA_ALPHA);
            }
        } else {
            APPLIED_ALPHA.store(0, Ordering::Relaxed);
        }
        let mut frame = RECT::default();
        let mut client = RECT::default();
        let _ = GetWindowRect(hwnd, &mut frame);
        let _ = GetClientRect(hwnd, &mut client);
        let origin = client_origin(hwnd);
        let target_x = x - (origin.x - frame.left);
        let target_y = y - (origin.y - frame.top);
        let target_w = width + (frame.right - frame.left) - client.right;
        let target_h = height + (frame.bottom - frame.top) - client.bottom;
        // A test instance's monitor stays beneath the desktop's windows.
        let z_same = !test
            && ((wanted & (WS_EX_TOPMOST.0 as isize)) != 0) == topmost
            && IsWindowVisible(hwnd).as_bool();
        if !style_changed
            && z_same
            && frame.left == target_x
            && frame.top == target_y
            && (frame.right - frame.left) == target_w
            && (frame.bottom - frame.top) == target_h
        {
            if !test && !topmost {
                follow_desktop(hwnd);
            }
            return;
        }
        let mut flags = SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_SHOWWINDOW;
        if style_changed {
            flags |= SWP_FRAMECHANGED;
        }
        let _ = SetWindowPos(
            hwnd,
            Some(if test {
                HWND_BOTTOM
            } else if topmost {
                HWND_TOPMOST
            } else {
                HWND_NOTOPMOST
            }),
            target_x,
            target_y,
            target_w,
            target_h,
            flags,
        );
    }
    if !test && !topmost {
        follow_desktop(hwnd);
    }
}

/// The client area's top-left corner, physical pixels.
pub(crate) fn position(window: super::WindowHandle) -> (i32, i32) {
    let origin = client_origin(window.0);
    (origin.x, origin.y)
}

/// Whether the desktop monitor window is currently visible.
pub(crate) fn visible(window: super::WindowHandle) -> bool {
    super::is_visible(window.0)
}

#[cfg(test)]
mod tests {
    use super::{
        ORDER_TAIL_TIMER, ORDER_TIMERS, Placement, ReorderTimers, TimerPhase, TimerStep,
        after_display_change, client_size, desktop_owner_of, desktop_state, desktop_worker_parts,
        detach_desktop_owner, inside, is_order_event, kept, ordinary_parts, owner_window,
        place_in_desktop_order, placement,
    };
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{
        EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND, EVENT_SYSTEM_MINIMIZESTART, GW_OWNER,
        GetForegroundWindow, HWND_BOTTOM, HWND_TOP, SW_HIDE, SW_SHOWNOACTIVATE, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, ShowWindow, WINDOW_EX_STYLE, WM_MOUSEMOVE,
        WS_CAPTION, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    };
    use windows::core::w;

    const WORK: RECT = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1032,
    };

    #[test]
    fn the_saved_display_can_disappear_and_return_at_a_different_scale() {
        let second = RECT {
            left: 1920,
            right: 3840,
            ..WORK
        };
        let third = RECT {
            left: 3840,
            right: 5760,
            ..WORK
        };
        let connected = |x, y| {
            [WORK, second, third]
                .into_iter()
                .find(|r| (r.left..r.right).contains(&x) && (r.top..r.bottom).contains(&y))
        };
        let saved = Some([5400, 500]);
        let size = client_size(280., 525., 1.);
        let (temporary, restore) = after_display_change(
            saved,
            (5400, 500),
            size,
            |x, y| connected(x, y).filter(|r| *r != third),
            |x, y| {
                assert_eq!((x, y), (5540, 500));
                Some(second)
            },
        )
        .unwrap();
        assert!(!restore);
        assert_eq!(temporary, (3560, 500));
        let returned = |saved, size| {
            after_display_change(saved, temporary, size, connected, |_, _| unreachable!())
        };
        assert_eq!(returned(saved, size), Some(((5400, 500), true)));
        // At 150% the same client must move left and up to fit display 3.
        let larger = client_size(280., 525., 1.5);
        assert_eq!(larger, (420, 788));
        assert_eq!(returned(saved, larger), Some(((5340, 244), true)));
        // A drag while display 3 was away supersedes the old position.
        assert_eq!(returned(Some([100, 50]), size), Some(((100, 50), true)));
    }

    #[test]
    fn a_missing_anchor_keeps_the_current_display_or_waits_for_a_work_area() {
        let left = RECT {
            left: -1920,
            right: 0,
            ..WORK
        };
        for saved in [None, Some([-1940, 40])] {
            // The saved point can be off-screen even if the client overlaps.
            let change = |work| {
                after_display_change(saved, (-700, 900), (250, 300), |_, _| None, |_, _| work)
            };
            assert_eq!(change(Some(left)), Some(((-700, 732), false)));
            assert_eq!(change(None), None);
        }
    }

    #[test]
    fn the_monitor_stays_inside_the_work_area() {
        assert_eq!(inside(100, 100, 264, 300, WORK), (100, 100));
        // Past each edge, back to it.
        assert_eq!(inside(-40, -10, 264, 300, WORK), (0, 0));
        assert_eq!(inside(1800, 900, 264, 300, WORK), (1656, 732));
        // Larger than the work area: its top-left corner shows.
        assert_eq!(inside(50, 50, 2400, 300, WORK), (0, 50));
        // On another display, left of the primary one.
        let left = RECT {
            left: -1280,
            top: 0,
            right: 0,
            bottom: 984,
        };
        assert_eq!(inside(-100, 20, 264, 300, left), (-264, 20));
    }

    #[test]
    fn only_ordinary_windows_cover_the_desktop() {
        assert!(ordinary_parts(
            true,
            false,
            0,
            "Zed::Window",
            WS_CAPTION.0,
            false,
            false
        ));
        assert!(!ordinary_parts(
            true,
            false,
            WS_EX_TOPMOST.0,
            "Zed::Window",
            WS_CAPTION.0,
            true,
            false
        ));
        assert!(!ordinary_parts(
            true,
            false,
            WS_EX_TOOLWINDOW.0,
            "Zed::Window",
            WS_CAPTION.0,
            true,
            false
        ));
        assert!(!ordinary_parts(
            false,
            false,
            0,
            "Zed::Window",
            WS_CAPTION.0,
            true,
            false
        ));
        assert!(!ordinary_parts(
            true,
            true,
            0,
            "Zed::Window",
            WS_CAPTION.0,
            true,
            false
        ));
        assert!(!ordinary_parts(
            true,
            false,
            0,
            "Shell_TrayWnd",
            WS_CAPTION.0,
            true,
            false
        ));
        assert!(!ordinary_parts(
            true,
            false,
            0,
            "Zed::Window",
            0,
            false,
            false
        ));
        assert!(ordinary_parts(
            true,
            false,
            0,
            "Zed::Window",
            0,
            true,
            false
        ));
        assert!(ordinary_parts(
            true,
            false,
            0,
            "Zed::Window",
            0,
            false,
            true
        ));
    }

    #[test]
    fn only_shell_desktop_workers_belong_to_the_desktop_layer() {
        assert!(desktop_worker_parts("WorkerW", true, false, true, true));
        // Another process's WorkerW and an empty wallpaper WorkerW are not the desktop layer.
        assert!(!desktop_worker_parts("WorkerW", true, false, false, true));
        assert!(!desktop_worker_parts("WorkerW", true, false, true, false));
        assert!(!desktop_worker_parts("WorkerW", false, false, true, true));
        assert!(!desktop_worker_parts("WorkerW", true, true, true, true));
        assert!(!desktop_worker_parts("Other", true, false, true, true));
    }

    #[test]
    fn z_order_changes_only_when_the_monitor_is_in_the_wrong_group() {
        assert_eq!(placement(true, true, false), Placement::Keep);
        assert_eq!(placement(true, false, false), Placement::Raise);
        assert_eq!(placement(false, false, true), Placement::Keep);
        assert_eq!(placement(false, false, false), Placement::AboveDesktop);
    }

    #[test]
    fn foreground_and_minimize_transitions_request_rechecks() {
        for event in [
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_MINIMIZESTART,
            EVENT_SYSTEM_MINIMIZEEND,
        ] {
            assert!(is_order_event(event));
        }
        assert!(!is_order_event(WM_MOUSEMOVE));
        assert!(!is_order_event(0));
    }

    #[test]
    fn reorder_timers_are_bounded_and_stop_under_continuous_events() {
        let mut timers = ReorderTimers::new();
        assert!(timers.event(7));
        for _ in 0..64 {
            assert!(!timers.event(7), "later events must not reset timers");
        }
        assert_eq!(timers.timer(7, ORDER_TIMERS[0].0), TimerStep::Settle);
        assert_eq!(timers.timer(7, ORDER_TIMERS[1].0), TimerStep::Settle);
        assert_eq!(timers.timer(7, ORDER_TIMERS[2].0), TimerStep::SettleAndTail);
        assert_eq!(timers.phase, TimerPhase::Tail);
        // Events during the trailing recheck cannot arm another batch.
        assert!(!timers.event(7));
        assert_eq!(timers.phase, TimerPhase::Tail);
        assert_eq!(timers.timer(7, ORDER_TAIL_TIMER), TimerStep::SettleAndStop);
        assert_eq!(timers.phase, TimerPhase::Idle);
        assert_eq!(timers.timer(7, ORDER_TAIL_TIMER), TimerStep::Ignore);
        // A quiet batch has no trailing recheck.
        assert!(timers.event(7));
        assert!(timers.timer(7, ORDER_TIMERS[0].0) == TimerStep::Settle);
        assert!(timers.timer(7, ORDER_TIMERS[1].0) == TimerStep::Settle);
        assert_eq!(timers.timer(7, ORDER_TIMERS[2].0), TimerStep::SettleAndStop);
        assert_eq!(timers.phase, TimerPhase::Idle);
        // A closed or topmost monitor drops its batch.
        assert!(timers.event(8));
        assert!(timers.clear(8));
        assert_eq!(timers.phase, TimerPhase::Idle);
        assert!(!timers.clear(8));
    }

    #[test]
    #[ignore = "creates windows on an inactive desktop"]
    fn desktop_order_uses_owner_and_real_z_order_without_activation() {
        use crate::activation::pressure_tests::{is_above, on_desktop, window_of_class};

        on_desktop(|_| {
            let progman = window_of_class(w!("Progman"), WINDOW_EX_STYLE(0), HWND_BOTTOM);
            let ordinary =
                window_of_class(w!("ArgusDeskOrderOrdinary"), WINDOW_EX_STYLE(0), HWND_TOP);
            let second = window_of_class(w!("ArgusDeskOrderSecond"), WINDOW_EX_STYLE(0), HWND_TOP);
            let monitor = window_of_class(
                w!("ArgusDeskOrderMonitor"),
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                HWND_TOP,
            );
            let foreground = unsafe { GetForegroundWindow() };
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            assert_eq!(desktop_owner_of(monitor.0), progman.0.0 as isize);
            assert_eq!(owner_window(monitor.0), Some(progman.0));
            assert_eq!(
                unsafe { windows::Win32::UI::WindowsAndMessaging::GetWindow(monitor.0, GW_OWNER) }
                    .ok(),
                Some(progman.0)
            );
            assert!(is_above(second.0, monitor.0));
            assert!(is_above(ordinary.0, monitor.0));
            assert!(is_above(monitor.0, progman.0));
            assert!(desktop_state(monitor.0, progman.0, None).unwrap().clear);
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);

            assert!(detach_desktop_owner(monitor.0));
            assert_eq!(desktop_owner_of(monitor.0), 0);
            assert_eq!(owner_window(monitor.0), None);

            // Simulated exposed desktop: no ordinary window above Progman;
            // the monitor belongs directly above it and still never activates.
            unsafe {
                let _ = ShowWindow(ordinary.0, SW_HIDE);
                let _ = ShowWindow(second.0, SW_HIDE);
                let _ = SetWindowPos(
                    monitor.0,
                    Some(HWND_BOTTOM),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            assert_eq!(owner_window(monitor.0), Some(progman.0));
            assert!(is_above(monitor.0, progman.0));
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);

            // Ordinary windows restored above it cover the monitor again.
            unsafe {
                let _ = ShowWindow(ordinary.0, SW_SHOWNOACTIVATE);
                let _ = SetWindowPos(
                    ordinary.0,
                    Some(HWND_TOP),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            assert!(is_above(ordinary.0, monitor.0));
            assert!(is_above(monitor.0, progman.0));
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);
        });
    }

    #[test]
    #[ignore = "creates windows on an inactive desktop"]
    fn desktop_layer_workerw_above_progman_is_followed_without_changing_owner_or_foreground() {
        use crate::activation::pressure_tests::{
            child_of_class, is_above, on_desktop, window_of_class,
        };

        on_desktop(|_| {
            let progman = window_of_class(w!("Progman"), WINDOW_EX_STYLE(0), HWND_BOTTOM);
            let worker = window_of_class(w!("WorkerW"), WINDOW_EX_STYLE(0), HWND_BOTTOM);
            let _def_view = child_of_class(w!("SHELLDLL_DefView"), worker.0);
            let empty_worker = window_of_class(w!("WorkerW"), WINDOW_EX_STYLE(0), HWND_BOTTOM);
            let ordinary =
                window_of_class(w!("ArgusDeskLayerOrdinary"), WINDOW_EX_STYLE(0), HWND_TOP);
            let monitor = window_of_class(
                w!("ArgusDeskLayerMonitor"),
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                HWND_TOP,
            );
            let foreground = unsafe { GetForegroundWindow() };
            let move_to = |hwnd, after| unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    Some(after),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            };
            let owner_is_progman = || {
                desktop_owner_of(monitor.0) == progman.0.0 as isize
                    && owner_window(monitor.0) == Some(progman.0)
            };

            // WorkerW > monitor > Progman: the previous Progman-only check
            // treated this as already above the desktop and kept the monitor
            // hidden behind the desktop WorkerW.
            unsafe {
                let _ = ShowWindow(ordinary.0, SW_HIDE);
                let _ = ShowWindow(empty_worker.0, SW_HIDE);
            }
            move_to(progman.0, HWND_BOTTOM);
            move_to(monitor.0, HWND_TOP);
            move_to(worker.0, HWND_TOP);
            assert!(is_above(worker.0, monitor.0));
            assert!(is_above(monitor.0, progman.0));
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            assert!(is_above(monitor.0, worker.0));
            assert!(is_above(worker.0, progman.0));
            assert!(owner_is_progman());
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);

            // A restored ordinary window covers the monitor, which returns
            // directly above the desktop WorkerW below that ordinary window.
            unsafe {
                let _ = ShowWindow(ordinary.0, SW_SHOWNOACTIVATE);
            }
            move_to(worker.0, HWND_TOP);
            move_to(ordinary.0, HWND_TOP);
            assert!(is_above(ordinary.0, worker.0));
            assert!(is_above(worker.0, monitor.0));
            assert!(!desktop_state(monitor.0, progman.0, None).unwrap().shown);
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            assert!(is_above(ordinary.0, monitor.0));
            assert!(is_above(monitor.0, worker.0));
            assert!(is_above(worker.0, progman.0));
            assert!(owner_is_progman());
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);

            // A visible empty wallpaper WorkerW and a hidden desktop WorkerW
            // cannot confirm a desktop host, so the anchor stays Progman.
            unsafe {
                let _ = ShowWindow(ordinary.0, SW_HIDE);
                let _ = ShowWindow(worker.0, SW_HIDE);
                let _ = ShowWindow(empty_worker.0, SW_SHOWNOACTIVATE);
            }
            move_to(empty_worker.0, HWND_TOP);
            assert!(is_above(empty_worker.0, monitor.0));
            assert!(place_in_desktop_order(monitor.0, progman.0, None));
            // Falling back to Progman keeps the monitor where it was; treating
            // the empty WorkerW as the layer would have raised it to the top.
            assert!(is_above(empty_worker.0, monitor.0));
            assert!(is_above(monitor.0, progman.0));
            assert!(owner_is_progman());
            assert_eq!(unsafe { GetForegroundWindow() }, foreground);
        });
    }

    #[test]
    fn a_resized_monitor_keeps_its_nearer_edge() {
        // On the right half its right edge stays; on the left, its left.
        assert_eq!(kept(1632, 264, 600, WORK), 1296);
        assert_eq!(kept(24, 264, 600, WORK), 24);
        assert_eq!(kept(1296, 600, 264, WORK), 1632);
    }
}

//! The parts of a Windows 11 taskbar that the shell draws in its own content
//! rather than in windows of their own: the start button with the task
//! buttons after it, the widgets button, and the notification area's buttons
//! with the clock. Only UI Automation tells where they lie, and the monitor
//! keeps clear of them: task buttons showing their labels can reach the tray
//! (#299), the tray may grow ahead of its window at sign-in (#316), and
//! another display's taskbar ends in a clock of its own width with no
//! notification area window to measure (#267).
//!
//! Searching the content's elements walks them all in Explorer, some ten
//! milliseconds; reading where one found lies takes a fraction of one. So
//! the elements are found once, and again only now and then, when the shell
//! settings changed or one went away: the group holding the start button
//! and the task buttons (`TaskbarFrameRepeater`, which bounds them however
//! far their labels take them) with the start button, the widgets button,
//! and the notification area's first button. The group holds the widgets
//! button too, first while the buttons are centred and last otherwise: the
//! task buttons then end at the button before it. Later builds (26300.10253,
//! 29728) lay the notification area's buttons and the clock in that group
//! too, which then reaches the taskbar's end: there the task buttons and the
//! tray are each told apart by their classes, all the group's children read
//! in one call (`Automation::split`). Reading crosses into Explorer, which may be busy,
//! so it runs on a thread of its own (`argus-taskbar-parts`), only while the
//! monitor sits on such a taskbar: when asked, then every `EVERY`. A reading
//! that changed wakes the monitor's thread to lay itself out again. Nothing
//! is read of a task button: its name and id tell its window and program.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation, IUIAutomation2, IUIAutomationCacheRequest,
    IUIAutomationCondition, IUIAutomationElement, IUIAutomationTreeWalker, TreeScope,
    TreeScope_Children, TreeScope_Descendants, UIA_AutomationIdPropertyId,
    UIA_BoundingRectanglePropertyId, UIA_ButtonControlTypeId, UIA_ClassNamePropertyId,
    UIA_ControlTypePropertyId, UIA_ImageControlTypeId,
};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
use windows::core::{GUID, Interface};

/// How often a taskbar is read again while the monitor sits on it: its
/// buttons come, go and change their labels' widths without telling.
const EVERY: Duration = Duration::from_secs(1);
/// Readings before the elements are searched for again, should the shell
/// have built its content anew without them going away: half a minute.
const SEARCH_EVERY: u32 = 30;
/// Readings before the notification area's first button is looked for
/// again, should one have come before it: five seconds.
const TRAY_EVERY: u32 = 5;
/// How long a call may wait on Explorer, milliseconds.
const TIMEOUT: u32 = 1_000;

/// Where the shell's parts of a taskbar lie, screen pixels; none of a part
/// not found or not showing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    /// From the start button to the last task button (or the button that
    /// opens those that do not fit), with the search and task view buttons
    /// between; only those past `kept` where it is known.
    pub buttons: Option<[i32; 4]>,
    /// The start button and those beside it (the search, task view and
    /// widgets buttons may be), where a tool such as Windhawk's "Start button
    /// always on the left" keeps them at the start of a taskbar whose other
    /// buttons are centred, apart from those (#656).
    pub kept: Option<[i32; 4]>,
    /// The start button itself. The shell's `Start` window, meant to lie
    /// over it, may lie at the taskbar's start instead for a while
    /// (26300.10251, on another display's taskbar).
    pub start: Option<[i32; 4]>,
    /// The widgets button.
    pub widgets: Option<[i32; 4]>,
    /// Where the notification area starts: its first button, or all its
    /// buttons as one where they lie in the group of task buttons.
    pub tray: Option<[i32; 4]>,
}

/// What the monitor's thread asks: which taskbar content to read, and whom
/// to wake with what message when the reading changed.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Ask {
    /// The taskbar's content window (`DesktopWindowContentBridge`); none
    /// while the monitor sits on no such taskbar.
    content: isize,
    wake: isize,
    message: u32,
    /// The latest full-enumeration request ticket.
    requested: u64,
    /// Generation of the content and centre, bumped on every change so
    /// returning to an earlier context (A→B→A) never reuses an old sample or
    /// in-flight query.
    generation: u64,
    /// Where the taskbar lies, screen pixels, when its buttons are centred:
    /// a start button read at its start may be kept apart from them
    /// (`Parts::kept`).
    centred: Option<[i32; 4]>,
    /// Search for the elements now rather than read those found.
    fresh: bool,
    /// Search the elements on the next scheduled read rather than waking
    /// the reader thread for an immediate retry.
    paced: bool,
    /// Wake the monitor immediately when this requested query publishes a
    /// sample, even if its coordinates match the previously cached one.
    notify: bool,
    quit: bool,
}

/// One reading kept by the reader thread, its content window, centred
/// taskbar, tray controls, timestamp and the refresh ticket captured by its
/// query.
#[derive(Clone)]
struct Stored {
    content: isize,
    centred: Option<[i32; 4]>,
    generation: u64,
    parts: Parts,
    tray: TrayRead,
    at: Instant,
    ticket: u64,
}

#[derive(Default)]
struct Inner {
    ask: Mutex<Ask>,
    asked: Condvar,
    read: Mutex<Option<Stored>>,
}

/// What one visible notification-area control is, from the current UIA tree
/// batch. Only a leaf notification icon may ever stand for one of our own
/// transparent placeholders; everything else stays protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayKind {
    NotificationIcon,
    Container,
    Clock,
    Overflow,
    Other,
}

/// One visible notification-area control read in the current batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrayItem {
    pub rect: [i32; 4],
    pub kind: TrayKind,
    /// A dedicated GUID marker exposed by the control, if any; matching
    /// cross-checks it rather than trusting a rectangle alone when present.
    pub marker: Option<windows::core::GUID>,
}

/// Which UIA layout the notification-area controls came from: the
/// notification-area `InputSite` children, or the notification-area children
/// split out of the group of task buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayTree {
    Separate,
    Merged,
}

/// The raw leaf evidence of a candidate notification icon: only a UIA
/// `Button` shaped like one may ever stand for an owned placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrayLeaf {
    /// A button with no raw children (the existing provable leaf path).
    Empty,
    /// A button with exactly one childless Image wholly inside it.
    SingleImage,
    /// Not a button, another child shape, or a failed read.
    Other,
}

/// The visible notification-area controls of one sample. `tree` is none when
/// per-item control data was unavailable; callers then fall back to the
/// whole normal tray span. A known `Separate` tree whose details were not
/// completely read keeps `tree: Some(Separate)` with no items so reservation
/// treats it as untrusted and keeps the ordinary layout, never as a bypass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrayRead {
    pub tree: Option<TrayTree>,
    pub items: Vec<TrayItem>,
}

impl TrayRead {
    /// A known Separate tree whose per-item details could not be trusted:
    /// no excludable controls and never `tree: None`.
    fn separate_unavailable() -> Self {
        Self {
            tree: Some(TrayTree::Separate),
            items: Vec::new(),
        }
    }
}

/// One reading of a taskbar's parts, with the moment it was taken and the
/// refresh request ticket its query covered.
#[derive(Clone, Debug)]
pub(super) struct Sample {
    pub parts: Parts,
    pub tray: TrayRead,
    pub at: Instant,
    pub ticket: u64,
}

/// Reads the parts of the taskbar the monitor sits on, on a thread of its
/// own, started at the first ask.
#[derive(Default)]
pub(super) struct Reader {
    inner: Arc<Inner>,
    started: bool,
    /// The thread could not be started: no reading.
    failed: bool,
}

impl Reader {
    /// Asks for the parts of the taskbar whose content window is `content`
    /// (none: no taskbar to read), lying at `centred` when its buttons are
    /// centred, waking `wake` with `message` when they changed; the parts,
    /// tray controls, timestamp and ticket of one sample of that taskbar, if
    /// any yet.
    pub(super) fn watch(
        &mut self,
        content: Option<HWND>,
        centred: Option<[i32; 4]>,
        wake: HWND,
        message: u32,
    ) -> Option<Sample> {
        let content = content.map_or(0, |window| window.0 as isize);
        let generation = {
            let mut ask = self.inner.ask.lock().unwrap();
            let changed = ask.content != content || ask.centred != centred;
            let generation = if changed {
                ask.generation.wrapping_add(1).max(1)
            } else {
                ask.generation
            };
            let next = Ask {
                content,
                wake: wake.0 as isize,
                message,
                requested: ask.requested,
                generation,
                centred,
                fresh: ask.fresh || ask.content != content,
                paced: ask.paced,
                notify: ask.notify || changed,
                quit: false,
            };
            if *ask != next {
                *ask = next;
                self.inner.asked.notify_all();
            }
            generation
        };
        if content != 0 && !self.started && !self.failed {
            let inner = self.inner.clone();
            match std::thread::Builder::new()
                .name("argus-taskbar-parts".into())
                .spawn(move || run(&inner))
            {
                Ok(_) => self.started = true,
                Err(_) => {
                    self.failed = true;
                    argus_core::diagnostics::warn("taskbar parts", "thread could not start");
                }
            }
        }
        cached(&self.inner, content, centred, generation)
    }

    /// Reads no taskbar: the monitor left its own.
    pub(super) fn rest(&mut self) {
        let mut ask = self.inner.ask.lock().unwrap();
        if ask.content != 0 {
            ask.content = 0;
            ask.generation = ask.generation.wrapping_add(1).max(1);
            self.inner.asked.notify_all();
        }
    }

    /// Searches the taskbar again now: the shell's settings changed, or a
    /// placeholder mutation needs a fresh enumeration. Returns the request
    /// ticket the next full enumeration will cover.
    pub(super) fn refresh(&self) -> u64 {
        let mut ask = self.inner.ask.lock().unwrap();
        ask.requested = ask.requested.wrapping_add(1).max(1);
        ask.fresh = true;
        ask.paced = false;
        ask.notify = true;
        self.inner.asked.notify_all();
        ask.requested
    }

    /// Requests a full search on the next scheduled poll without waking the
    /// UIA thread early. Retries for an unstable or oscillating sample use
    /// this paced path so immediate result notifications cannot multiply
    /// Explorer queries; the returned ticket still requires a genuinely new
    /// published sample covering it.
    pub(super) fn refresh_paced(&self) -> u64 {
        let mut ask = self.inner.ask.lock().unwrap();
        ask.requested = ask.requested.wrapping_add(1).max(1);
        ask.paced = true;
        ask.notify = true;
        ask.requested
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.inner.ask.lock().unwrap().quit = true;
        self.inner.asked.notify_all();
    }
}

/// The parts and timestamp of one sample of `content` at `centred` in
/// `generation`, from the same read.
fn cached(
    inner: &Inner,
    content: isize,
    centred: Option<[i32; 4]>,
    generation: u64,
) -> Option<Sample> {
    let read = inner.read.lock().unwrap();
    read.as_ref()
        .filter(|stored| {
            stored.content == content
                && stored.centred == centred
                && stored.generation == generation
                && content != 0
        })
        .map(|stored| Sample {
            parts: stored.parts,
            tray: stored.tray.clone(),
            at: stored.at,
            ticket: stored.ticket,
        })
}

/// The request captured before one query starts: the exact content window,
/// centred taskbar, generation, wake target and ticket that query covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Request {
    content: isize,
    centred: Option<[i32; 4]>,
    generation: u64,
    wake: isize,
    message: u32,
    search: bool,
    ticket: u64,
    notify: bool,
}

/// Takes the pending request for a query; requests arriving while the query
/// runs stay pending for the next one.
fn capture(ask: &mut Ask) -> Request {
    let request = Request {
        content: ask.content,
        centred: ask.centred,
        generation: ask.generation,
        wake: ask.wake,
        message: ask.message,
        search: ask.fresh || ask.paced,
        ticket: ask.requested,
        notify: ask.notify,
    };
    ask.fresh = false;
    ask.paced = false;
    ask.notify = false;
    request
}

/// Whether a published query wakes the monitor: changed samples always do,
/// while a specifically requested refresh wakes even when coordinates are
/// unchanged so the Worker can schedule on the new covering sample at once.
fn wakes(changed: bool, request: &Request, has_reading: bool) -> bool {
    changed || (request.notify && has_reading)
}

/// Publishes the result of one captured query under its own ticket and
/// content window, never under a newer request.
fn publish(inner: &Inner, request: Request, reading: Option<Reading>, at: Instant) -> bool {
    let next = reading.map(|reading| Stored {
        content: request.content,
        centred: request.centred,
        generation: request.generation,
        parts: reading.parts,
        tray: reading.tray,
        at,
        ticket: request.ticket,
    });
    let (changed, notify) = {
        let mut read = inner.read.lock().unwrap();
        let changed = read.as_ref().map(|stored| (&stored.parts, &stored.tray))
            != next.as_ref().map(|stored| (&stored.parts, &stored.tray));
        let notify = wakes(changed, &request, next.is_some());
        *read = next;
        (changed, notify)
    };
    if notify && request.wake != 0 {
        unsafe {
            let _ = PostMessageW(
                Some(HWND(request.wake as _)),
                request.message,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
    changed
}

fn run(inner: &Inner) {
    let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();
    let automation = Automation::new();
    if automation.is_none() {
        argus_core::diagnostics::warn("taskbar parts", "UI Automation unavailable");
    }
    let mut found = None;
    let mut ask = inner.ask.lock().unwrap();
    loop {
        if ask.quit {
            break;
        }
        let Some(automation) = automation
            .as_ref()
            .filter(|_| ask.content != 0 && argus_core::standby::active().is_some())
        else {
            found = None;
            *inner.read.lock().unwrap() = None;
            ask = inner.asked.wait(ask).unwrap();
            continue;
        };
        let request = capture(&mut ask);
        drop(ask);
        let reading = automation.read(&mut found, request.content, request.centred, request.search);
        let at = Instant::now();
        publish(inner, request, reading, at);
        ask = inner.ask.lock().unwrap();
        if !ask.quit
            && !ask.fresh
            && ask.content == request.content
            && ask.centred == request.centred
            && ask.generation == request.generation
        {
            ask = inner.asked.wait_timeout(ask, EVERY).unwrap().0;
        }
    }
    drop(ask);
    drop(found);
    drop(automation);
    if initialized {
        unsafe { CoUninitialize() };
    }
}

/// The elements of a taskbar's content found by a search.
struct TrayElement {
    element: IUIAutomationElement,
    kind: TrayKind,
    marker: Option<GUID>,
}

struct Found {
    content: isize,
    /// The group of buttons, and the start button in it.
    buttons: Option<IUIAutomationElement>,
    start: Option<IUIAutomationElement>,
    widgets: Option<IUIAutomationElement>,
    /// The element holding the notification area's buttons, and its first
    /// button by the exact tray automation ids.
    site: Option<IUIAutomationElement>,
    tray: Option<IUIAutomationElement>,
    /// The explicit `SystemTray.*` direct children of `site` with their
    /// read evidence, or none when that detail read failed or was incomplete.
    tray_elements: Option<Vec<TrayElement>>,
    /// The notification area's buttons lie in the group of buttons, not
    /// beside it: both are read from the group's children.
    merged: bool,
    readings: u32,
}

/// One sample's parts together with its per-item tray controls.
#[derive(Debug)]
struct Reading {
    parts: Parts,
    tray: TrayRead,
}

impl Reading {
    /// Pairs ordinary taskbar parts with the Separate tree's per-item
    /// details. A known Separate tree with unavailable details stays
    /// untrusted instead of becoming `tree: None`.
    fn separate(parts: Parts, site_known: bool, items: Option<Vec<TrayItem>>) -> Self {
        let tray = if site_known {
            match items {
                Some(items) => TrayRead {
                    tree: Some(TrayTree::Separate),
                    items,
                },
                None => TrayRead::separate_unavailable(),
            }
        } else {
            TrayRead::default()
        };
        Self { parts, tray }
    }
}

/// UI Automation, with what a search asks of it made once.
struct Automation {
    automation: IUIAutomation,
    /// Searches every element, not only those UI Automation counts as
    /// controls: the group of buttons is not one.
    raw: IUIAutomationCacheRequest,
    /// As `raw`, bringing each element's place and class along: the
    /// group's children read in one call. Not their names or ids, which
    /// tell a task button's window and program.
    placed: IUIAutomationCacheRequest,
    any: IUIAutomationCondition,
    walker: IUIAutomationTreeWalker,
    buttons: IUIAutomationCondition,
    start: IUIAutomationCondition,
    widgets: IUIAutomationCondition,
    site: IUIAutomationCondition,
    tray: IUIAutomationCondition,
}

impl Automation {
    fn new() -> Option<Self> {
        unsafe {
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).ok()?;
            if let Ok(bounded) = automation.cast::<IUIAutomation2>() {
                let _ = bounded.SetConnectionTimeout(TIMEOUT);
                let _ = bounded.SetTransactionTimeout(TIMEOUT);
            }
            let raw = automation.CreateCacheRequest().ok()?;
            raw.SetTreeFilter(&automation.RawViewCondition().ok()?)
                .ok()?;
            let placed = raw.Clone().ok()?;
            placed.AddProperty(UIA_BoundingRectanglePropertyId).ok()?;
            placed.AddProperty(UIA_ClassNamePropertyId).ok()?;
            placed.AddProperty(UIA_ControlTypePropertyId).ok()?;
            let id = |id: &str| {
                automation.CreatePropertyCondition(UIA_AutomationIdPropertyId, &VARIANT::from(id))
            };
            let tray = automation
                .CreateOrCondition(&id(TRAY_IDS[0]).ok()?, &id(TRAY_IDS[1]).ok()?)
                .ok()?;
            Some(Self {
                walker: automation.RawViewWalker().ok()?,
                buttons: id("TaskbarFrameRepeater").ok()?,
                start: id("StartButton").ok()?,
                widgets: id("WidgetsButton").ok()?,
                site: automation
                    .CreatePropertyCondition(
                        UIA_ClassNamePropertyId,
                        &VARIANT::from("Windows.UI.Input.InputSite.WindowClass"),
                    )
                    .ok()?,
                tray,
                raw,
                placed,
                any: automation.CreateTrueCondition().ok()?,
                automation,
            })
        }
    }

    /// Reads the parts of the taskbar content window `content`, with the
    /// elements `found` before, searched for anew when asked (`search`), when
    /// due, or when one went away; none when it could not be read.
    fn read(
        &self,
        found: &mut Option<Found>,
        content: isize,
        centred: Option<[i32; 4]>,
        search: bool,
    ) -> Option<Reading> {
        let due = found
            .as_ref()
            .is_none_or(|found| found.content != content || found.readings >= SEARCH_EVERY);
        if search || due {
            *found = self.search(content);
        }
        if let Some(reading) = found.as_mut().and_then(|found| self.parts(found, centred)) {
            return Some(reading);
        }
        // One went away: search once more.
        *found = self.search(content);
        found.as_mut().and_then(|found| self.parts(found, centred))
    }

    fn search(&self, content: isize) -> Option<Found> {
        unsafe {
            let root = self.automation.ElementFromHandle(HWND(content as _)).ok()?;
            let site = self.first(&root, TreeScope_Children, &self.site);
            let tray = site
                .as_ref()
                .and_then(|site| self.first(site, TreeScope_Children, &self.tray));
            let buttons = self.first(&root, TreeScope_Descendants, &self.buttons);
            let within = |condition| {
                buttons
                    .as_ref()
                    .and_then(|buttons| self.first(buttons, TreeScope_Children, condition))
            };
            let merged = tray.is_none() && within(&self.tray).is_some();
            let widgets = within(&self.widgets)
                .or_else(|| self.first(&root, TreeScope_Descendants, &self.widgets));
            let tray_elements = if merged {
                None
            } else {
                site.as_ref().and_then(|site| self.separate_tray(site))
            };
            Some(Found {
                content,
                start: within(&self.start),
                buttons,
                widgets,
                site,
                tray,
                tray_elements,
                merged,
                readings: 0,
            })
        }
    }

    /// Every explicit `SystemTray.*` direct child of a Separate tree's
    /// `InputSite`. The known TaskbarFrame wrapper stays out of the details
    /// and any other direct child makes the read untrusted, so an unknown
    /// tray control is never skipped while reservation is allowed.
    fn separate_tray(&self, site: &IUIAutomationElement) -> Option<Vec<TrayElement>> {
        unsafe {
            let all = site
                .FindAllBuildCache(TreeScope_Children, &self.any, &self.placed)
                .ok()?;
            let count = all.Length().ok()?;
            let mut elements = Vec::with_capacity(usize::try_from(count).ok()?);
            for index in 0..count {
                let child = all.GetElement(index).ok()?;
                let class = String::from_utf16_lossy(&child.CachedClassName().ok()?);
                let frame_id = if class.starts_with(TRAY_PREFIX) || class == FRAME_CLASS {
                    false
                } else {
                    child
                        .CurrentAutomationId()
                        .ok()
                        .is_some_and(|id| String::from_utf16_lossy(&id) == FRAME_ID)
                };
                match separate_child_role(&class, frame_id) {
                    SeparateChildRole::TaskbarFrame => continue,
                    SeparateChildRole::Unknown => return None,
                    SeparateChildRole::Tray => {
                        let (kind, marker) = self.tray_detail(&child, &class);
                        elements.push(TrayElement {
                            element: child,
                            kind,
                            marker,
                        });
                    }
                }
            }
            Some(elements)
        }
    }

    fn tray_detail(&self, element: &IUIAutomationElement, class: &str) -> (TrayKind, Option<GUID>) {
        let id = unsafe { element.CurrentAutomationId() }
            .map(|id| String::from_utf16_lossy(&id))
            .map_err(|_| ());
        let help = unsafe { element.CurrentHelpText() }
            .map(|help| String::from_utf16_lossy(&help))
            .map_err(|_| ());
        tray_detail_from(class, id, help, || self.tray_leaf(element))
    }

    /// Proves the raw leaf shape of a candidate `NotifyItemIcon` button:
    /// either no raw children, or exactly one childless non-button Image
    /// wholly inside the button. Any other node, type or failed read stays
    /// protected.
    fn tray_leaf(&self, element: &IUIAutomationElement) -> TrayLeaf {
        unsafe {
            if !matches!(
                element.CachedControlType(),
                Ok(kind) if kind == UIA_ButtonControlTypeId
            ) {
                return TrayLeaf::Other;
            }
            let Ok(children) =
                element.FindAllBuildCache(TreeScope_Children, &self.any, &self.placed)
            else {
                return TrayLeaf::Other;
            };
            let Ok(count) = children.Length() else {
                return TrayLeaf::Other;
            };
            if count == 0 {
                return TrayLeaf::Empty;
            }
            if count != 1 {
                return TrayLeaf::Other;
            }
            let Ok(child) = children.GetElement(0) else {
                return TrayLeaf::Other;
            };
            if !matches!(
                child.CachedControlType(),
                Ok(kind) if kind == UIA_ImageControlTypeId
            ) {
                return TrayLeaf::Other;
            }
            let childless = child
                .FindAllBuildCache(TreeScope_Children, &self.any, &self.raw)
                .ok()
                .and_then(|nested| nested.Length().ok())
                == Some(0);
            if !childless {
                return TrayLeaf::Other;
            }
            let (Ok(outer), Ok(inner)) = (
                element.CachedBoundingRectangle(),
                child.CachedBoundingRectangle(),
            ) else {
                return TrayLeaf::Other;
            };
            if inside_rect(outer, inner) {
                TrayLeaf::SingleImage
            } else {
                TrayLeaf::Other
            }
        }
    }

    fn first(
        &self,
        within: &IUIAutomationElement,
        scope: TreeScope,
        condition: &IUIAutomationCondition,
    ) -> Option<IUIAutomationElement> {
        unsafe { within.FindFirstBuildCache(scope, condition, &self.raw) }.ok()
    }

    /// Where the elements found lie now, on a taskbar lying at `centred`
    /// when its buttons are centred, with the visible tray controls of this
    /// batch; none when one went away.
    fn parts(&self, found: &mut Found, centred: Option<[i32; 4]>) -> Option<Reading> {
        found.readings += 1;
        if !found.merged && found.readings.is_multiple_of(TRAY_EVERY) {
            let site = found.site.as_ref();
            found.tray = site.and_then(|site| self.first(site, TreeScope_Children, &self.tray));
            found.tray_elements = site.and_then(|site| self.separate_tray(site));
        }
        let group = place(found.buttons.as_ref())?;
        let widgets = place(found.widgets.as_ref())?;
        let start = place(found.start.as_ref())?;
        let mut reading = if found.merged {
            let (buttons, tray_items) = match (found.buttons.as_ref(), group) {
                (Some(within), Some(bounds)) => self.split(within, bounds, widgets)?,
                _ => (None, Vec::new()),
            };
            Reading {
                parts: Parts {
                    buttons,
                    start,
                    widgets,
                    tray: tray_span_items(&tray_items),
                    kept: None,
                },
                tray: TrayRead {
                    tree: Some(TrayTree::Merged),
                    items: tray_items,
                },
            }
        } else {
            let buttons = match (&found.buttons, group, widgets) {
                (Some(within), Some(_), Some(widgets)) => {
                    self.buttons_beside(found, within, widgets)?
                }
                (_, group, _) => group,
            };
            let tray = place(found.tray.as_ref())?;
            let items = found
                .tray_elements
                .as_ref()
                .and_then(|entries| separate_items(entries));
            Reading::separate(
                Parts {
                    buttons,
                    start,
                    widgets,
                    tray,
                    kept: None,
                },
                found.site.is_some(),
                items,
            )
        };
        // Only a start button at a centred taskbar's start may be kept apart
        // from the others: the group's children are read then alone.
        if let (Some(bar), Some(start), Some(within)) =
            (centred, reading.parts.start, found.buttons.as_ref())
            && let Some(axis) = at_start(bar, start)
            && let Some((kept, others)) = self.kept_apart(within, start, axis)?
        {
            reading.parts.kept = Some(kept);
            reading.parts.buttons = Some(others);
        }
        Some(reading)
    }
}

/// Builds the visible per-item controls of a Separate tree from its stored
/// `SystemTray.*` direct children. A failed rectangle read makes the details
/// untrusted without discarding the ordinary parts.
fn separate_items(entries: &[TrayElement]) -> Option<Vec<TrayItem>> {
    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        let rect = place(Some(&entry.element))?;
        if let Some(rect) = rect {
            items.push(TrayItem {
                rect,
                kind: entry.kind,
                marker: entry.marker,
            });
        }
    }
    Some(items)
}

/// The span of every visible notification-area control in a batch.
fn tray_span_items(items: &[TrayItem]) -> Option<[i32; 4]> {
    let mut span: Option<[i32; 4]> = None;
    for item in items {
        let rect = item.rect;
        if rect[2] <= rect[0] || rect[3] <= rect[1] {
            continue;
        }
        span = Some(span.map_or(rect, |span| {
            [
                span[0].min(rect[0]),
                span[1].min(rect[1]),
                span[2].max(rect[2]),
                span[3].max(rect[3]),
            ]
        }));
    }
    span
}

/// A GUID dedicated to a tray control when UIA exposes one as its
/// automation id or help text.
fn guid_from_text(text: &str) -> Option<GUID> {
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let trimmed = trimmed.strip_prefix('{').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('}').unwrap_or(trimmed);
    let mut digits = [0u8; 32];
    let mut len = 0usize;
    for c in trimmed.chars() {
        if c == '-' {
            continue;
        }
        if !c.is_ascii_hexdigit() || len == 32 {
            return None;
        }
        digits[len] = c as u8;
        len += 1;
    }
    if len != 32 {
        return None;
    }
    let text = std::str::from_utf8(&digits).ok()?;
    u128::from_str_radix(text, 16).ok().map(GUID::from_u128)
}

/// What a notification-area control is from its class, identifier and help
/// text reads. A failed identifier read is never a candidate; a failed help
/// read without a reliable GUID marker also stays protected, while a successful
/// empty or GUID-less help text still allows the existing rectangle matching.
fn tray_detail_from(
    class: &str,
    id: Result<String, ()>,
    help: Result<String, ()>,
    leaf: impl FnOnce() -> TrayLeaf,
) -> (TrayKind, Option<GUID>) {
    let Ok(id) = id else {
        return (classify_tray(class, "", TrayLeaf::Other), None);
    };
    let id_marker = guid_from_text(&id);
    let marker = id_marker.or_else(|| help.as_ref().ok().and_then(|text| guid_from_text(text)));
    let leaf = if (marker.is_some() || help.is_ok())
        && id.eq_ignore_ascii_case("NotifyItemIcon")
        && protected_tray_kind(class, &id).is_none()
    {
        leaf()
    } else {
        TrayLeaf::Other
    };
    (classify_tray(class, &id, leaf), marker)
}

/// The prefix of the classes of the notification area's buttons, the clock
/// and the show desktop button among them (`SystemTray.NormalButton`,
/// `SystemTray.OmniButtonLeft`, …).
const TRAY_PREFIX: &str = "SystemTray.";
/// The exact notification-area automation ids used to find its first button.
const TRAY_IDS: [&str; 2] = ["SystemTrayIcon", "NotifyItemIcon"];
/// The known non-tray wrapper among a Separate tree's `InputSite` children.
const FRAME_CLASS: &str = "Taskbar.TaskbarFrameAutomationPeer";
const FRAME_ID: &str = "TaskbarFrame";

/// What one raw direct child of a Separate tree's `InputSite` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeparateChildRole {
    TaskbarFrame,
    Tray,
    Unknown,
}

fn separate_child_role(class: &str, frame_id: bool) -> SeparateChildRole {
    if class.starts_with(TRAY_PREFIX) {
        SeparateChildRole::Tray
    } else if class == FRAME_CLASS || frame_id {
        SeparateChildRole::TaskbarFrame
    } else {
        SeparateChildRole::Unknown
    }
}

/// Kinds that can never stand for an owned placeholder, from class and id.
fn protected_tray_kind(class: &str, id: &str) -> Option<TrayKind> {
    let class = class.to_ascii_lowercase();
    let id = id.to_ascii_lowercase();
    let has = |needle: &str| class.contains(needle) || id.contains(needle);
    if has("clock") || has("time") {
        Some(TrayKind::Clock)
    } else if has("overflow") || has("showhidden") || has("chevron") || has("morebuttons") {
        Some(TrayKind::Overflow)
    } else if has("container") {
        Some(TrayKind::Container)
    } else {
        None
    }
}

/// What a notification-area control is from its class, identifier and proven
/// leaf shape. Only a `NotifyItemIcon` button with the existing childless
/// leaf path or exactly one contained childless Image may stand for an owned
/// placeholder; clocks, the overflow entry, containers, `SystemTrayIcon`
/// (including with an Image) and unknown controls stay protected.
fn classify_tray(class: &str, id: &str, leaf: TrayLeaf) -> TrayKind {
    if let Some(kind) = protected_tray_kind(class, id) {
        return kind;
    }
    if id.eq_ignore_ascii_case("NotifyItemIcon")
        && matches!(leaf, TrayLeaf::Empty | TrayLeaf::SingleImage)
    {
        TrayKind::NotificationIcon
    } else {
        TrayKind::Other
    }
}

/// Whether `inner` shows and lies wholly within `outer`.
fn inside_rect(outer: RECT, inner: RECT) -> bool {
    inner.right > inner.left
        && inner.bottom > inner.top
        && outer.left <= inner.left
        && outer.top <= inner.top
        && inner.right <= outer.right
        && inner.bottom <= outer.bottom
}

impl Automation {
    /// Where the buttons in the group `within` lie apart from the widgets
    /// button there (`widgets`): from the start button, the group's first
    /// other one, to its last other one; none when one of those is not
    /// known, none twice when the start button went away.
    fn buttons_beside(
        &self,
        found: &Found,
        within: &IUIAutomationElement,
        widgets: [i32; 4],
    ) -> Option<Option<[i32; 4]>> {
        let Some(start) = place(found.start.as_ref())? else {
            return Some(None);
        };
        let last = unsafe { self.walker.GetLastChildElement(within) }.ok();
        let mut at = place(last.as_ref()).flatten();
        if at == Some(widgets) {
            let before =
                last.and_then(|last| unsafe { self.walker.GetPreviousSiblingElement(&last) }.ok());
            at = place(before.as_ref()).flatten();
        }
        Some(at.map(|last| {
            [
                start[0].min(last[0]),
                start[1].min(last[1]),
                start[2].max(last[2]),
                start[3].max(last[3]),
            ]
        }))
    }

    /// Where the task buttons lie in the group `within` that holds both
    /// (`bounds`, where it lies), with the visible notification-area controls
    /// themselves; none when a child could not be read.
    fn split(
        &self,
        within: &IUIAutomationElement,
        bounds: [i32; 4],
        widgets: Option<[i32; 4]>,
    ) -> Option<(Option<[i32; 4]>, Vec<TrayItem>)> {
        unsafe {
            let all = within
                .FindAllBuildCache(TreeScope_Children, &self.any, &self.placed)
                .ok()?;
            let count = all.Length().ok()?;
            let mut children = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
            let mut tray = Vec::new();
            for index in 0..count {
                let child = all.GetElement(index).ok()?;
                let class = child.CachedClassName().ok()?;
                let class = String::from_utf16_lossy(&class);
                let in_tray = class.starts_with(TRAY_PREFIX);
                let RECT {
                    left,
                    top,
                    right,
                    bottom,
                } = child.CachedBoundingRectangle().ok()?;
                let rect = [left, top, right, bottom];
                children.push((in_tray, rect));
                let shows = rect[2] > rect[0] && rect[3] > rect[1];
                let inside = (0..2).all(|i| bounds[i] <= rect[i] && rect[i + 2] <= bounds[i + 2]);
                if in_tray && shows && inside {
                    let (kind, marker) = self.tray_detail(&child, &class);
                    tray.push(TrayItem { rect, kind, marker });
                }
            }
            let (buttons, _) = split_group(bounds, widgets, children);
            Some((buttons, tray))
        }
    }

    /// Where the buttons of the group `within` lie when its start button
    /// (`start`) is kept apart from the others along `axis`: those kept
    /// with it, and the others (`split_kept`); none when nothing parts
    /// them, none twice when a child could not be read.
    fn kept_apart(
        &self,
        within: &IUIAutomationElement,
        start: [i32; 4],
        axis: usize,
    ) -> Option<Option<([i32; 4], [i32; 4])>> {
        unsafe {
            let all = within
                .FindAllBuildCache(TreeScope_Children, &self.any, &self.placed)
                .ok()?;
            let count = all.Length().ok()?;
            let mut children = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
            for index in 0..count {
                let child = all.GetElement(index).ok()?;
                let class = child.CachedClassName().ok()?;
                if String::from_utf16_lossy(&class).starts_with(TRAY_PREFIX) {
                    continue;
                }
                let RECT {
                    left,
                    top,
                    right,
                    bottom,
                } = child.CachedBoundingRectangle().ok()?;
                children.push([left, top, right, bottom]);
            }
            Some(split_kept(start, axis, children))
        }
    }
}

/// The axis along a centred taskbar lying at `bar` (0 across, 1 down) when
/// its start button lies at its start (`start`): no further from it than
/// the button is long, as where a tool keeps it there.
fn at_start(bar: [i32; 4], start: [i32; 4]) -> Option<usize> {
    let axis = usize::from(bar[3] - bar[1] > bar[2] - bar[0]);
    (start[axis] - bar[axis] < start[axis + 2] - start[axis]).then_some(axis)
}

/// Splits the buttons of a group whose start button (`start`) a tool may
/// keep at the taskbar's start, apart from the others centred (the group's
/// children, `children`, where each lies along `axis`): those from the start
/// button to the first gap after it, and those past that gap, each as one
/// span; none when no gap parts them, as when the tool lets the others
/// push the start button along, or keeps nothing apart. Buttons in a row
/// may leave a few pixels between them: a gap narrower than half the start
/// button parts nothing (such a tool keeps the start button apart only with
/// room for it to spare).
fn split_kept(
    start: [i32; 4],
    axis: usize,
    children: impl IntoIterator<Item = [i32; 4]>,
) -> Option<([i32; 4], [i32; 4])> {
    let join = |a: [i32; 4], b: [i32; 4]| {
        [
            a[0].min(b[0]),
            a[1].min(b[1]),
            a[2].max(b[2]),
            a[3].max(b[3]),
        ]
    };
    let mut children: Vec<_> = children
        .into_iter()
        .filter(|rect| rect[2] > rect[0] && rect[3] > rect[1])
        .collect();
    children.sort_by_key(|rect| rect[axis]);
    let slack = (start[axis + 2] - start[axis]) / 2;
    let mut kept = start;
    let mut others = children.into_iter().skip_while(|&rect| {
        let beside = rect[axis] <= kept[axis + 2] + slack;
        if beside {
            kept = join(kept, rect);
        }
        beside
    });
    let first = others.next()?;
    let others = others.fold(first, join);
    Some((kept, others))
}

/// Where the task buttons and the tray's buttons lie, each as one span.
type Split = (Option<[i32; 4]>, Option<[i32; 4]>);

/// Splits the children of a group of buttons that holds the notification
/// area's too, each read as whether it is one of the tray's and where it
/// lies: the task buttons from the start button on, and the tray's buttons,
/// each as one span. Children are not in the order they show, so each span
/// takes in all of its own. The widgets button, and children that do not
/// show or lie outside the group (`bounds`), take no part.
fn split_group(
    bounds: [i32; 4],
    widgets: Option<[i32; 4]>,
    children: impl IntoIterator<Item = (bool, [i32; 4])>,
) -> Split {
    let mut buttons: Option<[i32; 4]> = None;
    let mut tray: Option<[i32; 4]> = None;
    for (in_tray, rect) in children {
        let shows = rect[2] > rect[0] && rect[3] > rect[1];
        let inside = (0..2).all(|i| bounds[i] <= rect[i] && rect[i + 2] <= bounds[i + 2]);
        if !shows || !inside || (!in_tray && Some(rect) == widgets) {
            continue;
        }
        let span = if in_tray { &mut tray } else { &mut buttons };
        *span = Some(span.map_or(rect, |span| {
            [
                span[0].min(rect[0]),
                span[1].min(rect[1]),
                span[2].max(rect[2]),
                span[3].max(rect[3]),
            ]
        }));
    }
    (buttons, tray)
}

/// Where `element` lies: none when there is no element, or it does not
/// show; none twice when it went away.
fn place(element: Option<&IUIAutomationElement>) -> Option<Option<[i32; 4]>> {
    let Some(element) = element else {
        return Some(None);
    };
    let RECT {
        left,
        top,
        right,
        bottom,
    } = unsafe { element.CurrentBoundingRectangle() }.ok()?;
    Some((right > left && bottom > top).then_some([left, top, right, bottom]))
}

#[cfg(test)]
mod tests {
    use super::{
        FRAME_ID, Inner, Parts, Reading, Request, SeparateChildRole, Stored, TRAY_IDS, TRAY_PREFIX,
        TrayItem, TrayKind, TrayLeaf, TrayRead, TrayTree, at_start, cached, capture, classify_tray,
        guid_from_text, inside_rect, publish, separate_child_role, split_group, split_kept,
        tray_detail_from, tray_span_items, wakes,
    };
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{HWND, RECT};

    #[test]
    fn tray_controls_are_classified_conservatively_for_both_trees() {
        assert_eq!(
            classify_tray("SystemTray.NormalButton", "NotifyItemIcon", TrayLeaf::Empty),
            TrayKind::NotificationIcon
        );
        assert_eq!(
            classify_tray(
                "SystemTray.NormalButton",
                "NotifyItemIcon",
                TrayLeaf::SingleImage
            ),
            TrayKind::NotificationIcon
        );
        assert_eq!(
            classify_tray("SystemTray.NormalButton", "NotifyItemIcon", TrayLeaf::Other),
            TrayKind::Other
        );
        // SystemTrayIcon is never excludable, even with a single contained
        // Image or a childless button.
        assert_eq!(
            classify_tray("SystemTray.NormalButton", "SystemTrayIcon", TrayLeaf::Empty),
            TrayKind::Other
        );
        assert_eq!(
            classify_tray(
                "SystemTray.NormalButton",
                "SystemTrayIcon",
                TrayLeaf::SingleImage
            ),
            TrayKind::Other
        );
        assert_eq!(
            classify_tray("SystemTray.Container", "SystemTrayIcon", TrayLeaf::Other),
            TrayKind::Container
        );
        assert_eq!(
            classify_tray(
                "SystemTray.NormalButton",
                "SystemTrayClock",
                TrayLeaf::Other
            ),
            TrayKind::Clock
        );
        assert_eq!(
            classify_tray(
                "SystemTray.OmniButtonLeft",
                "OverflowButton",
                TrayLeaf::Other
            ),
            TrayKind::Overflow
        );
        assert_eq!(
            classify_tray("SystemTray.NormalButton", "CustomIcon", TrayLeaf::Other),
            TrayKind::Other
        );
        assert_eq!(
            classify_tray(
                "SystemTray.ShowDesktopButton",
                "SystemTrayIcon",
                TrayLeaf::SingleImage
            ),
            TrayKind::Other
        );
        assert!(inside_rect(
            RECT {
                left: 1806,
                top: 1380,
                right: 1846,
                bottom: 1440,
            },
            RECT {
                left: 1816,
                top: 1400,
                right: 1836,
                bottom: 1420,
            }
        ));
        assert!(!inside_rect(
            RECT {
                left: 1806,
                top: 1380,
                right: 1846,
                bottom: 1440,
            },
            RECT {
                left: 1816,
                top: 1400,
                right: 1850,
                bottom: 1420,
            }
        ));
        let guid = windows::core::GUID::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let text = "{12345678-9abc-def0-1234-56789abcdef0}";
        assert_eq!(
            guid_from_text(text).map(|value| value.to_u128()),
            Some(guid.to_u128())
        );
        assert_eq!(guid_from_text("NotifyItemIcon"), None);
        let items = [
            TrayItem {
                rect: [850, 10, 882, 38],
                kind: TrayKind::NotificationIcon,
                marker: None,
            },
            TrayItem {
                rect: [1010, 0, 1110, 48],
                kind: TrayKind::Clock,
                marker: None,
            },
        ];
        assert_eq!(tray_span_items(&items), Some([850, 0, 1110, 48]));
    }

    #[test]
    fn tray_detail_keeps_failed_reads_protected_but_accepts_empty_help() {
        let class = "SystemTray.NormalButton";
        let id = || Ok::<_, ()>("NotifyItemIcon".to_owned());
        // A real candidate whose help read fails has no reliable marker and
        // must not be probed as an excludable leaf.
        assert_eq!(
            tray_detail_from(class, id(), Err(()), || panic!(
                "failed help must stay protected"
            )),
            (TrayKind::Other, None)
        );
        // A successful help read with no GUID may still match exactly by its
        // rectangle, as before.
        for help in ["", "  ", "notification icon"] {
            assert_eq!(
                tray_detail_from(class, id(), Ok(help.to_owned()), || TrayLeaf::SingleImage,),
                (TrayKind::NotificationIcon, None)
            );
        }
        let guid = windows::core::GUID::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        let text = "{12345678-9abc-def0-1234-56789abcdef0}";
        assert_eq!(
            tray_detail_from(class, id(), Ok(text.to_owned()), || TrayLeaf::Empty,),
            (TrayKind::NotificationIcon, Some(guid))
        );
        // A failed identifier read is never a candidate, even with help text.
        assert_eq!(
            tray_detail_from(class, Err(()), Ok(text.to_owned()), || panic!(
                "failed id must stay protected"
            ),),
            (TrayKind::Other, None)
        );
        // Protected controls stay protected in both trees.
        for (class, id, expected) in [
            (
                "SystemTray.Container",
                "SystemTrayIcon",
                TrayKind::Container,
            ),
            (
                "SystemTray.OmniButtonLeft",
                "OverflowButton",
                TrayKind::Overflow,
            ),
            (
                "SystemTray.NormalButton",
                "SystemTrayClock",
                TrayKind::Clock,
            ),
            ("SystemTray.NormalButton", "SystemTrayIcon", TrayKind::Other),
        ] {
            assert_eq!(
                tray_detail_from(class, Ok(id.to_owned()), Ok(String::new()), || {
                    TrayLeaf::SingleImage
                },),
                (expected, None),
                "{class} {id}"
            );
        }
    }

    /// One observed InputSite direct child for the deterministic Separate
    /// case; the real view is 19 raw children: one full-bar TaskbarFrame and
    /// eighteen SystemTray.* buttons, ten NotifyItemIcon + Image.
    struct SimChild {
        class: &'static str,
        id: &'static str,
        rect: [i32; 4],
        leaf: TrayLeaf,
    }

    #[test]
    fn separate_prefers_first_exact_button_and_never_trusts_unknown_or_failed_details() {
        let children = [
            SimChild {
                class: "Taskbar.TaskbarFrameAutomationPeer",
                id: FRAME_ID,
                rect: [0, 1380, 2560, 1440],
                leaf: TrayLeaf::Other,
            },
            SimChild {
                class: "SystemTray.NormalButton",
                id: "SystemTrayIcon",
                rect: [1766, 1380, 1806, 1440],
                leaf: TrayLeaf::Empty,
            },
            SimChild {
                class: "SystemTray.NormalButton",
                id: "NotifyItemIcon",
                rect: [1806, 1380, 1846, 1440],
                leaf: TrayLeaf::SingleImage,
            },
            // Beyond the real InputSite rectangle (right 2048, bottom 1428):
            // its button rectangle still belongs to the tray details.
            SimChild {
                class: "SystemTray.NormalButton",
                id: "NotifyItemIcon",
                rect: [2046, 1380, 2086, 1440],
                leaf: TrayLeaf::SingleImage,
            },
            SimChild {
                class: "SystemTray.NormalButton",
                id: "SystemTrayIcon",
                rect: [2206, 1380, 2246, 1440],
                leaf: TrayLeaf::SingleImage,
            },
            SimChild {
                class: "SystemTray.OmniButton",
                id: "SystemTrayIcon",
                rect: [2454, 1380, 2540, 1440],
                leaf: TrayLeaf::Other,
            },
            SimChild {
                class: "SystemTray.ShowDesktopButton",
                id: "SystemTrayIcon",
                rect: [2545, 1380, 2560, 1440],
                leaf: TrayLeaf::Other,
            },
        ];
        assert_eq!(
            separate_child_role(children[0].class, children[0].id == FRAME_ID),
            SeparateChildRole::TaskbarFrame
        );
        assert_eq!(
            separate_child_role(children[1].class, false),
            SeparateChildRole::Tray
        );
        assert_eq!(
            separate_child_role("Taskbar.Unknown", false),
            SeparateChildRole::Unknown
        );
        // The ordinary boundary is the first direct child matching the exact
        // automation-id predicate, not the Frame at x=0 or InputSite bounds.
        let first = children
            .iter()
            .find(|child| TRAY_IDS.contains(&child.id))
            .expect("first tray button");
        assert_eq!(first.rect, [1766, 1380, 1806, 1440]);
        let items: Vec<_> = children
            .iter()
            .filter(|child| child.class.starts_with(TRAY_PREFIX))
            .map(|child| TrayItem {
                rect: child.rect,
                kind: classify_tray(child.class, child.id, child.leaf),
                marker: None,
            })
            .collect();
        assert_eq!(tray_span_items(&items), Some([1766, 1380, 2560, 1440]));
        let ordinary = Parts {
            buttons: Some([100, 1380, 1766, 1440]),
            start: Some([100, 1380, 145, 1440]),
            widgets: None,
            tray: Some(first.rect),
            kept: None,
        };
        let reading = Reading::separate(ordinary, true, Some(items));
        assert_eq!(reading.parts.tray, Some([1766, 1380, 1806, 1440]));
        assert_eq!(reading.tray.tree, Some(TrayTree::Separate));
        assert_eq!(
            tray_span_items(&reading.tray.items),
            Some([1766, 1380, 2560, 1440])
        );
        assert_eq!(reading.tray.items[0].kind, TrayKind::Other);
        assert_eq!(reading.tray.items[1].kind, TrayKind::NotificationIcon);
        assert_eq!(
            reading.tray.items[2].kind,
            TrayKind::NotificationIcon,
            "a NotifyItemIcon beyond InputSite right/bottom is still visible UIA"
        );
        assert_eq!(reading.tray.items[3].kind, TrayKind::Other);
        // Detail failure keeps the ordinary boundary and marks the known
        // Separate tree untrusted instead of tree: None.
        let failed = Reading::separate(ordinary, true, None);
        assert_eq!(failed.parts.tray, Some([1766, 1380, 1806, 1440]));
        assert_eq!(failed.tray.tree, Some(TrayTree::Separate));
        assert!(failed.tray.items.is_empty());
    }

    #[test]
    fn a_new_requested_sample_wakes_even_when_its_coordinates_are_unchanged() {
        let request = |notify| Request {
            content: 7,
            centred: None,
            generation: 0,
            wake: 1,
            message: 2,
            search: true,
            ticket: 3,
            notify,
        };
        assert!(wakes(true, &request(false), true));
        assert!(wakes(true, &request(false), false));
        assert!(!wakes(false, &request(false), true));
        // A directed refresh wakes on a new sample, not on a failed query.
        assert!(wakes(false, &request(true), true));
        assert!(!wakes(false, &request(true), false));
        // capture consumes the notification so routine polls stay quiet.
        let reader = super::Reader::default();
        let inner = reader.inner.clone();
        {
            let mut ask = inner.ask.lock().unwrap();
            ask.content = 7;
        }
        let _ = reader.refresh();
        let mut ask = inner.ask.lock().unwrap();
        assert!(capture(&mut ask).notify);
        assert!(!capture(&mut ask).notify);
    }

    #[test]
    fn a_paced_request_still_searches_on_the_next_scheduled_sample_only() {
        let reader = super::Reader::default();
        let inner = reader.inner.clone();
        {
            let mut ask = inner.ask.lock().unwrap();
            ask.content = 7;
        }
        let ticket = reader.refresh_paced();
        let mut ask = inner.ask.lock().unwrap();
        assert_eq!(ask.requested, ticket);
        assert!(ask.paced && ask.notify && !ask.fresh);
        let request = capture(&mut ask);
        assert!(request.search && request.notify);
        assert_eq!(request.ticket, ticket);
        assert!(!ask.paced && !ask.fresh && !ask.notify);
    }

    #[test]
    fn a_sample_pairs_coordinates_with_its_timestamp_and_ticket() {
        let inner = Inner::default();
        let at = Instant::now();
        let parts = Parts {
            buttons: Some([0, 0, 10, 10]),
            ..Default::default()
        };
        let tray = TrayRead {
            tree: Some(TrayTree::Separate),
            items: vec![TrayItem {
                rect: [0, 0, 10, 10],
                kind: TrayKind::NotificationIcon,
                marker: None,
            }],
        };
        *inner.read.lock().unwrap() = Some(Stored {
            content: 7,
            centred: None,
            generation: 0,
            parts,
            tray: tray.clone(),
            at,
            ticket: 4,
        });
        let sample = cached(&inner, 7, None, 0).expect("sample");
        assert_eq!(sample.parts, parts);
        assert_eq!(sample.tray, tray);
        assert_eq!(sample.at, at);
        assert_eq!(sample.ticket, 4);
        assert!(cached(&inner, 8, None, 0).is_none());
        assert!(cached(&inner, 0, None, 0).is_none());
        assert!(cached(&inner, 7, Some([0, 0, 10, 10]), 0).is_none());
        assert!(cached(&inner, 7, None, 1).is_none());
        // A new sample replaces the coordinates, timestamp and ticket.
        let later = at + Duration::from_millis(200);
        let moved = Parts {
            buttons: Some([0, 0, 20, 10]),
            ..Default::default()
        };
        *inner.read.lock().unwrap() = Some(Stored {
            content: 7,
            centred: None,
            generation: 0,
            parts: moved,
            tray: tray.clone(),
            at: later,
            ticket: 5,
        });
        let sample = cached(&inner, 7, None, 0).expect("replacement");
        assert_eq!(sample.parts, moved);
        assert_eq!(sample.tray, tray);
        assert_eq!(sample.at, later);
        assert_eq!(sample.ticket, 5);
    }

    #[test]
    fn old_query_publishes_its_own_ticket_and_new_requests_coalesce() {
        let reader = super::Reader::default();
        let inner = reader.inner.clone();
        {
            let mut ask = inner.ask.lock().unwrap();
            ask.content = 7;
        }
        let base = Instant::now();
        let reading = |buttons| Reading {
            parts: Parts {
                buttons: Some(buttons),
                ..Default::default()
            },
            tray: TrayRead::default(),
        };

        // Request 1 is captured by a query that is still running when the
        // placeholder changes and the Worker requests ticket 2.
        let first = reader.refresh();
        assert_eq!(first, 1);
        let mut ask = inner.ask.lock().unwrap();
        let query_one = capture(&mut ask);
        assert_eq!(
            query_one,
            Request {
                content: 7,
                centred: None,
                generation: 0,
                wake: 0,
                message: 0,
                search: true,
                ticket: first,
                notify: true,
            }
        );
        drop(ask);
        let second = reader.refresh();
        assert_eq!(second, 2);

        // Publishing the old query after the change carries only its own
        // ticket, never the latest request.
        publish(&inner, query_one, Some(reading([1, 0, 10, 10])), base);
        let sample = cached(&inner, 7, None, 0).expect("old query sample");
        assert_eq!(sample.ticket, first);
        assert_ne!(sample.ticket, second);

        // The new request is still fresh: the next query captures it.
        let mut ask = inner.ask.lock().unwrap();
        let query_two = capture(&mut ask);
        assert!(query_two.search);
        assert_eq!(query_two.ticket, second);
        drop(ask);
        publish(
            &inner,
            query_two,
            Some(reading([1, 0, 20, 10])),
            base + Duration::from_millis(10),
        );
        assert_eq!(
            cached(&inner, 7, None, 0).expect("covering sample").ticket,
            second
        );

        // Requests made while idle coalesce into the latest captured ticket.
        let third = reader.refresh();
        let fourth = reader.refresh();
        assert!(fourth > third);
        let mut ask = inner.ask.lock().unwrap();
        let query_three = capture(&mut ask);
        assert!(query_three.search);
        assert_eq!(query_three.ticket, fourth);
        drop(ask);
        publish(
            &inner,
            query_three,
            Some(reading([1, 0, 30, 10])),
            base + Duration::from_millis(20),
        );
        let sample = cached(&inner, 7, None, 0).expect("coalesced sample");
        assert_eq!(sample.ticket, fourth);
        assert_eq!(sample.parts.buttons, Some([1, 0, 30, 10]));

        // The captured content window is published with the query too; a
        // sample for another host is not visible under the old window.
        inner.ask.lock().unwrap().content = 8;
        let fifth = reader.refresh();
        assert!(fifth > fourth);
        let mut ask = inner.ask.lock().unwrap();
        let query_four = capture(&mut ask);
        assert_eq!(query_four.content, 8);
        assert_eq!(query_four.ticket, fifth);
        assert!(query_four.search);
        drop(ask);
        publish(
            &inner,
            query_four,
            Some(reading([2, 0, 40, 10])),
            base + Duration::from_millis(30),
        );
        assert!(cached(&inner, 7, None, 0).is_none());
        let sample = cached(&inner, 8, None, 0).expect("new host sample");
        assert_eq!(sample.ticket, fifth);
        assert_eq!(sample.parts.buttons, Some([2, 0, 40, 10]));
    }
    #[test]
    fn a_changed_centred_taskbar_invalidates_old_layout_and_coalesces_queries() {
        let mut reader = super::Reader::default();
        reader.started = true;
        let inner = reader.inner.clone();
        let bar_a = [0, 1392, 2560, 1440];
        let bar_b = [0, 1000, 2560, 1048];
        {
            let mut ask = inner.ask.lock().unwrap();
            ask.content = 7;
            ask.centred = Some(bar_a);
        }
        let ticket = reader.refresh();
        let mut ask = inner.ask.lock().unwrap();
        let query_a = capture(&mut ask);
        assert_eq!(query_a.centred, Some(bar_a));
        assert_eq!(query_a.ticket, ticket);
        drop(ask);
        // The monitor moves to a differently centred bar while the old query
        // runs: the new centre is kept with the ticket and asks for a wake,
        // and no old layout is served for it.
        let sample = reader.watch(
            Some(HWND(7 as _)),
            Some(bar_b),
            HWND(std::ptr::null_mut()),
            2,
        );
        assert!(sample.is_none());
        let second_generation = {
            let ask = inner.ask.lock().unwrap();
            assert_eq!(ask.centred, Some(bar_b));
            assert_eq!(ask.requested, ticket);
            assert!(ask.notify);
            assert!(ask.generation > query_a.generation);
            ask.generation
        };
        let at = Instant::now();
        let reading = Reading {
            parts: Parts {
                buttons: Some([1124, 1392, 1456, 1440]),
                kept: Some([0, 1392, 208, 1440]),
                start: Some([0, 1392, 48, 1440]),
                ..Default::default()
            },
            tray: TrayRead {
                tree: Some(TrayTree::Merged),
                items: vec![TrayItem {
                    rect: [2047, 1392, 2560, 1440],
                    kind: TrayKind::Clock,
                    marker: None,
                }],
            },
        };
        // The in-flight result publishes under its own centre, generation,
        // ticket, tray details and kept span, never under the new centre.
        publish(&inner, query_a, Some(reading), at);
        let old = cached(&inner, 7, Some(bar_a), query_a.generation).expect("old centre sample");
        assert_eq!(old.ticket, ticket);
        assert_eq!(old.parts.kept, Some([0, 1392, 208, 1440]));
        assert_eq!(old.tray.tree, Some(TrayTree::Merged));
        assert_eq!(old.tray.items.len(), 1);
        assert_eq!(old.at, at);
        assert!(cached(&inner, 7, Some(bar_a), second_generation).is_none());
        assert!(cached(&inner, 7, Some(bar_b), second_generation).is_none());
        assert!(
            reader
                .watch(
                    Some(HWND(7 as _)),
                    Some(bar_b),
                    HWND(std::ptr::null_mut()),
                    2,
                )
                .is_none()
        );
        let mut ask = inner.ask.lock().unwrap();
        let query_b = capture(&mut ask);
        assert_eq!(query_b.centred, Some(bar_b));
        assert_eq!(query_b.generation, second_generation);
        assert_eq!(query_b.ticket, ticket);
    }

    #[test]
    fn a_b_a_centre_switch_invalidates_cached_and_in_flight_samples() {
        let mut reader = super::Reader::default();
        reader.started = true;
        let inner = reader.inner.clone();
        let bar_a = [0, 1392, 2560, 1440];
        let bar_b = [0, 1000, 2560, 1048];
        let hwnd = HWND(7 as _);
        let wake = HWND(std::ptr::null_mut());
        assert!(reader.watch(Some(hwnd), Some(bar_a), wake, 2).is_none());
        let ticket = reader.refresh();
        let mut ask = inner.ask.lock().unwrap();
        let first_generation = ask.generation;
        let old_cached = capture(&mut ask);
        let old_in_flight = capture(&mut ask);
        assert_eq!(old_cached.centred, Some(bar_a));
        assert_eq!(old_cached.generation, first_generation);
        assert_eq!(old_cached.ticket, ticket);
        assert_eq!(old_in_flight.generation, first_generation);
        drop(ask);
        let base = Instant::now();
        let reading = |buttons| Reading {
            parts: Parts {
                buttons: Some(buttons),
                ..Default::default()
            },
            tray: TrayRead::default(),
        };
        publish(&inner, old_cached, Some(reading([1, 0, 10, 10])), base);
        assert_eq!(
            cached(&inner, 7, Some(bar_a), first_generation)
                .expect("first A sample")
                .ticket,
            ticket
        );
        // A→B→A: returning to the same content and centre is still a new
        // generation, so neither the cached A sample nor an in-flight A
        // query may stand for the current A layout.
        assert!(reader.watch(Some(hwnd), Some(bar_b), wake, 2).is_none());
        assert!(reader.watch(Some(hwnd), Some(bar_a), wake, 2).is_none());
        let mut ask = inner.ask.lock().unwrap();
        let second_generation = ask.generation;
        assert!(second_generation > first_generation);
        assert_eq!(ask.centred, Some(bar_a));
        assert!(ask.notify);
        let next = capture(&mut ask);
        assert_eq!(next.centred, Some(bar_a));
        assert_eq!(next.generation, second_generation);
        assert_eq!(next.ticket, ticket);
        drop(ask);
        assert!(cached(&inner, 7, Some(bar_a), second_generation).is_none());
        publish(
            &inner,
            old_in_flight,
            Some(reading([2, 0, 10, 10])),
            base + Duration::from_millis(10),
        );
        assert!(cached(&inner, 7, Some(bar_a), second_generation).is_none());
        publish(
            &inner,
            next,
            Some(reading([3, 0, 10, 10])),
            base + Duration::from_millis(20),
        );
        let sample =
            cached(&inner, 7, Some(bar_a), second_generation).expect("current A generation sample");
        assert_eq!(sample.parts.buttons, Some([3, 0, 10, 10]));
        assert_eq!(sample.ticket, ticket);
    }

    /// A child along a taskbar 2112 to 2160 down the screen.
    fn at(tray: bool, from: i32, to: i32) -> (bool, [i32; 4]) {
        (tray, [from, 2112, to, 2160])
    }

    #[test]
    fn a_group_holding_the_tray_splits_into_task_buttons_and_tray() {
        // Build 29728, centred, as read: the start and search buttons and
        // eighteen task buttons, then the tray's buttons out of order (one
        // read last lies between the first two), up to show desktop.
        let mut children = vec![at(false, 1480, 1525), at(false, 1525, 1569)];
        children.extend((0..18).map(|i| at(false, 1569 + 44 * i, 1613 + 44 * i)));
        children.extend([
            at(true, 3202, 3234),
            at(true, 3266, 3298),
            at(true, 3630, 3654),
            at(true, 3828, 3840),
            at(true, 3234, 3266),
        ]);
        let bounds = [1480, 2112, 3840, 2160];
        assert_eq!(
            split_group(bounds, None, children),
            (
                Some([1480, 2112, 2361, 2160]),
                Some([3202, 2112, 3840, 2160])
            )
        );
    }

    #[test]
    fn another_displays_group_ends_in_its_clock() {
        let bounds = [5054, 1828, 6396, 1876];
        let row = |from, to| [from, 1828, to, 1876];
        let children = [
            (false, row(5054, 5099)),
            (false, row(5099, 5143)),
            (false, row(5143, 5187)),
            (true, row(6295, 6364)),
            (true, row(6368, 6392)),
        ];
        assert_eq!(
            split_group(bounds, None, children),
            (Some(row(5054, 5187)), Some(row(6295, 6392)))
        );
    }

    #[test]
    fn the_widgets_button_and_children_not_showing_take_no_part() {
        let bounds = [0, 2112, 3840, 2160];
        let widgets = [12, 2112, 172, 2160];
        let children = [
            (false, widgets),
            at(false, 1480, 1525),
            at(false, 1525, 1569),
            at(false, 1569, 1569),             // empty
            at(false, -44, 0),                 // outside the group
            (false, [3000, 2112, 3044, 2161]), // below it
            at(true, 3300, 3300),              // empty
        ];
        assert_eq!(
            split_group(bounds, Some(widgets), children),
            (Some([1480, 2112, 1569, 2160]), None)
        );
        assert_eq!(split_group(bounds, None, []), (None, None));
    }

    /// A button along a taskbar 1392 to 1440 down the screen.
    fn button(from: i32, to: i32) -> [i32; 4] {
        [from, 1392, to, 1440]
    }

    #[test]
    fn a_start_button_kept_at_the_start_splits_from_the_centred_buttons() {
        // Windhawk's "Start button always on the left" (#656): the start
        // button at the taskbar's start, the widgets button pinned after
        // it, the search button and six task buttons centred; children read
        // out of order.
        let start = button(0, 48);
        let mut children = vec![button(1124, 1168), start, button(48, 208)];
        children.extend((0..6).map(|i| button(1168 + 48 * i, 1216 + 48 * i)));
        let split = split_kept(start, 0, children.clone());
        assert_eq!(split, Some((button(0, 208), button(1124, 1456))));
        // The search and task view buttons kept beside the start button
        // too, a pixel apart.
        children.extend([button(209, 253), button(253, 297)]);
        assert_eq!(
            split_kept(start, 0, children).map(|(kept, _)| kept),
            Some(button(0, 297))
        );
    }

    #[test]
    fn buttons_in_a_row_keep_nothing_apart() {
        // The tool lets crowded buttons push the start button along, or
        // the buttons lie at the taskbar's start of their own: a few pixels
        // between, or none.
        let start = button(0, 48);
        let row = (0..20).map(|i| button(48 + 50 * i, 96 + 50 * i));
        assert_eq!(split_kept(start, 0, row.chain([start])), None);
        // Nothing but the start button, or nothing that shows.
        assert_eq!(split_kept(start, 0, [start, button(600, 600)]), None);
        // Down a vertical taskbar, along the other axis.
        let down = |from, to| [0, from, 48, to];
        assert_eq!(
            split_kept(down(0, 48), 1, [down(0, 48), down(400, 448)]),
            Some((down(0, 48), down(400, 448)))
        );
    }

    #[test]
    fn only_a_start_button_at_the_taskbars_start_may_be_kept() {
        let bar = [0, 1392, 2560, 1440];
        assert_eq!(at_start(bar, button(0, 48)), Some(0));
        assert_eq!(at_start(bar, button(12, 60)), Some(0));
        // Centred with the others.
        assert_eq!(at_start(bar, button(1076, 1124)), None);
        // Down a vertical taskbar on a display to the right.
        let bar = [2560, 0, 2608, 1440];
        assert_eq!(at_start(bar, [2560, 4, 2608, 52]), Some(1));
        assert_eq!(at_start(bar, [2560, 700, 2608, 748]), None);
    }

    /// Reads this desktop's taskbars (`ARGUS_TASKBAR_PARTS=<readings>`):
    /// how long a search and a reading take and what they found, for a
    /// look at a taskbar the tests cannot stand in for. Only reads.
    #[test]
    #[ignore]
    fn read_this_desktops_taskbars() {
        use super::Automation;
        use std::time::Instant;
        use windows::Win32::Foundation::RECT;
        use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
        use windows::Win32::UI::WindowsAndMessaging::{FindWindowExW, GetWindowRect};
        use windows::core::{PCWSTR, w};
        let Some(count) = std::env::var("ARGUS_TASKBAR_PARTS")
            .ok()
            .and_then(|count| count.parse::<u32>().ok())
        else {
            return;
        };
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let automation = Automation::new().expect("UI Automation");
        let mut bars = Vec::new();
        for class in [w!("Shell_TrayWnd"), w!("Shell_SecondaryTrayWnd")] {
            let mut after = None;
            while let Ok(bar) = unsafe { FindWindowExW(None, after, class, PCWSTR::null()) } {
                bars.push(bar);
                after = Some(bar);
            }
        }
        let ms = |at: Instant| at.elapsed().as_secs_f64() * 1000.;
        for bar in bars {
            let content = unsafe {
                FindWindowExW(
                    Some(bar),
                    None,
                    w!("Windows.UI.Composition.DesktopWindowContentBridge"),
                    PCWSTR::null(),
                )
            };
            let Ok(content) = content else {
                println!("taskbar {bar:?}: no content window");
                continue;
            };
            let at = Instant::now();
            let mut found = automation.search(content.0 as isize);
            let searched = ms(at);
            // Read as a centred taskbar's: a start button kept at its start
            // is read apart.
            let mut rect = RECT::default();
            let centred = unsafe { GetWindowRect(bar, &mut rect) }
                .ok()
                .map(|()| [rect.left, rect.top, rect.right, rect.bottom]);
            let mut took = Vec::new();
            let mut parts = None;
            for _ in 0..count.max(1) {
                let at = Instant::now();
                parts = found
                    .as_mut()
                    .and_then(|found| automation.parts(found, centred));
                took.push(ms(at));
            }
            took.sort_by(f64::total_cmp);
            println!(
                "taskbar {bar:?}: search {searched:.1} ms, reading median {:.2} ms, max {:.2} ms",
                took[took.len() / 2],
                took[took.len() - 1]
            );
            println!("  {parts:?}");
        }
    }
}

//! Transparent tray placeholders that ask a crowded Windows 11 taskbar for
//! a small segment beside the readings. The controller is independent of the
//! shell: ordinary non-test launches and the explicit legacy verification
//! entry inject the platform adapter when the user enables the setting;
//! `--test`/`--fixture` instances get the unavailable adapter and make no
//! shell calls, while tests inject a fake shell.
//!
//! The platform contract (implemented by the shell adapter) owns its
//! dedicated GUID slots, verifies full GUID + executable path uniquely before
//! reading or writing `IsPromoted`, saves a recovery record before a write,
//! restores only the value it wrote, never deletes Explorer keys and never
//! touches normal Argus tray icons.
mod platform;

use super::Geometry;
use super::parts::{Parts, TrayItem, TrayKind, TrayRead, TrayTree};
use sha2::{Digest, Sha256};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::core::GUID;

/// Whether a promotion may still be committed (setting on, monitor live and
/// the taskbar host still alive); cleanup ignores this gate.
pub(super) type Live = Arc<dyn Fn() -> bool + Send + Sync>;

/// Stable identity of one placeholder in the dedicated GUID namespace.
pub(super) type SlotId = u64;
/// Visible rectangles of confirmed own slots, in slot order; the count is
/// set by the real layout and readings rather than a fixed cap.
pub(super) type SlotRects = Vec<[i32; 4]>;
/// At most this many icons are added in one observation; further batches
/// follow only while actual layout evidence shows more width can help.
const MAX_BATCH: u64 = 8;
/// How old a taskbar/tray reading may be for geometry validation.
pub(super) const MAX_SAMPLE_AGE: Duration = Duration::from_millis(1500);
/// How long the shell gets to settle after adding or removing a slot.
pub(super) const SETTLE: Duration = Duration::from_millis(1200);
/// Attempts at making room before falling back to the ordinary layout.
const MAX_ATTEMPTS: u32 = 3;
/// Cleanup retries after a failed removal or restore before giving up.
const MAX_CLEANUP_TRIES: u32 = 3;

/// A dedicated GUID for one role and executable profile, distinct from the
/// normal Argus tray icon GUID and from other profiles or executable paths.
pub(super) fn slot_guid(identifier: &str, executable: &Path, slot: SlotId) -> GUID {
    let mut path: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .map(|unit| match unit {
            47 => 92,
            65..=90 => unit + 32,
            _ => unit,
        })
        .collect();
    if path.starts_with(&[92, 92, 63, 92, 117, 110, 99, 92]) {
        path.drain(..6);
        path[0] = 92;
    } else if path.starts_with(&[92, 92, 63, 92]) {
        path.drain(..4);
    }
    let mut hash = Sha256::new();
    hash.update(b"argus.taskbar-reserve.v1\0");
    hash.update(identifier.as_bytes());
    hash.update([0]);
    for unit in path {
        hash.update(unit.to_le_bytes());
    }
    if slot <= SlotId::from(u8::MAX) {
        hash.update([slot as u8]);
    } else {
        // Old one-byte encodings cover slots 0..=255; longer encodings keep
        // every existing GUID and distinguish larger slot ids.
        hash.update([0xFF]);
        hash.update(slot.to_be_bytes());
    }
    let mut bytes: [u8; 16] = hash.finalize()[..16].try_into().expect("SHA-256 prefix");
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    GUID::from_u128(u128::from_be_bytes(bytes))
}

/// The registry value of a self-verified slot before a promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Promoted {
    Missing,
    Value(u32),
}

/// The recoverable edit recorded before writing `IsPromoted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Edit {
    pub before: Promoted,
    pub wrote: u32,
}

/// What restoration should do to a slot's `IsPromoted` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Undo {
    Keep,
    Delete,
    Set(u32),
}

/// Plans the write for a slot: an already promoted slot is left untouched.
pub(super) fn edit_before(before: Promoted) -> Option<Edit> {
    (before != Promoted::Value(1)).then_some(Edit { before, wrote: 1 })
}

/// Restores only a value this process wrote; later user changes stay.
pub(super) fn undo(edit: &Edit, current: Promoted) -> Undo {
    if current != Promoted::Value(edit.wrote) {
        return Undo::Keep;
    }
    match edit.before {
        Promoted::Missing => Undo::Delete,
        Promoted::Value(value) => Undo::Set(value),
    }
}

/// Narrow shell seam; no implementation here may be used without verification.
pub(super) trait Shell {
    #[cfg(test)]
    fn as_any(&self) -> &dyn std::any::Any;
    #[cfg(test)]
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
    fn available(&self) -> bool;
    /// Clearn up records and own placeholders left by an abnormal exit.
    fn recover(&mut self) -> Result<(), ()>;
    fn add(&mut self, slot: SlotId) -> Result<(), ()>;
    /// Waits boundedly for Explorer to publish settings keys for all slots
    /// in one batch, sharing one deadline and cancellable between polls.
    fn wait_keys(&mut self, slots: &[SlotId]) -> Result<(), ()>;
    fn remove(&mut self, slot: SlotId) -> Result<(), ()>;
    fn rect(&self, slot: SlotId) -> Option<[i32; 4]>;
    /// The dedicated GUID this shell owns for `slot`, when known.
    fn guid(&self, _slot: SlotId) -> Option<GUID> {
        None
    }
    fn promoted(&mut self, slot: SlotId) -> Result<Promoted, ()>;
    fn save_recovery(&mut self, slot: SlotId, edit: Edit) -> Result<(), ()>;
    fn set_promoted(&mut self, slot: SlotId, value: Promoted) -> Result<(), ()>;
    fn clear_recovery(&mut self, slot: SlotId) -> Result<(), ()>;
}

struct Disabled;

impl Shell for Disabled {
    #[cfg(test)]
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    #[cfg(test)]
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn available(&self) -> bool {
        false
    }
    fn recover(&mut self) -> Result<(), ()> {
        Err(())
    }
    fn add(&mut self, _slot: SlotId) -> Result<(), ()> {
        Err(())
    }
    fn wait_keys(&mut self, _slots: &[SlotId]) -> Result<(), ()> {
        Err(())
    }
    fn remove(&mut self, _slot: SlotId) -> Result<(), ()> {
        Err(())
    }
    fn rect(&self, _slot: SlotId) -> Option<[i32; 4]> {
        None
    }
    fn promoted(&mut self, _slot: SlotId) -> Result<Promoted, ()> {
        Err(())
    }
    fn save_recovery(&mut self, _slot: SlotId, _edit: Edit) -> Result<(), ()> {
        Err(())
    }
    fn set_promoted(&mut self, _slot: SlotId, _value: Promoted) -> Result<(), ()> {
        Err(())
    }
    fn clear_recovery(&mut self, _slot: SlotId) -> Result<(), ()> {
        Err(())
    }
}

/// Identity of the native taskbar, its display scale and its bounds; any
/// change makes earlier observations stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HostKey {
    pub hwnd: isize,
    pub scale_bits: u32,
    pub bar: [i32; 4],
}

/// What the Worker observed on one refresh.
pub(super) struct Observation {
    pub enabled: bool,
    pub eligible: bool,
    pub host: HostKey,
    pub fresh_age: Option<Duration>,
    pub bar: [i32; 4],
    pub parts: Parts,
    /// Whether the layout actually drawn this frame consumed the own slots
    /// (the candidate beat the current ordinary layout), as opposed to
    /// drawing the ordinary result. Benefit must never be inferred from the
    /// ordinary result merely beating a stale frozen baseline.
    pub own_used: bool,
    /// Readings cut in the user's chosen side; the alternate side's room
    /// never lowers this baseline.
    pub cut: usize,
    /// Readings cut by the ordinary preferred-side layout with the same
    /// readings and no own slots.
    pub plain_cut: usize,
    /// Whether the user's chosen position is the tray side.
    pub preferred_tray: bool,
    /// Signed remaining preferred-side room width (pixels): positive needs
    /// more contiguous width, negative means the own room is wider than the
    /// full layout plus its offset and placeholders can be shed, zero means
    /// the natural full layout is reached; none when unavailable. Computed
    /// by the Worker from actual layout and confirmed own-room geometry,
    /// never a fixed slot count.
    pub need_width: Option<i32>,
    /// Actual frozen no-slot taskbar geometry (host, taskbar bounds, tray
    /// window, control and task-button parts) used to release an exhausted
    /// round only after a fresh sample proves the ordinary geometry changed.
    pub ordinary: Option<Geometry>,
    pub monitor: Option<[i32; 4]>,
    pub display: [i32; 4],
    pub now: Instant,
    /// The active UIA sample's visible per-item tray controls, and the
    /// refresh request ticket its query covered.
    pub tray: TrayRead,
    pub ticket: u64,
}

#[derive(Clone, Copy)]
struct Attempt {
    host: HostKey,
    last_cut: usize,
    next_slot: SlotId,
    /// Confirmed slots in the best valid working batch so far.
    best_len: usize,
    /// Remaining preferred-side width when the latest batch was planned;
    /// unchanged after that batch proves the shell gives no more width.
    last_need: Option<i32>,
    settle_until: Instant,
    rect_deadline: Option<Instant>,
    stop: bool,
    /// Whether a failed/lost expansion paused on the best valid batch, and
    /// the demand that caused the pause so only a changed need resumes it.
    paused: bool,
    paused_need: Option<i32>,
    failed_cut: Option<usize>,
    /// Whether the working batch's benefit has already been logged.
    reported: bool,
}

/// How a fresh enumeration request should run in the parts Reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefreshKind {
    /// A placeholder mutation or configuration change: query now and wake on
    /// the covering sample.
    Immediate,
    /// A pending leaf or oscillating-sample confirmation: query on the next
    /// scheduled poll without increasing the UIA retry rate.
    Paced,
}

enum SlotCheck {
    Ready {
        live: Vec<[i32; 4]>,
        parts: Parts,
        usable: SlotRects,
    },
    /// An own slot or its notification leaf has not appeared yet; retry
    /// within the bounded deadline instead of treating it as a failure.
    Pending(&'static str),
    Invalid(&'static str),
}

/// A placeholder change that must be covered by a fresh, same-host Reader
/// enumeration carrying at least `ticket`.
#[derive(Clone, Copy)]
struct Awaiting {
    host: HostKey,
    ticket: u64,
}

/// What the reserve offers a layout pass: the confirmed own-slot rectangles
/// and the tray span with only proven own placeholder leaves removed.
pub(super) struct Prepared {
    pub slots: SlotRects,
    pub parts: Parts,
    /// The part of the confirmed slot chain safe to cover with readings.
    pub usable: SlotRects,
}

/// One active own slot's identity for matching the current tray controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnSlot {
    guid: Option<GUID>,
    rect: [i32; 4],
}

struct ActiveSlot {
    slot: SlotId,
    edit: Option<Edit>,
    /// Only a slot whose own GUID rectangle was read fresh and passed the
    /// geometry checks this frame is offered to the Worker layout.
    rect: Option<[i32; 4]>,
    /// Bounded cleanup attempts already spent on this slot, kept per item so
    /// exhausted slots never block other pending slots or healthy active ones.
    cleanup_failures: u32,
}

/// Dynamic placeholders and their restore records; the count is driven by
/// the actual layout, the readings and confirmed own-room growth, never writes
/// while disabled, secondary, vertical or on a stand-in/test taskbar.
pub(super) struct Reserve {
    shell: Box<dyn Shell>,
    live: Live,
    recovered: bool,
    /// This round's failed recoveries; new rounds or a released lock reset it.
    recovery_failures: u32,
    /// A cleanup still has no reliable removal: no new slots while pending.
    unavailable: bool,
    slots: Vec<ActiveSlot>,
    pending_cleanup: Vec<ActiveSlot>,
    attempt: Option<Attempt>,
    attempts: u32,
    was_available: bool,
    was_enabled: bool,
    /// Slot rectangles offered to the layout that will be followed by
    /// [`Self::observe`]; none until [`Self::prepare_layout`] runs.
    prepared: Option<SlotRects>,
    /// The current observation host.
    host: Option<HostKey>,
    /// A completed placeholder change not yet bound to a Reader::refresh
    /// request ticket.
    changed: bool,
    change_host: Option<HostKey>,
    /// A changed host ticket awaiting a covering enumeration; only a sample
    /// from the same host with ticket at least this clears it.
    awaiting: Option<Awaiting>,
    /// Existing slots are missing their own notification leaf; ask the Worker
    /// for another fresh enumeration within the bounded deadline.
    recheck: bool,
    /// A placeholder change of this process's own batch: the first covering
    /// enumeration may confirm moved old slots; after that, moves reject.
    reconfirm: bool,
    /// The ordinary geometry and parts ticket of the round that just proved
    /// gainless; a new round is released only for two different newer real
    /// tickets proving the same changed ordinary geometry.
    failed_geometry: Option<Geometry>,
    failed_ticket: u64,
    /// A changed ordinary geometry on its first fresh ticket, awaiting a
    /// second directed independent ticket with the same geometry.
    pending_ordinary: Option<(u64, Geometry)>,
    /// Ask the Worker for one directed fresh enumeration to confirm the
    /// pending ordinary geometry change on a second ticket.
    probe_refresh: bool,
    /// Bounded number of paced confirmations requested for a failed round.
    probe_attempts: u32,
    // Emit a layout decision once per batch and again if selection changes.
    layout_logged: Option<(usize, Option<usize>, usize, bool)>,
    presented_logged: bool,
}

impl Reserve {
    fn new(shell: Box<dyn Shell>) -> Self {
        Self::with_live(shell, Arc::new(|| true))
    }

    fn with_live(shell: Box<dyn Shell>, live: Live) -> Self {
        Self {
            shell,
            live,
            recovered: false,
            recovery_failures: 0,
            unavailable: false,
            slots: Vec::new(),
            pending_cleanup: Vec::new(),
            attempt: None,
            attempts: 0,
            was_available: true,
            was_enabled: true,
            prepared: None,
            host: None,
            changed: false,
            change_host: None,
            awaiting: None,
            recheck: false,
            reconfirm: false,
            failed_geometry: None,
            failed_ticket: 0,
            pending_ordinary: None,
            probe_refresh: false,
            probe_attempts: 0,
            layout_logged: None,
            presented_logged: false,
        }
    }

    fn live(&self) -> bool {
        (self.live)()
    }

    /// Whether an exhausted gainless round may probe again: only a fresh
    /// sample newer than the failed round that differs from its ordinary
    /// geometry, confirmed on a second directed sample with a different,
    /// newer real parts ticket showing the same geometry. Reusing one cached
    /// ticket or a mixed first sample after cleanup never releases it.
    fn probe_released(&mut self, obs: &Observation) -> bool {
        let Some(failed) = self.failed_geometry.as_ref() else {
            return true;
        };
        if self.changed || self.awaiting.is_some() {
            return false;
        }
        let Some(ordinary) = obs.ordinary.as_ref() else {
            return false;
        };
        if obs.ticket <= self.failed_ticket {
            return false;
        }
        if ordinary == failed {
            self.pending_ordinary = None;
            self.probe_refresh = false;
            return false;
        }
        match self.pending_ordinary.as_ref() {
            Some((ticket, geometry)) if geometry == ordinary && obs.ticket > *ticket => {
                self.pending_ordinary = None;
                self.probe_refresh = false;
                self.failed_geometry = None;
                self.attempt = None;
                self.attempts = 0;
                self.probe_attempts = 0;
                true
            }
            Some((ticket, _)) if obs.ticket <= *ticket => false,
            _ => {
                // Require a bounded number of paced confirmations so two
                // ordinary geometries alternating between samples cannot
                // request an endless sequence of UIA searches.
                if self.probe_attempts >= MAX_ATTEMPTS {
                    self.pending_ordinary = None;
                    self.probe_refresh = false;
                    return false;
                }
                self.probe_attempts = self.probe_attempts.saturating_add(1);
                self.pending_ordinary = Some((obs.ticket, ordinary.clone()));
                self.probe_refresh = true;
                false
            }
        }
    }

    /// A new valid round (setting toggled, host replaced or lock released)
    /// gets a fresh bounded retry budget without forgetting pending cleanup.
    #[cfg(test)]
    pub(super) fn reset_round(&mut self) {
        self.reset_round_budgets(true);
    }

    /// Automatic lifecycle changes preserve each pending slot's cleanup
    /// attempt count; only the newly released healthy slots start fresh.
    fn reset_round_keeping_cleanup(&mut self) {
        self.reset_round_budgets(false);
    }

    fn reset_round_budgets(&mut self, reopen_cleanup: bool) {
        self.attempts = 0;
        self.recovery_failures = 0;
        if reopen_cleanup {
            for active in &mut self.pending_cleanup {
                active.cleanup_failures = 0;
            }
        }
        self.reconfirm = false;
        self.failed_geometry = None;
        self.failed_ticket = 0;
        self.pending_ordinary = None;
        self.probe_refresh = false;
        self.probe_attempts = 0;
        if let Some(attempt) = self.attempt.as_mut() {
            attempt.paused = false;
            attempt.paused_need = None;
        }
        if self.unavailable && self.pending_cleanup.is_empty() {
            self.unavailable = false;
        }
        if self.slots.is_empty() {
            self.attempt = None;
        }
    }

    /// Effective layout settings or reading structure changed: keep the
    /// existing slots, require a fresh covering sample before reusing them,
    /// and reset stopped/paused planning so demand can shrink or grow.
    pub(super) fn reconfigure(&mut self, now: Instant) {
        if !self.slots.is_empty() {
            // Slots added by an expansion still awaiting their covering
            // sample are not validated; only previously confirmed slots may
            // become the rollback baseline.
            let validated = self
                .slots
                .iter()
                .filter(|active| active.rect.is_some())
                .count();
            let Some(attempt) = self.attempt.as_mut() else {
                self.release_all();
                return;
            };
            attempt.stop = false;
            attempt.paused = false;
            attempt.paused_need = None;
            attempt.best_len = validated;
            attempt.last_cut = usize::MAX;
            attempt.last_need = None;
            attempt.settle_until = now + SETTLE;
            attempt.rect_deadline = None;
            attempt.failed_cut = None;
            attempt.reported = false;
        }
        self.attempts = 0;
        self.recovery_failures = 0;
        for active in &mut self.pending_cleanup {
            active.cleanup_failures = 0;
        }
        self.failed_geometry = None;
        self.failed_ticket = 0;
        self.pending_ordinary = None;
        self.probe_refresh = false;
        self.probe_attempts = 0;
        if self.unavailable && self.pending_cleanup.is_empty() {
            self.unavailable = false;
        }
        if self.slots.is_empty() {
            self.attempt = None;
            self.reconfirm = false;
        } else {
            self.mutated();
        }
    }

    /// Under the adapter gate only: ordinary non-test identities may reach
    /// the platform adapter; test instances and ungated test identities get
    /// no shell calls.
    pub(super) fn production(identifier: &str, control: HWND, live: Live) -> Self {
        match platform::adapter(identifier, control, live) {
            Some(shell) => {
                let mut reserve = Self::new(Box::new(shell));
                // Confirmed leftover records are recovered even when the
                // preference is off, the taskbar roomy or the monitor never
                // tries a slot.
                if reserve.shell.recover().is_ok() {
                    reserve.recovered = true;
                    reserve.mutated();
                } else {
                    argus_core::diagnostics::warn(
                        "taskbar reserve recovery",
                        "failed; records kept",
                    );
                }
                reserve
            }
            None => Self::new(Box::new(Disabled)),
        }
    }

    pub(super) fn active(&self) -> bool {
        !self.slots.is_empty() || !self.pending_cleanup.is_empty()
    }

    /// Own placeholders are live or still awaiting cleanup.
    pub(super) fn holds_slots(&self) -> bool {
        !self.slots.is_empty() || !self.pending_cleanup.is_empty()
    }

    #[cfg(test)]
    /// The confirmed visible own-slot rectangles last accepted for the host
    /// they were checked on, for outside readers and diagnosis only: layouts
    /// must use [`Self::prepare`], which rechecks live rectangles and bounds.
    pub(super) fn rects_for(&self, host: HostKey) -> SlotRects {
        let mut rects = Vec::new();
        if self.attempt.is_some_and(|attempt| attempt.host == host) {
            for active in &self.slots {
                if let Some(rect) = active.rect {
                    rects.push(rect);
                }
            }
        }
        rects
    }

    /// Validates the active slots before a layout or draw consumes them:
    /// same current host, fresh sample, matching live own-GUID rectangles,
    /// unique notification-icon leaves in the current UIA tray batch, and
    /// current UIA bounds around every remaining tray control. Any failure
    /// returns no slots so the same round falls back to the ordinary layout;
    /// the following observation cleans up.
    pub(super) fn prepare_layout(&mut self, obs: &Observation) -> Prepared {
        self.note(obs);
        let mut rects = Vec::new();
        let mut parts = obs.parts;
        let mut usable = Vec::new();
        let host_matches = self.attempt.is_some_and(|attempt| attempt.host == obs.host);
        let ready = if self.awaiting.is_none()
            && !self.changed
            && !self.unavailable
            && self.pending_cleanup.is_empty()
            && obs.enabled
            && obs.eligible
            && self.live()
            && !self.slots.is_empty()
            && self.shell.available()
            && host_matches
        {
            match self.check(obs, true) {
                SlotCheck::Ready {
                    live,
                    parts: checked,
                    usable,
                } => Some((live, checked, usable)),
                SlotCheck::Pending(_) => {
                    self.recheck = true;
                    None
                }
                SlotCheck::Invalid(_) => None,
            }
        } else {
            None
        };
        if let Some((live, checked, room)) = ready {
            self.recheck = false;
            self.reconfirm = false;
            for (active, rect) in self.slots.iter_mut().zip(&live) {
                if active.rect.is_none() {
                    log::info!(
                        target: "argus_taskbar",
                        "taskbar reserve: slot={} rect={}..{} width={}",
                        active.slot,
                        rect[0] - obs.bar[0],
                        rect[2] - obs.bar[0],
                        rect[2] - rect[0]
                    );
                }
                active.rect = Some(*rect);
                rects.push(*rect);
            }
            parts = checked;
            usable = room;
        }
        self.prepared = Some(rects.clone());
        Prepared {
            slots: rects,
            parts,
            usable,
        }
    }

    #[cfg(test)]
    pub(super) fn prepare(&mut self, obs: &Observation) -> SlotRects {
        self.prepare_layout(obs).slots
    }

    fn check(&self, obs: &Observation, laying_out: bool) -> SlotCheck {
        if obs.fresh_age.is_none_or(|age| age > MAX_SAMPLE_AGE) {
            return SlotCheck::Invalid("stale-parts");
        }
        if self.awaiting.is_some() {
            return SlotCheck::Invalid("awaiting-parts");
        }
        let mut live = Vec::with_capacity(self.slots.len());
        for active in &self.slots {
            let Some(rect) = self.shell.rect(active.slot) else {
                return SlotCheck::Pending("own-rect-missing");
            };
            live.push(rect);
        }
        let mut own = Vec::with_capacity(self.slots.len());
        for (active, rect) in self.slots.iter().zip(&live) {
            own.push(OwnSlot {
                guid: self.shell.guid(active.slot),
                rect: *rect,
            });
        }
        let excluded = match exclude_owned_tray_detailed(obs.parts, &obs.tray, &own) {
            Ok(remaining) => remaining,
            Err(TrayGap::Pending) => return SlotCheck::Pending("own-leaf-missing"),
            Err(TrayGap::Conflict) if !separate_details_trusted(&obs.tray) => {
                return SlotCheck::Invalid("incomplete-tray");
            }
            Err(TrayGap::Conflict) => return SlotCheck::Invalid("own-leaf-conflict"),
        };
        if obs.tray.tree.is_some() {
            live = excluded.owned;
        }
        for (active, rect) in self.slots.iter().zip(&live) {
            if !self.reconfirm && active.rect.is_some_and(|stored| stored != *rect) {
                return SlotCheck::Invalid("own-rect-moved");
            }
        }
        if obs.tray.tree.is_none() {
            // Per-item tray data is unavailable: keep the old conservative
            // rule that own placeholders and the monitor lie wholly before
            // the notification area's first button.
            let Some(tray) = obs.parts.tray else {
                return SlotCheck::Invalid("legacy-tray-missing");
            };
            if live.iter().any(|slot| slot[2] > tray[0])
                || obs.monitor.is_some_and(|monitor| monitor[2] > tray[0])
            {
                return SlotCheck::Invalid("legacy-tray-overlap");
            }
            if let Err(reason) = check_geometry(obs, &obs.parts, &[tray], &live, obs.monitor) {
                return SlotCheck::Invalid(reason);
            }
            return SlotCheck::Ready {
                usable: live.clone(),
                live,
                parts: obs.parts,
            };
        }
        let parts = excluded.parts;
        let usable = match usable_slot_block(obs, &parts, &excluded.controls, &live) {
            Ok(usable) => usable,
            Err(reason) => return SlotCheck::Invalid(reason),
        };
        // A changed demand can move the readings out of the old rectangle.
        // Check the replacement position in observe, not the previous frame.
        let monitor = if laying_out { None } else { obs.monitor };
        if let Err(reason) = check_geometry(obs, &parts, &excluded.controls, &usable, monitor) {
            return SlotCheck::Invalid(reason);
        }
        SlotCheck::Ready {
            live,
            parts,
            usable,
        }
    }

    /// Updates the host and clears an awaited change only for a covering
    /// sample from that same host.
    fn note(&mut self, obs: &Observation) {
        let host_changed = self.host.is_some_and(|host| host != obs.host);
        self.host = Some(obs.host);
        if host_changed {
            self.changed = false;
            self.change_host = None;
            self.awaiting = None;
            self.recheck = false;
            self.reset_round_keeping_cleanup();
        }
        if self
            .awaiting
            .is_some_and(|awaiting| awaiting.host == obs.host && obs.ticket >= awaiting.ticket)
        {
            self.awaiting = None;
        }
    }

    /// Placeholders changed: wait for a fresh, same-host UIA enumeration
    /// covering the refresh ticket the Worker binds next.
    fn mutated(&mut self) {
        self.changed = true;
        self.change_host = self.host;
        self.awaiting = None;
        self.recheck = false;
        self.pending_ordinary = None;
        self.probe_refresh = false;
        self.layout_logged = None;
        self.presented_logged = false;
        self.reconfirm = !self.slots.is_empty() || !self.pending_cleanup.is_empty();
    }

    pub(super) fn refresh_request(&self) -> Option<RefreshKind> {
        if self.changed {
            Some(RefreshKind::Immediate)
        } else if self.recheck || self.probe_refresh {
            Some(RefreshKind::Paced)
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(super) fn needs_refresh(&self) -> bool {
        self.refresh_request().is_some()
    }

    /// Binds the Worker's Reader::refresh ticket to the completed change or
    /// to the directed second independent sample requested for a pending
    /// ordinary geometry change.
    pub(super) fn refresh_requested(&mut self, ticket: u64) {
        if self.changed {
            let host = self.change_host.or(self.host);
            if let Some(host) = host {
                self.changed = false;
                self.change_host = None;
                self.awaiting = Some(Awaiting { host, ticket });
            }
        } else if (self.recheck || self.probe_refresh)
            && let Some(host) = self.host
        {
            self.awaiting = Some(Awaiting { host, ticket });
        }
        self.probe_refresh = false;
        self.recheck = false;
    }

    #[cfg(test)]
    pub(super) fn awaiting_enumeration(&self) -> bool {
        self.awaiting.is_some()
    }

    pub(super) fn release(&mut self) {
        self.prepared = None;
        self.release_all();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn note_layout(
        &mut self,
        offered: usize,
        room: Option<i32>,
        need: Option<i32>,
        baseline: usize,
        ordinary: usize,
        candidate: Option<usize>,
        uses_own: bool,
        selected: bool,
    ) {
        let decision = (offered, candidate, ordinary, selected);
        if self.layout_logged == Some(decision) {
            return;
        }
        self.layout_logged = Some(decision);
        log::info!(target: "argus_taskbar",
            "taskbar reserve: layout slots={offered} room={room:?} need={need:?} baseline={baseline} \
             ordinary={ordinary} candidate={candidate:?} uses_own={uses_own} selected={selected} \
             required={:?}", room.zip(need).map(|(room, need)| room.saturating_add(need)));
    }

    pub(super) fn note_presented(&mut self, size: [i32; 2], visible: bool) {
        if self.presented_logged {
            return;
        }
        self.presented_logged = true;
        log::info!(target: "argus_taskbar",
            "taskbar reserve: presented slots={} width={} height={} visible={visible}",
            self.slots.len(), size[0], size[1]);
    }

    pub(super) fn observe(&mut self, obs: Observation) {
        self.note(&obs);
        let prepared = self.prepared.take();
        let available = self.shell.available();
        if available != self.was_available {
            self.was_available = available;
            if available {
                self.reset_round_keeping_cleanup();
            }
        }
        if obs.enabled != self.was_enabled {
            self.was_enabled = obs.enabled;
            self.reset_round_keeping_cleanup();
        }
        // Closing, disabling, losing the host or cancelling the live gate
        // must release the healthy active branch immediately even when a
        // failed cleanup queue is still pending.
        let live = self.live();
        if !live || !obs.enabled || !obs.eligible || !available || !obs.preferred_tray {
            if !self.slots.is_empty() {
                log::info!(target: "argus_taskbar",
                    "taskbar reserve: release enabled={} eligible={} available={available} \
                     preferred_tray={} live={live}", obs.enabled, obs.eligible, obs.preferred_tray);
            }
            self.release_all();
            return;
        }
        if let Some(attempt) = self.attempt
            && attempt.host != obs.host
        {
            log::info!(target: "argus_taskbar", "taskbar reserve: release reason=host-changed");
            self.abort(obs.host, obs.cut, obs.now);
            return;
        }
        let had_pending = !self.pending_cleanup.is_empty();
        self.retry_cleanup();
        if had_pending {
            // Keep the validated branch's attempt while removed slots finish
            // cleanup (or stay tracked at the retry cap); the next covering
            // ticket revalidates it once cleanup completes.
            return;
        }
        if self.unavailable {
            self.release_all();
            return;
        }
        if !self.slots.is_empty() {
            let Some(mut attempt) = self.attempt else {
                self.abort(obs.host, obs.cut, obs.now);
                return;
            };
            if self.awaiting.is_some() {
                // Placeholders changed: keep the ordinary layout and wait
                // within the bounded settle window for a covering sample.
                let deadline = *attempt.rect_deadline.get_or_insert(obs.now + SETTLE);
                self.attempt = Some(attempt);
                if obs.now >= deadline {
                    self.rollback_or_abort(&obs, "parts-timeout");
                }
                return;
            }
            let had_rects = self.slots.iter().all(|active| active.rect.is_some());
            let usable = match self.check(&obs, false) {
                SlotCheck::Pending(reason) => {
                    // A placeholder or its own notification leaf has not
                    // appeared in the fresh enumeration yet: retry within
                    // the bounded deadline instead of treating it as failure.
                    let deadline = *attempt.rect_deadline.get_or_insert(obs.now + SETTLE);
                    self.attempt = Some(attempt);
                    if obs.now >= deadline {
                        self.rollback_or_abort(&obs, reason);
                    } else {
                        self.recheck = true;
                    }
                    return;
                }
                SlotCheck::Invalid(reason) => {
                    // A new batch that moved/blocked a slot is rolled back;
                    // the previously validated batch is revalidated with a
                    // new ticket. Only an unsafe kept batch clears all.
                    self.rollback_or_abort(&obs, reason);
                    return;
                }
                SlotCheck::Ready { live, usable, .. } => {
                    self.recheck = false;
                    for (active, rect) in self.slots.iter_mut().zip(&live) {
                        active.rect = Some(*rect);
                    }
                    usable
                }
            };
            let current: SlotRects = self.slots.iter().filter_map(|active| active.rect).collect();
            let layout_slots = match prepared {
                Some(slots) => slots,
                None if had_rects || obs.cut < obs.plain_cut => current.clone(),
                None => Vec::new(),
            };
            if current != layout_slots {
                // This round's cut came from a layout that did not consume
                // the same slot geometry: wait instead of judging benefit.
                let deadline = *attempt.rect_deadline.get_or_insert(obs.now + SETTLE);
                self.attempt = Some(attempt);
                if obs.now >= deadline {
                    self.rollback_or_abort(&obs, "layout-mismatch");
                }
                return;
            }
            attempt.rect_deadline = None;
            if obs.now < attempt.settle_until {
                self.attempt = Some(attempt);
                return;
            }
            let need = obs.need_width;
            if let Some(surplus) = need.filter(|need| *need < 0).and_then(i32::checked_neg)
                && self.shrink_toward(&obs, &mut attempt, &usable, surplus)
            {
                return;
            }
            let cut_improved = obs.cut < attempt.last_cut;
            if cut_improved {
                attempt.last_cut = obs.cut;
            }
            let width_improved = match (attempt.last_need, need) {
                (Some(previous), Some(now)) => now < previous,
                (None, Some(_)) => true,
                _ => false,
            };
            let progressed = cut_improved || width_improved;
            // The ordinary layout itself was drawn this frame: the own slots
            // did not supply the result, even if the ordinary layout now
            // beats a stale frozen baseline (for example after closing apps).
            if !obs.own_used {
                let can_trial = !attempt.stop
                    && progressed
                    && obs.cut > 0
                    && obs.cut >= obs.plain_cut
                    && need.is_some_and(|need| need > 0);
                if can_trial
                    && let Some(need) = need
                    && self.planned_batch(need).is_some()
                {
                    self.start_batch(&obs, &mut attempt, need);
                    return;
                }
                if self.slots.len() > attempt.best_len && attempt.best_len > 0 {
                    let keep = attempt.best_len;
                    self.rollback_new(&obs, &mut attempt, keep);
                    return;
                }
                log::info!(target: "argus_taskbar",
                    "taskbar reserve: fallback ordinary slots={} cut={} baseline={}",
                    self.slots.len(), obs.cut, obs.plain_cut);
                self.failed_geometry = obs.ordinary;
                self.failed_ticket = obs.ticket;
                self.probe_attempts = 0;
                self.pending_ordinary = None;
                self.probe_refresh = false;
                self.attempts = self.attempts.max(MAX_ATTEMPTS);
                self.abort(obs.host, obs.cut, obs.now);
                return;
            }
            // The drawn candidate used own slots; it must still beat the
            // no-slot baseline rather than just reclaim its own cost. Task
            // button compression caused by the tray placeholders is a
            // legitimate part of that measured gain.
            if obs.cut >= obs.plain_cut {
                if self.slots.len() > attempt.best_len && attempt.best_len > 0 {
                    let keep = attempt.best_len;
                    self.rollback_new(&obs, &mut attempt, keep);
                    return;
                }
                log::info!(target: "argus_taskbar",
                    "taskbar reserve: fallback slots={} cut={} baseline={}",
                    self.slots.len(), obs.cut, obs.plain_cut);
                self.failed_geometry = obs.ordinary;
                self.failed_ticket = obs.ticket;
                self.probe_attempts = 0;
                self.pending_ordinary = None;
                self.probe_refresh = false;
                self.attempts = self.attempts.max(MAX_ATTEMPTS);
                self.abort(obs.host, obs.cut, obs.now);
                return;
            }
            if cut_improved {
                attempt.best_len = self.slots.len();
            }
            if obs.cut == 0 {
                if !attempt.reported {
                    attempt.reported = true;
                    log::info!(target: "argus_taskbar",
                        "taskbar reserve: active slots={} cut=0 baseline={}",
                        self.slots.len(), obs.plain_cut);
                }
                attempt.stop = true;
                attempt.paused = false;
                attempt.paused_need = None;
                self.attempt = Some(attempt);
                return;
            }
            if attempt.stop {
                let paused_same = attempt.paused
                    && match (attempt.paused_need, need) {
                        // With a known pre-expansion demand, only a strictly
                        // larger current need resumes the paused branch. An
                        // unknown baseline (or missing current need) cannot
                        // prove a changed demand and must not retry.
                        (Some(paused), Some(current)) => current <= paused,
                        _ => true,
                    };
                if !paused_same
                    && let Some(need) = need
                    && need > 0
                    && self.planned_batch(need).is_some()
                {
                    attempt.stop = false;
                    attempt.paused = false;
                    attempt.paused_need = None;
                    attempt.best_len = self.slots.len();
                    attempt.last_cut = obs.cut;
                    attempt.last_need = None;
                    attempt.reported = false;
                    self.start_batch(&obs, &mut attempt, need);
                    return;
                }
                if !attempt.reported {
                    attempt.reported = true;
                    log::info!(target: "argus_taskbar",
                        "taskbar reserve: active slots={} cut={} baseline={}",
                        self.slots.len(), obs.cut, obs.plain_cut);
                }
                self.attempt = Some(attempt);
                return;
            }
            if !progressed {
                if self.slots.len() > attempt.best_len && attempt.best_len > 0 {
                    // The newest batch brought neither more readings nor
                    // more own-room width: keep the smaller working batch
                    // and stop adding.
                    let keep = attempt.best_len;
                    self.rollback_new(&obs, &mut attempt, keep);
                    return;
                }
                attempt.stop = true;
                attempt.paused = false;
                attempt.paused_need = None;
                if !attempt.reported {
                    attempt.reported = true;
                    log::info!(target: "argus_taskbar",
                        "taskbar reserve: active slots={} cut={} baseline={}",
                        self.slots.len(), obs.cut, obs.plain_cut);
                }
                self.attempt = Some(attempt);
                return;
            }
            if let Some(need) = need
                && need > 0
                && self.planned_batch(need).is_some()
            {
                self.start_batch(&obs, &mut attempt, need);
                return;
            }
            // The layout fits or its own room reached the natural width the
            // readings need; keep this valid working batch without more.
            attempt.stop = true;
            attempt.paused = false;
            attempt.paused_need = None;
            if !attempt.reported {
                attempt.reported = true;
                log::info!(target: "argus_taskbar",
                    "taskbar reserve: active slots={} cut={} baseline={}",
                    self.slots.len(), obs.cut, obs.plain_cut);
            }
            self.attempt = Some(attempt);
            return;
        }
        if self.slots.is_empty() {
            if !self.probe_released(&obs) {
                return;
            }
            if obs.cut == 0 {
                self.release_all();
                return;
            }
            if let Some(attempt) = self.attempt
                && attempt.failed_cut == Some(obs.cut)
                && obs.now < attempt.settle_until
            {
                return;
            }
            let base_controls: Vec<[i32; 4]> = obs.parts.tray.into_iter().collect();
            if self.attempts >= MAX_ATTEMPTS
                || !separate_details_trusted(&obs.tray)
                || check_geometry(&obs, &obs.parts, &base_controls, &[], obs.monitor).is_err()
            {
                return;
            }
            if !self.recovered {
                if self.recovery_failures >= MAX_ATTEMPTS {
                    self.release_all();
                    return;
                }
                if self.shell.recover().is_err() {
                    self.recovery_failures = self.recovery_failures.saturating_add(1);
                    self.release_all();
                    return;
                }
                self.recovered = true;
            }
            self.attempts = self.attempts.saturating_add(1);
            let attempt = Attempt {
                host: obs.host,
                last_cut: obs.cut,
                next_slot: 1,
                best_len: 0,
                last_need: None,
                settle_until: obs.now + SETTLE,
                rect_deadline: None,
                stop: false,
                paused: false,
                paused_need: None,
                failed_cut: None,
                reported: false,
            };
            log::info!(target: "argus_taskbar",
                "taskbar reserve: attempt={} cut={} baseline={}",
                self.attempts, obs.cut, obs.plain_cut);
            self.attempt = Some(attempt);
            if !self.add_slots(0, 1) {
                self.abort(obs.host, obs.cut, obs.now);
            }
        }
    }

    fn retry_cleanup(&mut self) {
        if !self
            .pending_cleanup
            .iter()
            .any(|active| active.cleanup_failures < MAX_CLEANUP_TRIES)
        {
            return;
        }
        let pending = std::mem::take(&mut self.pending_cleanup);
        self.attempt_cleanup(pending);
    }

    fn attempt_cleanup(&mut self, pending: Vec<ActiveSlot>) -> bool {
        if pending.is_empty() {
            return true;
        }
        let mut again = Vec::new();
        for mut active in pending {
            if active.cleanup_failures >= MAX_CLEANUP_TRIES {
                // This item already used its bounded retries; keep it tracked
                // without reopening or blocking other items in the queue.
                again.push(active);
                continue;
            }
            if !self.cleanup_slot(&mut active) {
                again.push(active);
            }
        }
        if again.is_empty() {
            self.unavailable = false;
            log::info!(target: "argus_taskbar", "taskbar reserve: cleaned up");
            return true;
        }
        self.unavailable = again
            .iter()
            .any(|active| active.cleanup_failures >= MAX_CLEANUP_TRIES);
        self.pending_cleanup = again;
        false
    }

    fn release_all(&mut self) {
        self.attempt = None;
        self.prepared = None;
        self.reconfirm = false;
        let mut pending = std::mem::take(&mut self.pending_cleanup);
        pending.extend(std::mem::take(&mut self.slots));
        if !pending.is_empty() {
            self.attempt_cleanup(pending);
        }
    }

    fn abort(&mut self, host: HostKey, cut: usize, now: Instant) {
        self.release_all();
        self.attempt = Some(Attempt {
            host,
            last_cut: cut,
            next_slot: 0,
            best_len: 0,
            last_need: None,
            settle_until: now + SETTLE,
            rect_deadline: None,
            stop: true,
            paused: false,
            paused_need: None,
            failed_cut: Some(cut),
            reported: false,
        });
    }

    fn cleanup_slot(&mut self, active: &mut ActiveSlot) -> bool {
        let ok = cleanup_slot(self.shell.as_mut(), active);
        self.mutated();
        if !ok {
            active.cleanup_failures = active.cleanup_failures.saturating_add(1);
        }
        ok
    }

    /// Number of additional placeholders for the remaining preferred-side
    /// width, bounded per observation; zero or none when no more can help.
    fn planned_batch(&self, need: i32) -> Option<u64> {
        if need <= 0 {
            return None;
        }
        let width = self.slots.iter().rev().find_map(|active| {
            let rect = active.rect?;
            let width = rect[2] - rect[0];
            (width > 0).then_some(i64::from(width))
        })?;
        let count = (i64::from(need) + width - 1) / width;
        Some(count.clamp(1, MAX_BATCH as i64) as u64)
    }

    fn start_batch(&mut self, obs: &Observation, attempt: &mut Attempt, need: i32) {
        let Some(count) = self.planned_batch(need) else {
            return;
        };
        let start = attempt.next_slot;
        let Some(next) = start.checked_add(count) else {
            self.abort(obs.host, obs.cut, obs.now);
            return;
        };
        attempt.next_slot = next;
        attempt.last_need = Some(need);
        attempt.reported = false;
        attempt.settle_until = obs.now + SETTLE;
        self.attempt = Some(*attempt);
        log::info!(target: "argus_taskbar",
            "taskbar reserve: batch attempt={} first={start} count={count} need={need}",
            self.attempts);
        if !self.add_slots(start, count) {
            let keep = attempt.best_len.min(self.slots.len());
            if keep > 0 {
                self.rollback_new(obs, attempt, keep);
            } else {
                self.abort(obs.host, obs.cut, obs.now);
            }
        }
    }

    /// Removes slots from the end down to `keep`; returns whether any slot
    /// was detached. Cleanup failures stay in `pending_cleanup` for bounded
    /// retry, and a covering ticket revalidates the retained slots.
    fn trim_to_count(&mut self, keep: usize) -> bool {
        if keep >= self.slots.len() {
            return false;
        }
        let excess = self.slots.split_off(keep);
        let mut failed = Vec::new();
        for mut active in excess {
            if !self.cleanup_slot(&mut active) {
                failed.push(active);
            }
        }
        self.mutated();
        self.pending_cleanup.extend(failed);
        true
    }

    /// Keeps only `keep` slots and requires a fresh covering sample for the
    /// retained batch, even when no icon was added before the failure.
    fn keep_only(&mut self, keep: usize) {
        if !self.trim_to_count(keep) {
            self.mutated();
        }
    }

    /// Roll back a failed/lost new batch to the previously validated batch;
    /// the old batch is paused until a new ticket validates it and the
    /// demand it was paused at is the known pre-expansion need.
    fn rollback_new(&mut self, obs: &Observation, attempt: &mut Attempt, keep: usize) {
        let keep = keep.min(self.slots.len());
        let pre_expansion_need = attempt.last_need;
        self.keep_only(keep);
        if keep == 0 {
            self.attempt = None;
            return;
        }
        attempt.stop = true;
        attempt.paused = true;
        attempt.paused_need = pre_expansion_need;
        attempt.best_len = keep;
        attempt.settle_until = obs.now + SETTLE;
        attempt.rect_deadline = None;
        attempt.last_need = pre_expansion_need;
        attempt.reported = false;
        self.attempt = Some(*attempt);
    }

    /// A batch failed or became invalid: drop only the new slots when a
    /// previously validated batch exists, otherwise clear the unsafe set.
    fn rollback_or_abort(&mut self, obs: &Observation, reason: &str) {
        let keep = self.attempt.map_or(0, |attempt| attempt.best_len);
        let relative = |[left, top, right, bottom]: [i32; 4]| {
            [
                left - obs.bar[0],
                top - obs.bar[1],
                right - obs.bar[0],
                bottom - obs.bar[1],
            ]
        };
        let live: Vec<_> = self
            .slots
            .iter()
            .map(|active| self.shell.rect(active.slot).map(relative))
            .collect();
        let protected: Vec<_> = obs
            .tray
            .items
            .iter()
            .map(|item| (item.kind, relative(item.rect)))
            .collect();
        log::info!(target: "argus_taskbar",
            "taskbar reserve: reject attempt={} reason={reason} keep={keep} ticket={} awaited={:?} \
             age_ms={:?} start={:?} kept={:?} buttons={:?} widgets={:?} tray={:?} tree={:?} monitor={:?} \
             live_at_reject={live:?} tray_items={protected:?}",
            self.attempts, obs.ticket, self.awaiting.map(|awaiting| awaiting.ticket),
            obs.fresh_age.map(|age| age.as_millis()), obs.parts.start.map(relative),
            obs.parts.kept.map(relative), obs.parts.buttons.map(relative),
            obs.parts.widgets.map(relative), obs.parts.tray.map(relative),
            obs.tray.tree, obs.monitor.map(relative));
        if keep > 0
            && self.slots.len() > keep
            && let Some(mut attempt) = self.attempt
        {
            self.rollback_new(obs, &mut attempt, keep);
            return;
        }
        self.abort(obs.host, obs.cut, obs.now);
    }

    /// Removes trailing slots whose room is surplus to the current full
    /// layout demand, keeping as many as still cover the target width and
    /// revalidating them through a fresh ticket.
    fn shrink_toward(
        &mut self,
        obs: &Observation,
        attempt: &mut Attempt,
        usable: &[[i32; 4]],
        surplus: i32,
    ) -> bool {
        let edges = usable
            .iter()
            .fold((i32::MAX, i32::MIN), |(left, right), rect| {
                (left.min(rect[0]), right.max(rect[2]))
            });
        let mut removed = 0i64;
        let mut keep = self.slots.len();
        for active in self.slots.iter().rev() {
            let Some(rect) = active.rect else {
                break;
            };
            // Removing a covered part of a slot does not reduce the clear room.
            let width = (i64::from(rect[2].min(edges.1)) - i64::from(rect[0].max(edges.0))).max(0);
            if removed + width > i64::from(surplus) {
                break;
            }
            removed += width;
            keep -= 1;
        }
        if keep == self.slots.len() {
            return false;
        }
        let _ = self.trim_to_count(keep);
        if keep == 0 {
            self.attempt = None;
            return true;
        }
        attempt.stop = true;
        attempt.paused = false;
        attempt.paused_need = None;
        attempt.best_len = keep;
        attempt.last_cut = usize::MAX;
        attempt.last_need = obs.need_width;
        attempt.settle_until = obs.now + SETTLE;
        attempt.rect_deadline = None;
        attempt.reported = false;
        self.attempt = Some(*attempt);
        true
    }

    fn add_slots(&mut self, start: SlotId, count: u64) -> bool {
        let first = self.slots.len();
        let mut added = 0u64;
        let mut failed = None;
        for index in 0..count {
            let Some(slot) = start.checked_add(index) else {
                failed = Some(start.saturating_add(index));
                break;
            };
            if !self.live() || self.shell.add(slot).is_err() {
                failed = Some(slot);
                break;
            }
            // Track each icon as soon as it exists. All icons in the bounded
            // batch are registered before waiting for Explorer to publish
            // their settings keys, so key publication overlaps instead of
            // delaying every next NIM_ADD.
            self.slots.push(ActiveSlot {
                slot,
                edit: None,
                rect: None,
                cleanup_failures: 0,
            });
            added += 1;
        }
        if failed.is_none() {
            let slots: Vec<SlotId> = self.slots[first..]
                .iter()
                .map(|active| active.slot)
                .collect();
            if !self.live() || self.shell.wait_keys(&slots).is_err() || !self.live() {
                failed = slots.first().copied();
            } else {
                for offset in 0..added {
                    let index = first + offset as usize;
                    let slot = self.slots[index].slot;
                    if !self.promote_slot(index, slot) {
                        failed = Some(slot);
                        break;
                    }
                }
            }
        }
        if let Some(slot) = failed {
            log::info!(target: "argus_taskbar", "taskbar reserve: slot={slot} failed");
        }
        self.mutated();
        failed.is_none()
    }

    fn promote_slot(&mut self, index: usize, slot: SlotId) -> bool {
        let before = match self.shell.promoted(slot) {
            Ok(value) => value,
            Err(()) => return false,
        };
        let Some(edit) = edit_before(before) else {
            return true;
        };
        if !self.live() || self.shell.save_recovery(slot, edit).is_err() {
            return false;
        }
        self.slots[index].edit = Some(edit);
        if !self.live() {
            return false;
        }
        self.shell
            .set_promoted(slot, Promoted::Value(edit.wrote))
            .is_ok()
            && self.shell.promoted(slot) == Ok(Promoted::Value(edit.wrote))
    }
}

pub(super) fn cleanup(identifier: &str) {
    if !platform::cleanup_allowed(identifier) {
        return;
    }
    let identifier = identifier.to_owned();
    let _ = std::thread::Builder::new()
        .name("argus-taskbar-reserve-cleanup".into())
        .spawn(move || {
            let _ = platform::cleanup(&identifier);
        });
}

impl Drop for Reserve {
    fn drop(&mut self) {
        self.release_all();
    }
}

fn cleanup_slot(shell: &mut dyn Shell, active: &ActiveSlot) -> bool {
    let mut ok = true;
    if let Some(edit) = active.edit {
        match shell.promoted(active.slot) {
            Ok(current) => {
                let restore = match undo(&edit, current) {
                    Undo::Keep => Ok(()),
                    Undo::Delete => shell.set_promoted(active.slot, Promoted::Missing),
                    Undo::Set(value) => shell.set_promoted(active.slot, Promoted::Value(value)),
                };
                let cleared = restore.is_ok() && shell.clear_recovery(active.slot).is_ok();
                if !cleared {
                    ok = false;
                }
            }
            Err(()) => ok = false,
        }
    }
    if shell.remove(active.slot).is_err() {
        ok = false;
    }
    ok
}

fn inside(rect: [i32; 4], bar: [i32; 4]) -> bool {
    rect[2] > rect[0]
        && rect[3] > rect[1]
        && rect[0] >= bar[0]
        && rect[1] >= bar[1]
        && rect[2] <= bar[2]
        && rect[3] <= bar[3]
}

fn overlaps(a: [i32; 4], b: [i32; 4]) -> bool {
    a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

/// The span of visible tray controls that remain protected.
fn remaining_tray_span(items: &[TrayItem], excluded: &[bool]) -> Option<[i32; 4]> {
    let mut span: Option<[i32; 4]> = None;
    for (index, item) in items.iter().enumerate() {
        if excluded.get(index).copied().unwrap_or(false) {
            continue;
        }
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

/// A slot whose own visible notification-icon leaf is not yet present in
/// the sample, as opposed to a confirmed conflict at its rectangle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrayGap {
    Pending,
    Conflict,
}

/// Whether a known Separate tree's per-item details are complete enough to
/// exclude own placeholders. Missing or incomplete Separate details keep the
/// ordinary layout instead of bypassing matching as unsupported data can.
fn separate_details_trusted(tray: &TrayRead) -> bool {
    tray.tree != Some(TrayTree::Separate) || !tray.items.is_empty()
}

/// Removes from the tray geometry only visible notification-icon leaves that
/// uniquely match (full rectangle, one-to-one, and a dedicated GUID marker
/// when present) one active own-GUID slot in the same taskbar's current UIA
/// batch. Missing leaves are `Pending` so the caller can retry within the
/// bounded deadline; duplicates, type/marker mismatches, moved own markers
/// or a foreign notification icon overlapping an own rectangle are `Conflict`.
/// An overlapping non-icon control remains protected in the usable room.
/// A known Separate tree whose detail read failed keeps no
/// excludable items and conflicts rather than bypassing matching. Unsupported
/// per-item trees keep the whole normal geometry (`Ok(base)`). The normal
/// `Parts` is never permanently stripped.
struct Excluded {
    parts: Parts,
    /// Rectangles of the visible tray controls that remain protected.
    controls: Vec<[i32; 4]>,
    /// UIA-confirmed rectangles of the owned slots, in live slot order.
    owned: SlotRects,
}

#[cfg(test)]
fn exclude_owned_tray(base: Parts, tray: &TrayRead, own: &[OwnSlot]) -> Result<Parts, TrayGap> {
    exclude_owned_tray_detailed(base, tray, own).map(|excluded| excluded.parts)
}

fn exclude_owned_tray_detailed(
    base: Parts,
    tray: &TrayRead,
    own: &[OwnSlot],
) -> Result<Excluded, TrayGap> {
    if own.is_empty() {
        return Ok(Excluded {
            parts: base,
            controls: Vec::new(),
            owned: Vec::new(),
        });
    }
    if !separate_details_trusted(tray) {
        return Err(TrayGap::Conflict);
    }
    if tray.tree.is_none() {
        return Ok(Excluded {
            parts: base,
            controls: Vec::new(),
            owned: Vec::new(),
        });
    }
    let mut excluded = vec![false; tray.items.len()];
    let mut owned = Vec::with_capacity(own.len());
    let mut missing = false;
    for slot in own {
        if slot.rect[2] <= slot.rect[0] || slot.rect[3] <= slot.rect[1] {
            return Err(TrayGap::Conflict);
        }
        let mut candidate = None;
        for (index, item) in tray.items.iter().enumerate() {
            if item.rect[2] <= item.rect[0] || item.rect[3] <= item.rect[1] {
                continue;
            }
            // At 125% Explorer can round the native right edge down one
            // pixel. Only use the UIA edge when it meets another owned slot
            // exactly; never extend the outside edge of the owned chain.
            let [left, top, right, bottom] = slot.rect;
            let rounded_join = item.kind == TrayKind::NotificationIcon
                && right.checked_add(1).is_some_and(|join| {
                    item.rect == [left, top, join, bottom]
                        && own.iter().any(|next| {
                            next.rect[0] == join && next.rect[1] == top && next.rect[3] == bottom
                        })
                });
            let matches_rect = item.rect == slot.rect || rounded_join;
            if let Some(guid) = slot.guid
                && item.marker == Some(guid)
                && !matches_rect
            {
                return Err(TrayGap::Conflict);
            }
            if !matches_rect {
                if item.kind == TrayKind::NotificationIcon && overlaps(item.rect, slot.rect) {
                    return Err(TrayGap::Conflict);
                }
                continue;
            }
            if item.kind != TrayKind::NotificationIcon {
                return Err(TrayGap::Conflict);
            }
            if candidate.replace(index).is_some() {
                return Err(TrayGap::Conflict);
            }
        }
        let Some(index) = candidate else {
            missing = true;
            continue;
        };
        if excluded[index] {
            return Err(TrayGap::Conflict);
        }
        let item = tray.items[index];
        if let Some(marker) = item.marker
            && slot.guid != Some(marker)
        {
            return Err(TrayGap::Conflict);
        }
        excluded[index] = true;
        owned.push(item.rect);
    }
    if missing {
        return Err(TrayGap::Pending);
    }
    let Some(tray_span) = remaining_tray_span(&tray.items, &excluded) else {
        return Err(TrayGap::Conflict);
    };
    let controls = tray
        .items
        .iter()
        .enumerate()
        .filter(|(index, item)| {
            !excluded.get(*index).copied().unwrap_or(false)
                && item.rect[2] > item.rect[0]
                && item.rect[3] > item.rect[1]
        })
        .map(|(_, item)| item.rect)
        .collect();
    Ok(Excluded {
        parts: Parts {
            tray: Some(tray_span),
            ..base
        },
        controls,
        owned,
    })
}

/// Horizontal span of a sorted, contiguous own-slot chain.
fn own_slot_span(slots: &[[i32; 4]]) -> Option<[i32; 4]> {
    let first = *slots.first()?;
    let last = *slots.last()?;
    Some([
        first[0],
        slots.iter().map(|rect| rect[1]).min()?,
        last[2],
        slots.iter().map(|rect| rect[3]).max()?,
    ])
}

/// Explorer reports neighbouring controls and the task-button group over the
/// edges of a live slot chain during reflow. Keep those pixels protected even
/// when every slot has an independent live rectangle and matching UIA leaf.
fn usable_slot_block(
    obs: &Observation,
    parts: &Parts,
    controls: &[[i32; 4]],
    live: &[[i32; 4]],
) -> Result<SlotRects, &'static str> {
    let mut ordered = live.to_vec();
    ordered.sort_by_key(|rect| rect[0]);
    if ordered
        .iter()
        .any(|rect| !inside(*rect, obs.bar) || !inside(*rect, obs.display))
    {
        return Err("outside-own-slot");
    }
    // Let the original checks handle gaps and overlaps; clipping may not
    // turn such a chain into a single drawable rectangle.
    if ordered.windows(2).any(|pair| pair[1][0] != pair[0][2]) {
        return Ok(ordered);
    }
    let span = own_slot_span(&ordered).ok_or("own-rect-missing")?;
    let mut clear = span;
    for control in [parts.start, parts.kept, parts.buttons, parts.widgets]
        .into_iter()
        .flatten()
        .chain(controls.iter().copied())
    {
        // The reading window spans the taskbar's height even when a slot's
        // own rectangle is shorter. Keep the control's whole x range free.
        if span[0] >= control[2] || control[0] >= span[2] {
            continue;
        }
        if control[0] <= span[0] {
            clear[0] = clear[0].max(control[2]);
        } else if control[2] >= span[2] {
            clear[2] = clear[2].min(control[0]);
        } else {
            return Err("protected-control-splits-own-slots");
        }
    }
    if clear[2] <= clear[0] {
        return Err("no-clear-own-slots");
    }
    if clear == span {
        Ok(ordered)
    } else {
        Ok(vec![clear])
    }
}

/// Fresh visible taskbar, tray and task-button bounds on the primary display
/// must contain every confirmed own placeholder, and neither the monitor nor
/// a placeholder may cover system controls or each other; the monitor may
/// cover only confirmed own placeholders. Own placeholders may sit either
/// left of the notification area or in a gap between protected controls (for
/// example after the show-hidden-icons button); protected controls are
/// checked individually rather than through their bounding span.
fn check_geometry(
    obs: &Observation,
    parts: &Parts,
    controls: &[[i32; 4]],
    slots: &[[i32; 4]],
    monitor: Option<[i32; 4]>,
) -> Result<(), &'static str> {
    if !obs.eligible
        || obs.bar[2] - obs.bar[0] <= obs.bar[3] - obs.bar[1]
        || !inside(obs.bar, obs.display)
    {
        return Err("ineligible-bar");
    }
    if obs.fresh_age.is_none_or(|age| age > MAX_SAMPLE_AGE) {
        return Err("stale-parts");
    }
    let Some(start) = parts
        .start
        .filter(|rect| inside(*rect, obs.bar) && inside(*rect, obs.display))
    else {
        return Err("invalid-start");
    };
    let Some(buttons) = parts.buttons.filter(|rect| inside(*rect, obs.bar)) else {
        return Err("invalid-buttons");
    };
    let Some(tray) = parts.tray.filter(|rect| inside(*rect, obs.bar)) else {
        return Err("invalid-tray");
    };
    if let Some(widgets) = parts.widgets
        && (!inside(widgets, obs.bar) || !inside(widgets, obs.display))
    {
        return Err("invalid-widgets");
    }
    if let Some(kept) = parts.kept
        && (!inside(kept, obs.bar) || !inside(kept, obs.display))
    {
        return Err("invalid-kept");
    }
    if !inside(buttons, obs.display) || !inside(tray, obs.display) {
        return Err("outside-display");
    }
    if controls
        .iter()
        .any(|rect| !inside(*rect, obs.bar) || !inside(*rect, obs.display))
    {
        return Err("invalid-tray-control");
    }
    let system = [Some(start), parts.kept, parts.widgets, Some(buttons)];
    let mut ordered: Vec<[i32; 4]> = slots.to_vec();
    ordered.sort_by_key(|rect| rect[0]);
    for (index, &slot) in ordered.iter().enumerate() {
        if !inside(slot, obs.bar) || !inside(slot, obs.display) {
            return Err("outside-own-slot");
        }
        if ordered[..index].iter().any(|other| overlaps(slot, *other)) {
            return Err("own-slots-overlap");
        }
        if system
            .into_iter()
            .flatten()
            .any(|rect| overlaps(slot, rect))
        {
            return Err("own-slot-overlaps-taskbar");
        }
        if controls.iter().any(|rect| overlaps(slot, *rect)) {
            return Err("own-slot-overlaps-tray");
        }
    }
    if ordered.windows(2).any(|pair| pair[1][0] > pair[0][2] + 1) {
        return Err("own-slots-disconnected");
    }
    if let Some(monitor) = monitor {
        if !inside(monitor, obs.bar) || !inside(monitor, obs.display) {
            return Err("outside-monitor");
        }
        if controls.iter().any(|rect| overlaps(monitor, *rect))
            || system
                .into_iter()
                .flatten()
                .any(|rect| overlaps(monitor, rect))
        {
            return Err("monitor-overlaps-control");
        }
        // Inside the notification area the monitor may cover only a
        // contiguous run of own placeholders, never icons between or beside
        // them. Outside it, the ordinary taskbar geometry already bounds the
        // monitor's room.
        if overlaps(monitor, tray) {
            let Some(span) = own_slot_span(&ordered) else {
                return Err("monitor-overlaps-tray");
            };
            if monitor[0] < span[0] || monitor[2] > span[2] {
                return Err("monitor-outside-own-slots");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::parts::TrayTree;
    use super::*;
    use std::collections::BTreeMap;

    fn geometry_ok(
        obs: &Observation,
        parts: &Parts,
        controls: &[[i32; 4]],
        slots: &[[i32; 4]],
    ) -> bool {
        check_geometry(obs, parts, controls, slots, obs.monitor).is_ok()
    }

    fn now() -> Instant {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *EPOCH.get_or_init(Instant::now)
    }

    fn fake_of(reserve: &Reserve) -> &Fake {
        reserve.shell.as_any().downcast_ref::<Fake>().unwrap()
    }

    fn fake_mut_of(reserve: &mut Reserve) -> &mut Fake {
        reserve.shell.as_any_mut().downcast_mut::<Fake>().unwrap()
    }

    /// One refresh: validate and use the offered slots in this layout, then
    /// observe its cut and ordinary baseline.
    fn step(reserve: &mut Reserve, obs: Observation) -> SlotRects {
        let layout_slots = reserve.prepare(&obs);
        reserve.observe(obs);
        pump(reserve);
        layout_slots
    }

    fn active_reserve() -> Reserve {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let start = observation(true, true, 2);
        step(&mut reserve, start);
        let probe = Observation {
            now: now() + Duration::from_millis(100),
            ..observation(true, true, 2)
        };
        let offered = reserve.prepare(&probe);
        assert_eq!(offered[0], Fake::slot_rect(0));
        reserve.observe(probe);
        pump(&mut reserve);
        assert!(reserve.active());
        reserve
    }

    fn parts() -> Parts {
        Parts {
            buttons: Some([100, 0, 500, 48]),
            kept: None,
            start: Some([60, 0, 100, 48]),
            widgets: None,
            tray: Some([1100, 0, 1200, 48]),
        }
    }

    fn observation(enabled: bool, eligible: bool, cut: usize) -> Observation {
        Observation {
            enabled,
            eligible,
            host: HostKey {
                hwnd: 1,
                scale_bits: 1.0f32.to_bits(),
                bar: [0, 0, 1200, 48],
            },
            fresh_age: Some(Duration::from_millis(200)),
            bar: [0, 0, 1200, 48],
            parts: parts(),
            own_used: false,
            cut,
            plain_cut: cut,
            preferred_tray: true,
            need_width: Some(0),
            ordinary: None,
            monitor: Some([750, 0, 990, 48]),
            display: [0, 0, 1920, 1080],
            now: now(),
            tray: TrayRead::default(),
            ticket: next_ticket(),
        }
    }

    /// The production preferred-side reserve calculation on actual geometry:
    /// baseline cut with no slots, candidate preferred-side best cut, and
    /// whether the candidate is a strictly better room actually formed or
    /// extended by own slots.
    fn evaluate_plain(
        baseline: &Geometry,
        candidate: Option<&Geometry>,
        fit: &mut impl FnMut(i32) -> Option<super::super::Layout>,
    ) -> (usize, usize, bool) {
        let place = crate::settings::TaskbarPlace::Tray;
        let offsets = super::super::TaskbarOffsets::default();
        let pixels = |_: u16| 0;
        let along = |layout: &super::super::Layout| layout.width;
        let baseline_cut = super::super::place_in_side(
            baseline,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            fit,
        )
        .map_or(2, |(placed, _)| placed.layout.cut.len());
        let Some(geometry) = candidate else {
            return (baseline_cut, baseline_cut, false);
        };
        let found = super::super::place_in_side(
            geometry,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            fit,
        );
        let cut = found
            .as_ref()
            .map_or(2, |(placed, _)| placed.layout.cut.len());
        let uses_own = found
            .as_ref()
            .is_some_and(|(_, room)| super::super::own_room_active(geometry, place, room));
        let mut ordinary = geometry.clone();
        ordinary.own_slots = Vec::new();
        let current_ordinary_cut = super::super::place_in_side(
            &ordinary,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            fit,
        )
        .map_or(2, |(placed, _)| placed.layout.cut.len());
        let own_used = super::super::reserve_candidate_better(
            true,
            Some(cut),
            uses_own,
            baseline_cut,
            current_ordinary_cut,
        );
        let observed_cut = if own_used {
            cut
        } else {
            cut.min(current_ordinary_cut)
        };
        (observed_cut, baseline_cut, own_used)
    }

    /// A short test layout: no reading below `min`, one cut below `full`,
    /// and both readings at `full` or wider.
    fn test_fit(min: i32, full: i32) -> impl FnMut(i32) -> Option<super::super::Layout> {
        move |length| {
            if length < min {
                return None;
            }
            let cut = if length < full { 1 } else { 0 };
            Some(super::super::Layout {
                width: length,
                height: 1,
                cut: vec!["reading".into(); cut],
                ..Default::default()
            })
        }
    }

    /// Each test observation by default simulates a newly covering sample;
    /// tests of stale or repeated tickets override the field explicitly.
    fn next_ticket() -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Simulates the Worker binding a Reader::refresh request to a change.
    fn pump(reserve: &mut Reserve) {
        if reserve.needs_refresh() {
            let ticket = next_ticket();
            reserve.refresh_requested(ticket);
        }
    }

    struct FixedFonts;

    impl argus_view_logic::taskbar_layout::Fonts for FixedFonts {
        fn width(&self, text: &str, size: i32, _value: bool) -> i32 {
            text.chars().count() as i32 * ((size as f32 * 0.55).round() as i32).max(6)
        }
        fn cap(&self, size: i32) -> f32 {
            size as f32 * 0.72
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fixed_layout(
        groups: &[super::super::Group],
        width: i32,
        height: i32,
        scale: f32,
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        now: Instant,
        length: i32,
    ) -> Option<super::super::Layout> {
        let mut reserve = super::super::WidthReserve::default();
        super::super::fit_layout(
            groups,
            width,
            height,
            false,
            scale,
            look,
            &FixedFonts,
            format,
            now,
            &mut reserve,
            length,
        )
    }

    /// Runs the Worker's actual layout equations for current readings,
    /// offsets and confirmed own slots: ordinary baseline, preferred-side
    /// candidate, current ordinary comparison, benefit decision and signed
    /// remaining width. Only Shell/UIA plumbing is faked.
    #[allow(clippy::too_many_arguments)]
    fn worker_layout_observation(
        groups: &[super::super::Group],
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        offsets: crate::settings::TaskbarOffsets,
        scale: f32,
        layout_width: i32,
        layout_height: i32,
        slots: &[[i32; 4]],
        now: Instant,
        ticket: u64,
        baseline_geometry: &Geometry,
        geometry_base: &Geometry,
    ) -> Observation {
        use crate::settings::TaskbarPlace;

        let place = TaskbarPlace::Tray;
        let pixels = |offset: u16| (f32::from(offset) * scale).round() as i32;
        let along = |layout: &super::super::Layout| layout.width;
        let all_cut = groups
            .iter()
            .filter_map(|group| group.cells.first())
            .count();
        let normal = geometry_base.clone();
        let candidate_geometry = if slots.is_empty() {
            normal.clone()
        } else {
            Geometry {
                own_slots: slots.to_vec(),
                ..normal.clone()
            }
        };
        let mut fit = |length| {
            fixed_layout(
                groups,
                layout_width,
                layout_height,
                scale,
                look,
                format,
                now,
                length,
            )
        };
        let plain_found = super::super::place_in_rooms(
            &normal,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        );
        let mut fit = |length| {
            fixed_layout(
                groups,
                layout_width,
                layout_height,
                scale,
                look,
                format,
                now,
                length,
            )
        };
        let candidate = if slots.is_empty() {
            None
        } else {
            super::super::place_in_side(
                &candidate_geometry,
                place,
                offsets,
                &mut super::super::ClassicSpace::default(),
                &pixels,
                &along,
                &mut fit,
            )
        };
        let mut fit = |length| {
            fixed_layout(
                groups,
                layout_width,
                layout_height,
                scale,
                look,
                format,
                now,
                length,
            )
        };
        let baseline_cut = super::super::place_in_side(
            baseline_geometry,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .map_or(all_cut, |(placed, _)| placed.layout.cut.len());
        let mut fit = |length| {
            fixed_layout(
                groups,
                layout_width,
                layout_height,
                scale,
                look,
                format,
                now,
                length,
            )
        };
        let current_ordinary_cut = super::super::place_in_side(
            &normal,
            place,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .map_or(all_cut, |(placed, _)| placed.layout.cut.len());
        let candidate_cut = candidate
            .as_ref()
            .map(|(placed, _)| placed.layout.cut.len());
        let uses_own = candidate.as_ref().is_some_and(|(_, room)| {
            super::super::own_room_active(&candidate_geometry, place, room)
        });
        let use_candidate = super::super::reserve_candidate_better(
            !slots.is_empty(),
            candidate_cut,
            uses_own,
            baseline_cut,
            current_ordinary_cut,
        );
        let reserve_cut = if slots.is_empty() {
            baseline_cut
        } else if use_candidate {
            candidate_cut.unwrap_or(all_cut)
        } else {
            candidate_cut.unwrap_or(all_cut).min(current_ordinary_cut)
        };
        let need_width =
            super::super::own_room_width(&candidate_geometry, place).and_then(|own_width| {
                super::super::reserve_need_width(
                    groups,
                    layout_height,
                    scale,
                    look,
                    &FixedFonts,
                    format,
                    now,
                    &super::super::WidthReserve::default(),
                    own_width,
                    place,
                    offsets,
                )
            });
        let _ = plain_found;
        let mut obs = observation(true, true, reserve_cut);
        obs.bar = [0, 0, 2400, 48];
        obs.host.bar = obs.bar;
        obs.display = [0, 0, 2560, 1440];
        obs.parts = geometry_base.parts.unwrap_or_default();
        obs.monitor = Some([750, 0, 990, 48]);
        obs.now = now;
        obs.ticket = ticket;
        obs.own_used = use_candidate;
        obs.plain_cut = baseline_cut;
        obs.need_width = need_width;
        obs.ordinary = Some(baseline_geometry.clone());
        obs
    }

    fn worker_prep_obs(geometry_base: &Geometry, now: Instant, ticket: u64) -> Observation {
        let mut prep = observation(true, true, 0);
        prep.bar = [0, 0, 2400, 48];
        prep.host.bar = prep.bar;
        prep.display = [0, 0, 2560, 1440];
        prep.parts = geometry_base.parts.unwrap_or_default();
        prep.monitor = Some([750, 0, 990, 48]);
        prep.now = now;
        prep.ticket = ticket;
        prep
    }

    fn map_future_fake_slots(reserve: &mut Reserve) {
        let active = reserve.slots.len();
        let next = reserve
            .attempt
            .as_ref()
            .map_or(1, |attempt| attempt.next_slot);
        if active == 0 {
            return;
        }
        let fake = fake_mut_of(reserve);
        for offset in 0..=(MAX_BATCH as usize + 2) {
            let id = next.saturating_add(offset as SlotId);
            let index = active + offset;
            let left = 1050 + (index as i32) * 50;
            fake.slot_rects.insert(id, [left, 0, left + 50, 48]);
        }
    }

    /// One full Worker frame with real layout equations: prepare offers only
    /// confirmed slots, the layout computes real metrics, and the controller
    /// observes the result. `modify` applies the same shell state change to
    /// both the pre-layout and observation samples.
    #[allow(clippy::too_many_arguments)]
    fn worker_frame_modified(
        reserve: &mut Reserve,
        baseline_geometry: &Geometry,
        geometry_base: &Geometry,
        groups: &[super::super::Group],
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        offsets: crate::settings::TaskbarOffsets,
        now: Instant,
        ticket: u64,
        modify: impl Fn(&mut Observation),
    ) -> (SlotRects, Option<i32>, usize, bool) {
        map_future_fake_slots(reserve);
        let mut prep = worker_prep_obs(geometry_base, now, ticket);
        modify(&mut prep);
        let prepared = reserve.prepare_layout(&prep);
        let slots = prepared.slots;
        let mut obs = worker_layout_observation(
            groups,
            look,
            format,
            offsets,
            1.,
            2400,
            48,
            &slots,
            now,
            ticket,
            baseline_geometry,
            geometry_base,
        );
        modify(&mut obs);
        let stats = (obs.need_width, obs.cut, obs.own_used);
        reserve.observe(obs);
        (slots, stats.0, stats.1, stats.2)
    }

    /// One full Worker frame with real layout equations: prepare offers only
    /// confirmed slots, the layout computes real metrics, and the controller
    /// observes the result.
    #[allow(clippy::too_many_arguments)]
    fn worker_frame(
        reserve: &mut Reserve,
        baseline_geometry: &Geometry,
        geometry_base: &Geometry,
        groups: &[super::super::Group],
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        offsets: crate::settings::TaskbarOffsets,
        now: Instant,
        ticket: u64,
    ) -> (SlotRects, Option<i32>, usize, bool) {
        worker_frame_modified(
            reserve,
            baseline_geometry,
            geometry_base,
            groups,
            look,
            format,
            offsets,
            now,
            ticket,
            |_| {},
        )
    }

    /// Reaches the real Worker state with one validated slot and one
    /// unconfirmed expansion batch awaiting its covering ticket. Returns the
    /// known pre-expansion need and leaves `ticket` bound to the covering
    /// refresh request.
    #[allow(clippy::too_many_arguments)]
    fn start_worker_expansion(
        reserve: &mut Reserve,
        baseline_geometry: &Geometry,
        geometry_base: &Geometry,
        groups: &[super::super::Group],
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        offsets: crate::settings::TaskbarOffsets,
        now: &mut Instant,
        ticket: &mut u64,
    ) -> i32 {
        let (slots, need, _, _) = worker_frame(
            reserve,
            baseline_geometry,
            geometry_base,
            groups,
            look,
            format,
            offsets,
            *now,
            *ticket,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        *ticket = next_ticket();
        reserve.refresh_requested(*ticket);
        *now += SETTLE;
        let (slots, need, _, own_used) = worker_frame(
            reserve,
            baseline_geometry,
            geometry_base,
            groups,
            look,
            format,
            offsets,
            *now,
            *ticket,
        );
        assert_eq!(slots.len(), 1);
        assert!(own_used);
        let pre_need = need.expect("measured need from the validated slot");
        assert!(pre_need > 0);
        assert_eq!(reserve.slots.len(), 9);
        assert!(
            reserve
                .attempt
                .is_some_and(|attempt| attempt.best_len == 1
                    && attempt.last_need == Some(pre_need))
        );
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        *ticket = next_ticket();
        reserve.refresh_requested(*ticket);
        *now += SETTLE;
        pre_need
    }

    fn add_calls(reserve: &Reserve) -> usize {
        fake_of(reserve)
            .calls
            .iter()
            .filter(|call| call.starts_with("add:"))
            .count()
    }

    /// One frame of the Worker loop using real layout equations: prepare
    /// offers only confirmed slots, layout computes metrics, controller
    /// observes, and an immediate/paced refresh advances the sample ticket.
    #[allow(clippy::too_many_arguments)]
    fn drive_worker_layout(
        reserve: &mut Reserve,
        baseline_geometry: &Geometry,
        geometry_base: &Geometry,
        groups: &[super::super::Group],
        look: super::super::Look,
        format: crate::settings::ValueFormat,
        offsets: crate::settings::TaskbarOffsets,
        now: &mut Instant,
        ticket: &mut u64,
    ) -> (usize, Option<i32>, usize, bool) {
        let mut frames = 0usize;
        let mut last = (None, 0, false);
        for _ in 0..32 {
            frames += 1;
            let (_, need, cut, own_used) = worker_frame(
                reserve,
                baseline_geometry,
                geometry_base,
                groups,
                look,
                format,
                offsets,
                *now,
                *ticket,
            );
            last = (need, cut, own_used);
            if reserve.refresh_request().is_some() {
                let next = next_ticket();
                reserve.refresh_requested(next);
                *ticket = next;
                *now += SETTLE;
                continue;
            }
            if reserve.active() && reserve.attempt.is_some_and(|attempt| !attempt.stop) {
                *now += SETTLE;
                continue;
            }
            break;
        }
        (frames, last.0, last.1, last.2)
    }

    #[derive(Default)]
    struct Fake {
        available: bool,
        recovered: bool,
        icons: BTreeMap<SlotId, [i32; 4]>,
        slot_rects: BTreeMap<SlotId, [i32; 4]>,
        promoted: BTreeMap<SlotId, Promoted>,
        records: BTreeMap<SlotId, Edit>,
        calls: Vec<String>,
        fail_add: Option<SlotId>,
        fail_wait_key: bool,
        fail_save: bool,
        fail_remove_once: Option<SlotId>,
        fail_remove_times: BTreeMap<SlotId, u32>,
        fail_promote: Option<SlotId>,
        fail_write_after: Option<SlotId>,
        fail_restore: bool,
        recover_error: bool,
        gate: Option<Arc<std::sync::atomic::AtomicBool>>,
        flip_on_add: bool,
        flip_on_wait: bool,
        epoch: Option<(
            Arc<std::sync::atomic::AtomicU64>,
            Arc<std::sync::atomic::AtomicU64>,
        )>,
        bump_epoch_on_add: bool,
        bump_epoch_on_wait: bool,
        host_lost: bool,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                available: true,
                ..Self::default()
            }
        }
        fn slot_rect(slot: SlotId) -> [i32; 4] {
            let left = 1050 - (slot as i32) * 50;
            [left, 0, left + 50, 48]
        }
    }

    /// Deterministic dedicated GUIDs for slots in tests.
    fn slot_guid_for(slot: SlotId) -> GUID {
        GUID::from_u128(0x1111_2222_3333_4444_5555_6666_7777_0000 + u128::from(slot))
    }

    impl Shell for Fake {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
        fn available(&self) -> bool {
            self.available && !self.host_lost
        }
        fn recover(&mut self) -> Result<(), ()> {
            self.calls.push("recover".into());
            if self.recover_error {
                return Err(());
            }
            self.recovered = true;
            Ok(())
        }
        fn add(&mut self, slot: SlotId) -> Result<(), ()> {
            self.calls.push(format!("add:{slot}"));
            if self.fail_add == Some(slot) {
                return Err(());
            }
            let rect = self
                .slot_rects
                .get(&slot)
                .copied()
                .unwrap_or_else(|| Self::slot_rect(slot));
            self.icons.insert(slot, rect);
            if self.flip_on_add
                && let Some(gate) = &self.gate
            {
                gate.store(false, std::sync::atomic::Ordering::Release);
            }
            if self.bump_epoch_on_add
                && let Some((current, _)) = &self.epoch
            {
                current.store(3, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        }
        fn wait_keys(&mut self, slots: &[SlotId]) -> Result<(), ()> {
            self.calls.push(format!("wait_keys:{slots:?}"));
            if self.fail_wait_key {
                return Err(());
            }
            if self.flip_on_wait
                && let Some(gate) = &self.gate
            {
                gate.store(false, std::sync::atomic::Ordering::Release);
            }
            if self.bump_epoch_on_wait
                && let Some((current, _)) = &self.epoch
            {
                current.store(3, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        }
        fn remove(&mut self, slot: SlotId) -> Result<(), ()> {
            self.calls.push(format!("remove:{slot}"));
            if self.host_lost {
                self.icons.remove(&slot);
                return Ok(());
            }
            if self.fail_remove_once == Some(slot) {
                self.fail_remove_once = None;
                return Err(());
            }
            if let Some(left) = self.fail_remove_times.get_mut(&slot)
                && *left > 0
            {
                *left -= 1;
                return Err(());
            }
            self.icons.remove(&slot);
            Ok(())
        }
        fn rect(&self, slot: SlotId) -> Option<[i32; 4]> {
            self.icons.get(&slot).copied()
        }
        fn guid(&self, slot: SlotId) -> Option<GUID> {
            Some(slot_guid_for(slot))
        }
        fn promoted(&mut self, slot: SlotId) -> Result<Promoted, ()> {
            self.calls.push(format!("read:{slot}"));
            Ok(self
                .promoted
                .get(&slot)
                .copied()
                .unwrap_or(Promoted::Missing))
        }
        fn save_recovery(&mut self, slot: SlotId, edit: Edit) -> Result<(), ()> {
            self.calls.push(format!("save:{slot}"));
            if self.fail_save {
                return Err(());
            }
            self.records.insert(slot, edit);
            Ok(())
        }
        fn set_promoted(&mut self, slot: SlotId, value: Promoted) -> Result<(), ()> {
            self.calls.push(format!("write:{slot}"));
            if self.fail_promote == Some(slot) || (self.fail_restore && value != Promoted::Value(1))
            {
                return Err(());
            }
            match value {
                Promoted::Missing => {
                    self.promoted.remove(&slot);
                }
                Promoted::Value(value) => {
                    self.promoted.insert(slot, Promoted::Value(value));
                }
            }
            if self.fail_write_after == Some(slot) {
                self.fail_write_after = None;
                return Err(());
            }
            Ok(())
        }
        fn clear_recovery(&mut self, slot: SlotId) -> Result<(), ()> {
            self.calls.push(format!("clear:{slot}"));
            self.records.remove(&slot);
            Ok(())
        }
    }

    #[test]
    fn dedicated_guids_are_distinct_and_cover_large_slot_ids() {
        let path = Path::new(r"C:\Program Files\Argus\argus.exe");
        let normal = super::super::super::tray_identity::guid("dev.argus.taskmanager", path);
        let one = slot_guid("dev.argus.taskmanager", path, 0);
        let two = slot_guid("dev.argus.taskmanager", path, 1);
        let large = slot_guid("dev.argus.taskmanager", path, 1_000);
        assert_ne!(one, normal);
        assert_ne!(one, two);
        assert_ne!(two, large);
        assert_eq!(
            one,
            slot_guid(
                "dev.argus.taskmanager",
                Path::new("C:/Program Files/Argus/ARGUS.EXE"),
                0
            )
        );
        assert_ne!(one, slot_guid("dev.argus.taskmanager.other", path, 0));
        assert_ne!(
            one,
            slot_guid("dev.argus.taskmanager", Path::new(r"D:\Argus\argus.exe"), 0)
        );
        assert_ne!(
            slot_guid("dev.argus.taskmanager", path, 2),
            slot_guid("dev.argus.taskmanager", path, 255 + 1)
        );
    }

    #[test]
    fn restoration_only_touches_values_written_by_us() {
        let wrote = edit_before(Promoted::Missing).unwrap();
        assert_eq!(undo(&wrote, Promoted::Value(1)), Undo::Delete);
        assert_eq!(undo(&wrote, Promoted::Value(0)), Undo::Keep);
        assert_eq!(undo(&wrote, Promoted::Missing), Undo::Keep);
        let changed = edit_before(Promoted::Value(0)).unwrap();
        assert_eq!(undo(&changed, Promoted::Value(1)), Undo::Set(0));
        assert_eq!(undo(&changed, Promoted::Value(2)), Undo::Keep);
        assert!(edit_before(Promoted::Value(1)).is_none());
    }

    #[test]
    fn disabled_ineligible_and_no_loss_paths_never_touch_the_shell() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(false, true, 2));
        step(&mut reserve, observation(true, false, 2));
        step(&mut reserve, observation(true, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn no_benefit_adds_the_needed_contiguous_slots_then_cleans_every_slot_and_falls_back() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        let fake = fake_of(&reserve);
        assert_eq!(fake.icons.len(), 1);
        assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(1)));
        assert!(fake.records.contains_key(&0));
        // A first 50px slot leaves 100px of the layout's needed width: the
        // controller plans the two further placeholders as one bounded batch.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                need_width: Some(100),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 3);
        assert_eq!(fake_of(&reserve).icons.len(), 3);
        assert_eq!(
            fake_of(&reserve).promoted.get(&2),
            Some(&Promoted::Value(1))
        );
        // The needed width is reached without any gain: clean up the whole
        // batch and fall back to the ordinary layout.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                need_width: Some(0),
                ..observation(true, true, 2)
            },
        );
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(!fake.promoted.contains_key(&0));
        assert!(fake.records.is_empty());
        let calls = fake.calls.len();
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(fake_of(&reserve).calls.len(), calls);
    }

    #[test]
    fn production_reaches_third_slot_from_unreserved_and_disabling_restores() {
        use super::super::parts::{Parts, TrayItem};
        use super::super::{Geometry, rooms};
        use crate::settings::TaskbarPlace as Place;

        let bar = [0, 0, 1400, 48];
        let plain = Geometry {
            bar,
            tray: Some([308, 0, 1400, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([0, 0, 20, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([20, 0, 200, 48]),
                kept: None,
                start: Some([0, 0, 20, 48]),
                widgets: None,
                tray: Some([307, 0, 337, 48]),
            }),
            own_slots: Vec::new(),
        };
        assert!(rooms(&plain, Place::Tray)[0].end - rooms(&plain, Place::Tray)[0].start < 110);
        let planned = [[297, 0, 337, 48], [257, 0, 297, 48], [217, 0, 257, 48]];
        let geometry_at = |count: SlotId| {
            let shift = 40 * (count as i32);
            let chevron = 307 - shift;
            let mut geometry = plain.clone();
            geometry.tray = Some([308 - shift, 0, 1400, 48]);
            geometry.parts = Some(Parts {
                tray: Some([chevron, 0, 377, 48]),
                ..plain.parts.unwrap()
            });
            for (slot, rect) in planned.iter().enumerate() {
                if slot < count as usize {
                    geometry.own_slots.push(*rect);
                }
            }
            geometry
        };
        let observation_at = |count: SlotId, now, ticket| {
            let geometry = geometry_at(count);
            let mut fit = test_fit(40, 110);
            let (cut, plain_cut, own_used) =
                evaluate_plain(&plain, (count > 0).then_some(&geometry), &mut fit);
            let shift = 40 * (count as i32);
            let chevron = 307 - shift;
            let mut items = vec![owned_item(
                [chevron, 0, chevron + 30, 48],
                TrayKind::Other,
                None,
            )];
            for slot in 0..count {
                items.push(owned_item(
                    planned[slot as usize],
                    TrayKind::NotificationIcon,
                    Some(slot_guid_for(slot)),
                ));
            }
            items.push(owned_item(
                [337, 0, 377, 48],
                TrayKind::NotificationIcon,
                None,
            ));
            Observation {
                enabled: true,
                eligible: true,
                host: HostKey {
                    hwnd: 1,
                    scale_bits: 1.0f32.to_bits(),
                    bar,
                },
                fresh_age: Some(Duration::from_millis(200)),
                bar,
                parts: geometry.parts.unwrap(),
                own_used,
                cut,
                plain_cut,
                preferred_tray: true,
                need_width: Some((110 - 40 * (count as i32)).max(0)),
                ordinary: Some(plain.clone()),
                monitor: None,
                display: [0, 0, 1920, 1080],
                now,
                tray: TrayRead {
                    tree: Some(TrayTree::Separate),
                    items: items.into_iter().collect::<Vec<TrayItem>>(),
                },
                ticket,
            }
        };
        let mut fake = Fake::ok();
        for (slot, rect) in planned.iter().enumerate() {
            fake.slot_rects.insert(slot as SlotId, *rect);
        }
        let mut reserve = Reserve::new(Box::new(fake));
        let base = now();
        let obs0 = observation_at(0, base, next_ticket());
        let _ = reserve.prepare_layout(&obs0);
        reserve.observe(obs0);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(reserve.slots[0].rect, None);
        let first = next_ticket();
        reserve.refresh_requested(first);
        let obs1 = observation_at(1, base + SETTLE, first);
        let prepared = reserve.prepare_layout(&obs1);
        assert_eq!(prepared.slots[0], planned[0]);
        reserve.observe(obs1);
        // The first 40px slot leaves 70px of layout need; the controller
        // plans the two remaining slots as one batch, reaching the third
        // slot without a fixed slot cap and with one settle wait.
        assert_eq!(reserve.slots.len(), 3, "production enters the third slot");
        assert_eq!(reserve.slots[0].rect, Some(planned[0]));
        assert_eq!(reserve.slots[1].rect, None);
        let second = next_ticket();
        reserve.refresh_requested(second);
        let obs3 = observation_at(3, base + SETTLE * 2, second);
        let prepared = reserve.prepare_layout(&obs3);
        assert_eq!(prepared.slots[0], planned[0]);
        assert_eq!(prepared.slots[1], planned[1]);
        assert_eq!(prepared.slots[2], planned[2]);
        reserve.observe(obs3);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 3);
        assert_eq!(fake_of(&reserve).icons.len(), 3);
        assert_eq!(
            fake_of(&reserve).promoted.get(&2),
            Some(&Promoted::Value(1))
        );
        // Disabling restores all three icons and registry values.
        let mut off = observation_at(3, base + SETTLE * 4, next_ticket());
        off.enabled = false;
        let _ = reserve.prepare_layout(&off);
        reserve.observe(off);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.records.is_empty());
    }

    fn assert_presented(
        painter: &super::super::Painter,
        layout: &super::super::Layout,
        scale: f32,
    ) {
        use super::super::LayeredSurface;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_POPUP,
        };
        use windows::core::{PCWSTR, w};

        let pixels = painter
            .paint(layout, false, None, scale)
            .expect("reads paint");
        assert!(layout.runs.iter().any(|run| run.value));
        assert!(pixels.as_chunks::<4>().0.iter().any(|rgba| rgba[3] > 128));
        let window = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_NOACTIVATE,
                w!("STATIC"),
                PCWSTR::null(),
                WS_POPUP,
                0,
                0,
                1,
                1,
                None,
                None,
                None,
                None,
            )
        }
        .expect("hidden test surface");
        let submitted =
            LayeredSurface::default().present(window, &pixels, layout.width, layout.height, None);
        unsafe { DestroyWindow(window) }.expect("destroy hidden test surface");
        assert!(
            submitted,
            "the Windows layered surface accepts the readings"
        );
    }

    #[test]
    fn real_taskbar_reflow_keeps_safe_readings_and_paints_the_full_layout_when_it_fits() {
        use super::super::{ClassicSpace, Group, Layout, Look, Painter, WidthReserve, fit_layout};
        use crate::settings::{TaskbarOffsets, TaskbarPlace};
        use argus_view_logic::taskbar_layout::Cell;

        // Coordinates from the 125% diagnostic run on 2026-12-20. Use the
        // real fitter and painter with representative default readings.
        let bar = [0, 0, 2560, 60];
        let scale = 1.25;
        let look = Look::default();
        let groups = [
            ("cpu", vec![("CPU", "30.0%", "100.0%")]),
            ("memory", vec![("RAM", "42%", "100%")]),
            (
                "network",
                vec![("↑", "0.0 K/s", "999.9 K/s"), ("↓", "0.0 K/s", "999.9 K/s")],
            ),
        ]
        .map(|(key, cells)| Group {
            cells: cells
                .into_iter()
                .map(|(label, value, widest)| Cell {
                    key: key.into(),
                    label: label.into(),
                    value: value.into(),
                    widest: widest.into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        let painter = Painter::new(14, "", 0).expect("DirectWrite taskbar painter");
        let slots: SlotRects = (0..6)
            .map(|id| {
                let right = 1959 - 40 * id;
                [right - 40, 0, right, 60]
            })
            .collect();
        let mut fake = Fake::ok();
        for (id, rect) in slots.iter().enumerate() {
            fake.slot_rects.insert(id as SlotId, *rect);
        }
        let mut reserve = Reserve::new(Box::new(fake));
        let start = now();
        let place = TaskbarPlace::Tray;
        let offsets = TaskbarOffsets::default();
        let mut monitor = Some([5, 0, 217, 60]);
        let mut width_reserve = WidthReserve::default();
        let full_width = fit_layout(
            &groups,
            2560,
            60,
            false,
            scale,
            look,
            &painter,
            Default::default(),
            start,
            &mut width_reserve,
            i32::MAX,
        )
        .expect("full layout")
        .width;
        assert!(
            (201..=237).contains(&full_width),
            "fixture width: {full_width}"
        );

        let mut frame = |reserve: &mut Reserve,
                         milliseconds,
                         ticket,
                         count,
                         buttons: [i32; 2],
                         edge: [i32; 2]| {
            let at = start + Duration::from_millis(milliseconds);
            let tray = [edge[0], 0, edge[1], 60];
            let parts = Parts {
                buttons: Some([buttons[0], 0, buttons[1], 60]),
                kept: None,
                start: Some([buttons[0], 0, buttons[0] + 56, 60]),
                tray: Some(tray),
                widgets: None,
            };
            let normal = Geometry {
                bar,
                scale,
                parts: Some(parts),
                tray: Some(tray),
                clock: None,
                start: parts.start,
                windows11: true,
                centred: true,
                widgets: false,
                feeds: None,
                next_band: None,
                leading: None,
                content: None,
                content_missing: false,
                classic_buttons: None,
                own_slots: Vec::new(),
            };
            let mut obs = Observation {
                host: HostKey {
                    hwnd: 1,
                    scale_bits: scale.to_bits(),
                    bar,
                },
                bar,
                display: bar,
                now: at,
                parts,
                monitor,
                ticket,
                fresh_age: Some(Duration::ZERO),
                ordinary: Some(normal.clone()),
                tray: TrayRead {
                    tree: Some(TrayTree::Separate),
                    items: std::iter::once(owned_item(tray, TrayKind::Other, None))
                        .chain(
                            slots[..count]
                                .iter()
                                .map(|&rect| owned_item(rect, TrayKind::NotificationIcon, None)),
                        )
                        .chain(std::iter::once(owned_item(
                            [1959, 0, 1999, 60],
                            TrayKind::NotificationIcon,
                            None,
                        )))
                        .collect(),
                },
                need_width: None,
                ..observation(true, true, 3)
            };
            let prepared = reserve.prepare_layout(&obs);
            let candidate = Geometry {
                own_slots: prepared.usable,
                parts: Some(prepared.parts),
                ..normal.clone()
            };
            let fit_side = |geometry: &Geometry| {
                let mut widths = width_reserve.clone();
                super::super::place_in_side(
                    geometry,
                    place,
                    offsets,
                    &mut ClassicSpace::default(),
                    &|_| 0,
                    &|layout: &Layout| layout.width,
                    &mut |length| {
                        fit_layout(
                            &groups,
                            2560,
                            60,
                            false,
                            scale,
                            look,
                            &painter,
                            Default::default(),
                            at,
                            &mut widths,
                            length,
                        )
                    },
                )
            };
            let current_cut = fit_side(&normal).map_or(3, |(placed, _)| placed.layout.cut.len());
            let found = fit_side(&candidate);
            let candidate_cut = found.as_ref().map(|(placed, _)| placed.layout.cut.len());
            obs.own_used = super::super::reserve_candidate_better(
                !prepared.slots.is_empty(),
                candidate_cut,
                found.as_ref().is_some_and(|(_, room)| {
                    super::super::own_room_active(&candidate, place, room)
                }),
                3,
                current_cut,
            );
            obs.cut = candidate_cut.unwrap_or(3).min(current_cut);
            let room = super::super::own_room_width(&candidate, place);
            obs.need_width = room.map(|width| full_width - width);
            if obs.own_used {
                let (placed, _) = found.unwrap();
                let right = placed.at + placed.layout.width;
                assert!(placed.at >= buttons[1].max(edge[1]));
                assert!(right <= 1959);
                assert_presented(&painter, &placed.layout, scale);
                monitor = Some([placed.at, 0, right, 60]);
            }
            obs.monitor = monitor;
            let cut = obs.cut;
            let drawn = obs.own_used;
            reserve.observe(obs);
            (room, cut, drawn)
        };

        frame(&mut reserve, 0, 1, 0, [407, 1880], [1919, 1959]);
        reserve.refresh_requested(2);
        assert_eq!(
            frame(&mut reserve, 1427, 2, 1, [407, 1804], [1879, 1919]),
            (Some(40), 3, false)
        );
        assert_eq!(reserve.slots.len(), 6);
        reserve.refresh_requested(4);
        let (room, cut, drawn) = frame(&mut reserve, 1734, 4, 6, [407, 1804], [1679, 1719]);
        assert_eq!(room, Some(155));
        assert!(
            drawn && (1..3).contains(&cut),
            "safe suffix should show some readings"
        );
        assert_eq!(reserve.slots.len(), 6);

        // Later coherent task buttons and the observed 3px tray overhang.
        for (milliseconds, ticket, edge) in [
            (2400, 5, [1679, 1719]),
            (11_000, 18, [1675, 1722]),
            (18_000, 20, [1675, 1722]),
        ] {
            let (room, cut, drawn) =
                frame(&mut reserve, milliseconds, ticket, 6, [632, 1607], edge);
            assert_eq!(room, Some(1959 - edge[1]));
            assert_eq!((cut, drawn), (0, true));
            assert_eq!(reserve.slots.len(), 6);
            assert_eq!(fake_of(&reserve).icons.len(), 6);
        }
        assert!(reserve.attempt.is_some_and(|attempt| attempt.stop));
    }

    #[test]
    fn curves_grow_past_the_rounded_tray_join_and_reclaim_the_spare_slot() {
        use super::super::{
            ClassicSpace, Group, Layout, Look, Painter, WidthReserve, fit_layout,
            fit_reserved_layout, place_in_own_room, reserve_need_width,
        };
        use crate::settings::{TaskbarOffsets, TaskbarPlace};
        use argus_core::monitors::TaskbarStyle;
        use argus_view_logic::taskbar_layout::Cell;

        let bar = [0, 0, 2560, 60];
        let scale = 1.25;
        let look = Look {
            style: TaskbarStyle::Curves,
            ..Look::default()
        };
        let groups: Vec<_> = ["CPU", "RAM", "Net", "GPU", "Disk", "Temp"]
            .into_iter()
            .map(|label| Group {
                cells: vec![Cell {
                    key: label.into(),
                    label: label.into(),
                    value: if matches!(label, "CPU" | "RAM") {
                        "56%"
                    } else {
                        "56.2%"
                    }
                    .into(),
                    widest: if matches!(label, "CPU" | "RAM") {
                        "100%"
                    } else {
                        "100.0%"
                    }
                    .into(),
                    ..Default::default()
                }],
                history: vec![0.1, 0.3, 0.2],
                ..Default::default()
            })
            .collect();
        let painter = Painter::new(14, "", 0).unwrap();
        let offsets = TaskbarOffsets::default();
        let place = TaskbarPlace::Tray;
        let base = now();
        let slot_rect = |id: SlotId| [1919 - 40 * id as i32, 0, 1959 - 40 * id as i32, 60];
        let mut fake = Fake::ok();
        for id in 0..24 {
            let mut rect = slot_rect(id);
            if id == 16 {
                rect[2] = 1318;
            }
            fake.slot_rects.insert(id, rect);
        }
        let mut reserve = Reserve::new(Box::new(fake));
        let mut monitor = None;
        let mut ticket = 0;
        let mut frame = |reserve: &mut Reserve, tick, n, buttons_end| {
            ticket += 1;
            let now = base + SETTLE * tick;
            let count = reserve.slots.len() as SlotId;
            let edge = 1919 - count as i32 * 40;
            let tray = [edge, 0, edge + 40, 60];
            let parts = Parts {
                buttons: Some([158, 0, buttons_end, 60]),
                kept: None,
                start: Some([158, 0, 214, 60]),
                tray: Some(tray),
                widgets: None,
            };
            let normal = Geometry {
                bar,
                scale,
                parts: Some(parts),
                tray: Some(tray),
                clock: None,
                start: parts.start,
                windows11: true,
                centred: true,
                widgets: false,
                feeds: None,
                next_band: None,
                leading: None,
                content: None,
                content_missing: false,
                classic_buttons: None,
                own_slots: Vec::new(),
            };
            let mut obs =
                Observation {
                    host: HostKey {
                        hwnd: 1,
                        scale_bits: scale.to_bits(),
                        bar,
                    },
                    bar,
                    display: bar,
                    now,
                    parts,
                    monitor,
                    ticket,
                    tray: TrayRead {
                        tree: Some(TrayTree::Separate),
                        items: std::iter::once(owned_item(tray, TrayKind::Other, None))
                            .chain((0..count).map(|id| {
                                owned_item(slot_rect(id), TrayKind::NotificationIcon, None)
                            }))
                            .chain(std::iter::once(owned_item(
                                [1959, 0, 1999, 60],
                                TrayKind::NotificationIcon,
                                None,
                            )))
                            .collect(),
                    },
                    fresh_age: Some(Duration::ZERO),
                    ordinary: Some(normal.clone()),
                    need_width: None,
                    ..observation(true, true, n)
                };
            let prepared = reserve.prepare_layout(&obs);
            let candidate = Geometry {
                parts: Some(prepared.parts),
                own_slots: prepared.usable,
                ..normal
            };
            let found = place_in_own_room(
                &candidate,
                place,
                offsets,
                &mut ClassicSpace::default(),
                &|_| 0,
                &|layout: &Layout| layout.width,
                &mut |room| {
                    fit_reserved_layout(
                        &groups[..n],
                        60,
                        scale,
                        look,
                        &painter,
                        Default::default(),
                        now,
                        &mut WidthReserve::default(),
                        room,
                    )
                },
            );
            let room = super::super::own_room_width(&candidate, place);
            obs.need_width = room.and_then(|width| {
                reserve_need_width(
                    &groups[..n],
                    60,
                    scale,
                    look,
                    &painter,
                    Default::default(),
                    now,
                    &WidthReserve::default(),
                    width,
                    place,
                    offsets,
                )
            });
            if let Some((placed, _)) = found {
                assert!(placed.at >= buttons_end.max(tray[2]));
                assert!(placed.at + placed.layout.width <= 1959);
                assert!(!placed.layout.tiles.is_empty());
                assert_presented(&painter, &placed.layout, scale);
                monitor = Some([placed.at, 0, placed.at + placed.layout.width, 60]);
                obs.monitor = monitor;
                obs.own_used = true;
                obs.cut = placed.layout.cut.len();
            }
            let cut = obs.cut;
            reserve.observe(obs);
            if reserve.needs_refresh() {
                reserve.refresh_requested(ticket + 1);
            }
            (room, cut)
        };

        let natural = fit_layout(
            &groups[..3],
            2560,
            60,
            false,
            scale,
            look,
            &painter,
            Default::default(),
            base,
            &mut WidthReserve::default(),
            i32::MAX,
        )
        .unwrap()
        .width;
        assert!(
            (361..=370).contains(&natural),
            "fixture full width {natural}"
        );
        frame(&mut reserve, 0, 3, 1448);
        frame(&mut reserve, 1, 3, 1448);
        assert_eq!(reserve.slots.len(), 9);
        assert_eq!(frame(&mut reserve, 2, 3, 1448), (Some(360), 0));

        frame(&mut reserve, 3, 6, 1306);
        assert_eq!(reserve.slots.len(), 17, "bounded eight-slot batch");
        let (room, cut) = frame(&mut reserve, 4, 6, 1306);
        assert_eq!(room, Some(653));
        assert!((1..6).contains(&cut));
        assert!(
            reserve.slots.len() > 17,
            "real width deficit continues growing"
        );
        let (_, cut) = frame(&mut reserve, 5, 6, 1190);
        assert_eq!(cut, 0);
        fake_mut_of(&mut reserve).icons.get_mut(&16).unwrap()[2] = 1319;
        let (_, cut) = frame(&mut reserve, 6, 6, 1190);
        assert_eq!(
            cut, 0,
            "normalization survives native rounding changing back"
        );

        frame(&mut reserve, 7, 3, 1448);
        assert_eq!(
            reserve.slots.len(),
            9,
            "trims back to the minimum number of slots"
        );
        assert_eq!(frame(&mut reserve, 8, 3, 1448), (Some(360), 0));
        let calls = fake_of(&reserve).calls.len();
        for tick in 9..12 {
            assert_eq!(frame(&mut reserve, tick, 3, 1448), (Some(360), 0));
            assert_eq!(fake_of(&reserve).calls.len(), calls);
        }
    }

    #[test]
    fn production_reaches_fourth_slot_for_measured_width_in_one_batch_and_restores() {
        use super::super::parts::Parts;
        use super::super::{Geometry, rooms};
        use crate::settings::TaskbarPlace as Place;

        let bar = [0, 0, 1400, 48];
        let plain = Geometry {
            bar,
            tray: Some([308, 0, 1400, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([0, 0, 20, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([20, 0, 200, 48]),
                kept: None,
                start: Some([0, 0, 20, 48]),
                widgets: None,
                tray: Some([307, 0, 337, 48]),
            }),
            own_slots: Vec::new(),
        };
        assert!(rooms(&plain, Place::Tray)[0].end - rooms(&plain, Place::Tray)[0].start < 120);
        let planned = [
            [307, 0, 337, 48],
            [277, 0, 307, 48],
            [247, 0, 277, 48],
            [217, 0, 247, 48],
        ];
        let geometry_at = |count: SlotId| {
            let shift = 30 * (count as i32);
            let chevron = 307 - shift;
            let mut geometry = plain.clone();
            geometry.tray = Some([308 - shift, 0, 1400, 48]);
            geometry.parts = Some(Parts {
                tray: Some([chevron, 0, 377, 48]),
                ..plain.parts.unwrap()
            });
            for rect in planned.iter().take(count as usize) {
                geometry.own_slots.push(*rect);
            }
            geometry
        };
        let observation_at = |count: SlotId, now, ticket| {
            let geometry = geometry_at(count);
            let mut fit = test_fit(40, 120);
            let (cut, plain_cut, own_used) =
                evaluate_plain(&plain, (count > 0).then_some(&geometry), &mut fit);
            let shift = 30 * (count as i32);
            let chevron = 307 - shift;
            let mut items = vec![owned_item(
                [chevron, 0, chevron + 30, 48],
                TrayKind::Other,
                None,
            )];
            for slot in 0..count {
                items.push(owned_item(
                    planned[slot as usize],
                    TrayKind::NotificationIcon,
                    Some(slot_guid_for(slot)),
                ));
            }
            items.push(owned_item(
                [337, 0, 377, 48],
                TrayKind::NotificationIcon,
                None,
            ));
            Observation {
                enabled: true,
                eligible: true,
                host: HostKey {
                    hwnd: 1,
                    scale_bits: 1.0f32.to_bits(),
                    bar,
                },
                fresh_age: Some(Duration::from_millis(200)),
                bar,
                parts: geometry.parts.unwrap(),
                own_used,
                cut,
                plain_cut,
                preferred_tray: true,
                need_width: Some((120 - 30 * (count as i32)).max(0)),
                ordinary: Some(plain.clone()),
                monitor: None,
                display: [0, 0, 1920, 1080],
                now,
                tray: TrayRead {
                    tree: Some(TrayTree::Separate),
                    items,
                },
                ticket,
            }
        };
        // The layout really needs the fourth slot: three 30px slots leave
        // the ordinary cut unchanged, four fit every reading.
        let mut fit = test_fit(40, 120);
        let (cut3, plain_cut, own_used3) = evaluate_plain(&plain, Some(&geometry_at(3)), &mut fit);
        assert_eq!((cut3, own_used3), (plain_cut, false));
        let mut fit = test_fit(40, 120);
        let (cut4, _, own_used4) = evaluate_plain(&plain, Some(&geometry_at(4)), &mut fit);
        assert_eq!((cut4, own_used4), (0, true));

        let mut fake = Fake::ok();
        for (slot, rect) in planned.iter().enumerate() {
            fake.slot_rects.insert(slot as SlotId, *rect);
        }
        let mut reserve = Reserve::new(Box::new(fake));
        let base = now();
        let obs0 = observation_at(0, base, next_ticket());
        let _ = reserve.prepare_layout(&obs0);
        reserve.observe(obs0);
        assert_eq!(reserve.slots.len(), 1);
        let first = next_ticket();
        reserve.refresh_requested(first);
        let obs1 = observation_at(1, base + SETTLE, first);
        let prepared = reserve.prepare_layout(&obs1);
        assert_eq!(prepared.slots, vec![planned[0]]);
        reserve.observe(obs1);
        assert_eq!(
            reserve.slots.len(),
            4,
            "the measured 90px remainder adds three slots in one batch"
        );
        let second = next_ticket();
        reserve.refresh_requested(second);
        let final_at = base + SETTLE * 2;
        let obs4 = observation_at(4, final_at, second);
        let prepared = reserve.prepare_layout(&obs4);
        assert_eq!(prepared.slots, planned.to_vec());
        reserve.observe(obs4);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 4);
        assert_eq!(fake_of(&reserve).icons.len(), 4);
        assert_eq!(
            fake_of(&reserve).promoted.get(&3),
            Some(&Promoted::Value(1))
        );
        // Setup used two settle observations for four icons: a fixed
        // three-slot cap could not reach this batch and serial adds would
        // need one settle wait per slot.
        assert!(final_at.saturating_duration_since(base) <= SETTLE * 2);
        // Disabling restores every icon and registry value.
        let mut off = observation_at(4, base + SETTLE * 3, next_ticket());
        off.enabled = false;
        let _ = reserve.prepare_layout(&off);
        reserve.observe(off);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn more_than_one_batch_is_bounded_per_observation_not_capped_in_total() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        // Ten 50px slots are needed. The first 450px remainder fills the
        // bounded 8-slot batch, then the remaining 50px adds the last one.
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                need_width: Some(450),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 9);
        assert_eq!(fake_of(&reserve).icons.len(), 9);
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 10);
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 3,
                own_used: true,
                cut: 0,
                plain_cut: 2,
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 10);
        assert_eq!(fake_of(&reserve).icons.len(), 10);
        assert_eq!(fake_of(&reserve).records.len(), 10);
        assert!(fake_of(&reserve).records.contains_key(&9));
        // Three observations with two bounded batches establish all ten
        // slots; serial one-slot-per-settle additions would take ten.
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn a_batch_failing_midway_stops_and_cleans_every_tracked_icon() {
        let mut fake = Fake::ok();
        fake.fail_add = Some(2);
        let mut reserve = Reserve::new(Box::new(fake));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                need_width: Some(150),
                ..observation(true, true, 2)
            },
        );
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
        let ids: Vec<_> = fake
            .calls
            .iter()
            .filter_map(|call| call.strip_prefix("add:"))
            .collect();
        assert_eq!(ids, ["0", "1", "2"]);
        assert!(fake.calls.iter().any(|call| call == "remove:1"));
        assert!(!fake.calls.iter().any(|call| call == "add:3"));
    }

    #[test]
    fn reconfigure_shrinks_and_grows_existing_slots_through_covering_tickets() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                need_width: Some(250),
                ..observation(true, true, 3)
            },
        );
        assert_eq!(reserve.slots.len(), 6);
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(0),
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 6);

        // Effective settings/readings change: old slots stay tracked but a
        // fresh covering ticket must validate them before any shrink.
        let at = base + SETTLE * 3;
        reserve.reconfigure(at);
        assert_eq!(reserve.slots.len(), 6);
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        let first = next_ticket();
        reserve.refresh_requested(first);
        let stale = Observation {
            now: at,
            ticket: first - 1,
            ..observation(true, true, 3)
        };
        assert!(reserve.prepare_layout(&stale).slots.is_empty());
        let covering = Observation {
            now: at + SETTLE,
            ticket: first,
            own_used: true,
            cut: 0,
            plain_cut: 3,
            need_width: Some(-200),
            ..observation(true, true, 0)
        };
        let prepared = reserve.prepare_layout(&covering);
        assert_eq!(prepared.slots.len(), 6);
        reserve.observe(covering);
        assert_eq!(
            reserve.slots.len(),
            2,
            "surplus 200px sheds four 50px slots"
        );
        assert_eq!(fake_of(&reserve).icons.len(), 2);
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(fake_of(&reserve).records.contains_key(&1));
        assert!(!fake_of(&reserve).records.contains_key(&2));
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        let second = next_ticket();
        reserve.refresh_requested(second);
        let stale = Observation {
            now: at + SETTLE,
            ticket: second - 1,
            ..observation(true, true, 2)
        };
        assert!(reserve.prepare_layout(&stale).slots.is_empty());
        let kept = Observation {
            now: at + SETTLE * 2,
            ticket: second,
            own_used: true,
            cut: 0,
            plain_cut: 3,
            need_width: Some(0),
            ..observation(true, true, 0)
        };
        let prepared = reserve.prepare_layout(&kept);
        assert_eq!(prepared.slots.len(), 2);
        reserve.observe(kept);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 2);

        // Growing demand resumes from the retained slots with fresh IDs
        // positioned contiguously by Explorer.
        let at = at + SETTLE * 3;
        reserve.reconfigure(at);
        let third = next_ticket();
        reserve.refresh_requested(third);
        {
            let fake = fake_mut_of(&mut reserve);
            fake.slot_rects.insert(6, [950, 0, 1000, 48]);
            fake.slot_rects.insert(7, [900, 0, 950, 48]);
            fake.slot_rects.insert(8, [850, 0, 900, 48]);
            fake.slot_rects.insert(9, [800, 0, 850, 48]);
        }
        let grow = Observation {
            now: at + SETTLE,
            ticket: third,
            own_used: true,
            cut: 1,
            plain_cut: 3,
            need_width: Some(200),
            ..observation(true, true, 1)
        };
        let prepared = reserve.prepare_layout(&grow);
        assert_eq!(prepared.slots.len(), 2);
        reserve.observe(grow);
        assert_eq!(reserve.slots.len(), 6);
        assert!(fake_of(&reserve).records.contains_key(&6));
        assert!(fake_of(&reserve).records.contains_key(&9));
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        let fourth = next_ticket();
        reserve.refresh_requested(fourth);
        let done = Observation {
            now: at + SETTLE * 2,
            ticket: fourth,
            own_used: true,
            cut: 0,
            plain_cut: 3,
            need_width: Some(0),
            ..observation(true, true, 0)
        };
        let prepared = reserve.prepare_layout(&done);
        assert_eq!(prepared.slots.len(), 6);
        reserve.observe(done);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 6);
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn losing_benefit_or_invalidating_new_batch_rolls_back_only_to_validated_slots() {
        // Lost benefit after adding a new batch: keep the one-slot batch.
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 2);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.best_len == 1));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                own_used: false,
                cut: 3,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 3)
            },
        );
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(fake_of(&reserve).icons.len(), 1);
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(!fake_of(&reserve).records.contains_key(&1));
        assert!(reserve.attempt.is_some_and(|attempt| attempt.paused));
        assert!(reserve.awaiting_enumeration());
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 3,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(
            fake_of(&reserve)
                .calls
                .iter()
                .filter(|call| call.starts_with("add:"))
                .count(),
            2,
            "the failed batch is not retried at the same demand"
        );

        // Invalid moved new slot: the validated old slot survives and is
        // revalidated by a new covering ticket.
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 2);
        fake_mut_of(&mut reserve)
            .icons
            .insert(1, [1100, 0, 1140, 48]);
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(fake_of(&reserve).icons.len(), 1);
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(!fake_of(&reserve).records.contains_key(&1));
        assert!(reserve.awaiting_enumeration());
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 3,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(fake_of(&reserve).icons.len(), 1);
    }

    #[test]
    fn failed_batch_add_and_key_wait_roll_back_to_previous_validated_slots() {
        for fail_in_wait in [false, true] {
            let mut reserve = Reserve::new(Box::new(Fake::ok()));
            let base = now();
            step(&mut reserve, observation(true, true, 3));
            step(
                &mut reserve,
                Observation {
                    now: base + SETTLE,
                    own_used: true,
                    cut: 2,
                    plain_cut: 3,
                    need_width: Some(0),
                    ..observation(true, true, 2)
                },
            );
            assert_eq!(reserve.slots.len(), 1);
            {
                let fake = fake_mut_of(&mut reserve);
                if fail_in_wait {
                    fake.fail_wait_key = true;
                } else {
                    fake.fail_add = Some(2);
                }
            }
            step(
                &mut reserve,
                Observation {
                    now: base + SETTLE * 2,
                    own_used: true,
                    cut: 2,
                    plain_cut: 3,
                    need_width: Some(100),
                    ..observation(true, true, 2)
                },
            );
            assert_eq!(reserve.slots.len(), 1, "fail_in_wait={fail_in_wait}");
            assert_eq!(fake_of(&reserve).icons.len(), 1);
            assert!(fake_of(&reserve).records.contains_key(&0));
            assert!(!fake_of(&reserve).records.contains_key(&1));
            assert!(!fake_of(&reserve).records.contains_key(&2));
            assert!(reserve.attempt.is_some_and(|attempt| attempt.paused));
            assert!(reserve.awaiting_enumeration());
            step(
                &mut reserve,
                Observation {
                    now: base + SETTLE * 3,
                    own_used: true,
                    cut: 2,
                    plain_cut: 3,
                    need_width: Some(100),
                    ..observation(true, true, 2)
                },
            );
            assert!(reserve.active(), "fail_in_wait={fail_in_wait}");
            assert_eq!(reserve.slots.len(), 1);
            assert_eq!(fake_of(&reserve).icons.len(), 1);
        }
    }

    #[test]
    fn a_batch_key_wait_is_shared_once_and_not_repeated_per_slot() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                need_width: Some(200),
                ..observation(true, true, 3)
            },
        );
        assert_eq!(reserve.slots.len(), 5);
        let fake = fake_of(&reserve);
        let waits: Vec<_> = fake
            .calls
            .iter()
            .filter(|call| call.starts_with("wait_keys:"))
            .collect();
        assert_eq!(
            waits,
            ["wait_keys:[0]", "wait_keys:[1, 2, 3, 4]"],
            "one shared key wait per added batch"
        );
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
    }

    #[test]
    fn oscillating_ordinary_geometry_confirmations_are_paced_and_bounded() {
        use super::super::Geometry;

        let plain = Geometry {
            bar: [0, 0, 1400, 48],
            tray: None,
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: None,
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: None,
            own_slots: Vec::new(),
        };
        let alternate = |buttons: [i32; 4]| Geometry {
            parts: Some(Parts {
                buttons: Some(buttons),
                ..Default::default()
            }),
            ..plain.clone()
        };
        let a = alternate([10, 0, 200, 48]);
        let b = alternate([10, 0, 220, 48]);
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        reserve.failed_geometry = Some(plain);
        reserve.failed_ticket = 10;
        reserve.attempts = MAX_ATTEMPTS;
        let mut ticket = 11u64;
        for step in 0..MAX_ATTEMPTS {
            let mut obs = observation(true, true, 2);
            obs.ticket = ticket;
            obs.ordinary = Some(if step % 2 == 0 { a.clone() } else { b.clone() });
            reserve.observe(obs);
            assert_eq!(
                reserve.refresh_request(),
                Some(RefreshKind::Paced),
                "confirmation {step} must be paced"
            );
            ticket += 1;
            reserve.refresh_requested(ticket);
            assert_eq!(reserve.refresh_request(), None);
        }
        // The alternating geometry keeps changing, but confirmation requests
        // are exhausted instead of generating endless paced UIA searches.
        let mut obs = observation(true, true, 2);
        obs.ticket = ticket;
        obs.ordinary = Some(b.clone());
        reserve.observe(obs);
        assert_eq!(reserve.refresh_request(), None);
        assert_eq!(reserve.probe_attempts, MAX_ATTEMPTS);
        assert!(reserve.slots.is_empty());
    }

    #[test]
    fn a_no_progress_batch_falls_back_or_keeps_the_best_working_slots() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 2));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                need_width: Some(100),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 3);
        let calls = fake_of(&reserve).calls.len();
        // Neither cut nor measured width improved: do not keep adding.
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                need_width: Some(100),
                ..observation(true, true, 2)
            },
        );
        assert!(!reserve.active());
        assert_eq!(
            fake_of(&reserve)
                .calls
                .iter()
                .filter(|call| call.starts_with("add:"))
                .count(),
            3
        );
        assert!(fake_of(&reserve).calls.len() > calls);

        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(100),
                ..observation(true, true, 3)
            },
        );
        assert_eq!(reserve.slots.len(), 3);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.best_len == 1));
        // The added batch gives no further gain and no width progress: trim
        // it back to the smallest working batch and keep that valid layout.
        step(
            &mut reserve,
            Observation {
                now: base + SETTLE * 2,
                own_used: true,
                cut: 2,
                plain_cut: 3,
                need_width: Some(100),
                ..observation(true, true, 3)
            },
        );
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(fake_of(&reserve).icons.len(), 1);
        let kept = Observation {
            now: base + SETTLE * 3,
            own_used: true,
            cut: 2,
            plain_cut: 3,
            need_width: Some(100),
            ..observation(true, true, 3)
        };
        let prepared = reserve.prepare_layout(&kept);
        assert_eq!(prepared.slots.len(), 1);
        reserve.observe(kept);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(fake_of(&reserve).icons.len(), 1);
    }

    #[test]
    fn same_host_geometry_change_reprobes_only_from_a_fresh_stable_ordinary_snapshot() {
        use super::super::Geometry;
        use super::super::parts::Parts;

        let bar = [0, 0, 1400, 48];
        let plain = Geometry {
            bar,
            tray: Some([308, 0, 1400, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([0, 0, 20, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([20, 0, 200, 48]),
                kept: None,
                start: Some([0, 0, 20, 48]),
                widgets: None,
                tray: Some([307, 0, 337, 48]),
            }),
            own_slots: Vec::new(),
        };
        let changed = Geometry {
            parts: Some(Parts {
                buttons: Some([20, 0, 180, 48]),
                ..plain.parts.unwrap()
            }),
            ..plain.clone()
        };
        let planned = [[297, 0, 337, 48], [257, 0, 297, 48], [217, 0, 217 + 40, 48]];
        let geometry_at = |count: SlotId| {
            let shift = 40 * (count as i32);
            let chevron = 307 - shift;
            let mut geometry = plain.clone();
            geometry.tray = Some([308 - shift, 0, 1400, 48]);
            geometry.parts = Some(Parts {
                tray: Some([chevron, 0, 377, 48]),
                ..plain.parts.unwrap()
            });
            for (slot, rect) in planned.iter().enumerate() {
                if slot < count as usize {
                    geometry.own_slots.push(*rect);
                }
            }
            geometry
        };
        let guaranteed_no_gain = || test_fit(40, 999);
        let make_obs =
            |ordinary: Geometry,
             count: SlotId,
             now,
             ticket,
             fit: &mut dyn FnMut(i32) -> Option<super::super::Layout>| {
                let geometry = geometry_at(count);
                let mut fit_wrapper = |len| fit(len);
                let (cut, plain_cut, own_used) = evaluate_plain(
                    &ordinary,
                    (count > 0).then_some(&geometry),
                    &mut fit_wrapper,
                );
                let shift = 40 * (count as i32);
                let chevron = 307 - shift;
                let mut items = vec![owned_item(
                    [chevron, 0, chevron + 30, 48],
                    TrayKind::Other,
                    None,
                )];
                for slot in 0..count {
                    items.push(owned_item(
                        planned[slot as usize],
                        TrayKind::NotificationIcon,
                        Some(slot_guid_for(slot)),
                    ));
                }
                items.push(owned_item(
                    [337, 0, 377, 48],
                    TrayKind::NotificationIcon,
                    None,
                ));
                Observation {
                    enabled: true,
                    eligible: true,
                    host: HostKey {
                        hwnd: 1,
                        scale_bits: 1.0f32.to_bits(),
                        bar,
                    },
                    fresh_age: Some(Duration::from_millis(200)),
                    bar,
                    parts: geometry.parts.unwrap(),
                    own_used,
                    cut,
                    plain_cut,
                    preferred_tray: true,
                    need_width: Some((3 - count.min(3)) as i32 * 40),
                    ordinary: Some(ordinary),
                    monitor: None,
                    display: [0, 0, 1920, 1080],
                    now,
                    tray: TrayRead {
                        tree: Some(TrayTree::Separate),
                        items,
                    },
                    ticket,
                }
            };
        let mut fake = Fake::ok();
        for (slot, rect) in planned.iter().enumerate() {
            fake.slot_rects.insert(slot as SlotId, *rect);
        }
        let mut reserve = Reserve::new(Box::new(fake));
        let base = now();
        // First slot starts the round; after it confirms, the remaining two
        // slots the layout needs arrive as one batch.
        let mut ticket = next_ticket();
        let mut fit = guaranteed_no_gain();
        let obs0 = make_obs(plain.clone(), 0, base, ticket, &mut fit);
        let _ = reserve.prepare_layout(&obs0);
        reserve.observe(obs0);
        assert_eq!(reserve.slots.len(), 1);
        ticket = next_ticket();
        reserve.refresh_requested(ticket);
        let mut fit = guaranteed_no_gain();
        let obs1 = make_obs(plain.clone(), 1, base + SETTLE, ticket, &mut fit);
        let _ = reserve.prepare_layout(&obs1);
        reserve.observe(obs1);
        assert_eq!(reserve.slots.len(), 3);
        ticket = next_ticket();
        reserve.refresh_requested(ticket);
        let mut fit = guaranteed_no_gain();
        let obs3 = make_obs(plain.clone(), 3, base + SETTLE * 2, ticket, &mut fit);
        let _ = reserve.prepare_layout(&obs3);
        reserve.observe(obs3);
        assert!(!reserve.active());
        assert!(reserve.needs_refresh());
        let cleanup_ticket = next_ticket();
        reserve.refresh_requested(cleanup_ticket);
        let calls = fake_of(&reserve).calls.len();
        // Stale ticket and stale ordinary geometry cannot re-probe.
        let mut fit = guaranteed_no_gain();
        let stale = make_obs(
            changed.clone(),
            0,
            base + SETTLE * 4,
            cleanup_ticket - 1,
            &mut fit,
        );
        let _ = reserve.prepare_layout(&stale);
        reserve.observe(stale);
        assert_eq!(fake_of(&reserve).calls.len(), calls);
        // The first covering snapshot after cleanup still shows old geometry.
        let mut fit = guaranteed_no_gain();
        let covered = make_obs(
            plain.clone(),
            0,
            base + SETTLE * 4,
            cleanup_ticket,
            &mut fit,
        );
        let _ = reserve.prepare_layout(&covered);
        reserve.observe(covered);
        assert_eq!(fake_of(&reserve).calls.len(), calls);
        // The first changed sample only becomes pending and asks the Worker
        // for one directed independent ticket; no attempt starts yet.
        let mut fit = guaranteed_no_gain();
        let once = make_obs(
            changed.clone(),
            0,
            base + SETTLE * 5,
            next_ticket(),
            &mut fit,
        );
        let first_ticket = once.ticket;
        let _ = reserve.prepare_layout(&once);
        reserve.observe(once);
        assert_eq!(fake_of(&reserve).calls.len(), calls);
        assert!(reserve.needs_refresh());
        let second_ticket = next_ticket();
        reserve.refresh_requested(second_ticket);
        assert!(
            !reserve.needs_refresh(),
            "one directed refresh is enough; no continuous sampling request"
        );
        // Reusing the same cached ticket cannot count as the second sample,
        // even when it reports the same changed geometry.
        let mut fit = guaranteed_no_gain();
        let repeated = make_obs(
            changed.clone(),
            0,
            base + SETTLE * 5,
            first_ticket,
            &mut fit,
        );
        let _ = reserve.prepare_layout(&repeated);
        reserve.observe(repeated);
        assert_eq!(fake_of(&reserve).calls.len(), calls);
        assert!(!reserve.needs_refresh());
        // The directed second independent ticket with the same changed
        // geometry releases the failed round and starts one new attempt.
        let mut fit = guaranteed_no_gain();
        let independent = make_obs(changed, 0, base + SETTLE * 6, second_ticket, &mut fit);
        let _ = reserve.prepare_layout(&independent);
        reserve.observe(independent);
        assert_eq!(reserve.attempts, 1);
        assert_eq!(reserve.slots.len(), 1);
        assert!(fake_of(&reserve).calls.iter().any(|call| call == "add:0"));
    }

    #[test]
    fn natural_ordinary_recovery_is_not_counted_as_an_own_slot_gain() {
        use super::super::parts::Parts;
        use super::super::{Geometry, TaskbarOffsets};
        use crate::settings::TaskbarPlace as Place;

        let bar = [0, 0, 1300, 48];
        let open = Geometry {
            bar,
            tray: Some([764, 0, 1300, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([100, 0, 145, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([100, 0, 696, 48]),
                kept: None,
                start: Some([100, 0, 145, 48]),
                widgets: None,
                tray: Some([763, 0, 803, 48]),
            }),
            own_slots: Vec::new(),
        };
        let closed = Geometry {
            tray: Some([684, 0, 1300, 48]),
            parts: Some(Parts {
                buttons: Some([100, 0, 300, 48]),
                tray: Some([683, 0, 1100, 48]),
                ..open.parts.unwrap()
            }),
            own_slots: vec![[723, 0, 783, 48], [783, 0, 843, 48]],
            ..open
        };
        let mut fit = |length: i32| {
            let cut = if length >= 370 {
                0
            } else if length >= 120 {
                1
            } else if length >= 50 {
                2
            } else {
                3
            };
            Some(super::super::Layout {
                width: length.max(1),
                height: 1,
                cut: vec!["reading".into(); cut],
                ..Default::default()
            })
        };
        let offsets = TaskbarOffsets::default();
        let pixels = |_: u16| 0;
        let along = |layout: &super::super::Layout| layout.width;
        let baseline = super::super::place_in_side(
            &open,
            Place::Tray,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .expect("open baseline")
        .0
        .layout
        .cut
        .len();
        assert_eq!(baseline, 2);
        let candidate = super::super::place_in_side(
            &closed,
            Place::Tray,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .expect("closed candidate");
        assert_eq!(candidate.1.start, 304);
        assert_eq!(candidate.0.layout.cut.len(), 0);
        assert!(
            !super::super::own_room_active(&closed, Place::Tray, &candidate.1),
            "natural ordinary recovery after apps close is not a reserve gain"
        );
        let (cut, plain_cut, own_used) = evaluate_plain(&open, Some(&closed), &mut fit);
        assert_eq!((cut, plain_cut, own_used), (0, 2, false));
    }

    #[test]
    fn preferred_side_tie_prefers_current_ordinary_over_own_80px_after_apps_close() {
        use super::super::parts::Parts;
        use super::super::{Geometry, TaskbarOffsets};
        use crate::settings::TaskbarPlace as Place;

        let bar = [0, 0, 1300, 48];
        let open = Geometry {
            bar,
            tray: Some([764, 0, 1300, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([100, 0, 145, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([100, 0, 696, 48]),
                kept: None,
                start: Some([100, 0, 145, 48]),
                widgets: None,
                tray: Some([763, 0, 803, 48]),
            }),
            own_slots: Vec::new(),
        };
        // Actual 59px baseline room; two 40px slots make an 80px own block;
        // after apps close the ordinary same-side room is also large enough.
        let closed = Geometry {
            tray: Some([684, 0, 1300, 48]),
            parts: Some(Parts {
                buttons: Some([100, 0, 300, 48]),
                tray: Some([683, 0, 843, 48]),
                ..open.parts.unwrap()
            }),
            own_slots: vec![[723, 0, 763, 48], [763, 0, 803, 48]],
            ..open
        };
        let mut fit = test_fit(40, 70);
        let offsets = TaskbarOffsets::default();
        let pixels = |_: u16| 0;
        let along = |layout: &super::super::Layout| layout.width;
        let baseline = super::super::place_in_side(
            &open,
            Place::Tray,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .expect("59px baseline room")
        .0
        .layout
        .cut
        .len();
        assert_eq!(baseline, 1);
        let candidate = super::super::place_in_side(
            &closed,
            Place::Tray,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .expect("own 80px room");
        assert_eq!(candidate.1.start, 723);
        assert_eq!(candidate.0.layout.cut.len(), 0);
        assert!(super::super::own_room_active(
            &closed,
            Place::Tray,
            &candidate.1
        ));
        let mut ordinary = closed.clone();
        ordinary.own_slots = Vec::new();
        let current_ordinary = super::super::place_in_side(
            &ordinary,
            Place::Tray,
            offsets,
            &mut super::super::ClassicSpace::default(),
            &pixels,
            &along,
            &mut fit,
        )
        .expect("closed ordinary room")
        .0
        .layout
        .cut
        .len();
        assert_eq!(current_ordinary, 0);
        assert!(!super::super::reserve_candidate_better(
            true,
            Some(0),
            true,
            1,
            current_ordinary,
        ));
        let (cut, plain_cut, own_used) = evaluate_plain(&open, Some(&closed), &mut fit);
        assert_eq!((cut, plain_cut, own_used), (0, 1, false));
    }

    #[test]
    fn real_benefit_keeps_the_smallest_working_batch_and_cleanup_restores_it() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        assert_eq!(reserve.slots.len(), 1);
        let improved = Observation {
            now: now() + SETTLE,
            own_used: true,
            plain_cut: 3,
            need_width: Some(50),
            ..observation(true, true, 2)
        };
        step(&mut reserve, improved);
        assert_eq!(reserve.slots.len(), 2);
        let solved = Observation {
            now: now() + SETTLE * 2,
            own_used: true,
            plain_cut: 3,
            ..observation(true, true, 0)
        };
        step(&mut reserve, solved);
        assert_eq!(reserve.slots.len(), 2);
        let no_loss = Observation {
            now: now() + SETTLE * 3,
            own_used: true,
            plain_cut: 3,
            ..observation(true, true, 0)
        };
        step(&mut reserve, no_loss);
        assert_eq!(reserve.slots.len(), 2);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 4,
                ..observation(false, true, 0)
            },
        );
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn same_layout_no_gain_is_not_retried_until_a_new_round_allows_probing() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        let first_icons = fake_of(&reserve).icons.len();
        // The first 50px block shows no gain; the remaining 100px needed by
        // the layout are filled by one bounded two-slot batch, then the
        // whole batch falls back once without repeating the same layout.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                cut: 2,
                plain_cut: 2,
                need_width: Some(100),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 3);
        assert_eq!(first_icons, 1);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                cut: 2,
                plain_cut: 2,
                need_width: Some(0),
                ..observation(true, true, 2)
            },
        );
        assert!(!reserve.active());
        let calls = fake_of(&reserve).calls.len();
        // Same layout or another cut/readings change must not flash again in
        // this round; existing retry state keeps the failed attempt.
        for (age, cut) in [(4, 2), (5, 1), (9, 3)] {
            step(
                &mut reserve,
                Observation {
                    now: now() + SETTLE * age,
                    cut,
                    plain_cut: 1,
                    ..observation(true, true, cut)
                },
            );
            assert_eq!(fake_of(&reserve).calls.len(), calls);
            assert!(!reserve.active());
        }
        // A new round (settings/taskbar bounds/host change) probes again.
        reserve.reset_round();
        step(&mut reserve, observation(true, true, 1));
        assert!(reserve.active());
        assert!(fake_of(&reserve).calls.len() > calls);
        // A start-side preference never uses tray placeholders.
        let mut start = observation(true, true, 1);
        start.preferred_tray = false;
        step(&mut reserve, start);
        assert!(!reserve.active());
    }

    #[test]
    fn adding_a_slot_may_move_the_old_one_only_after_a_covering_ticket() {
        // Production trial geometry: after the first slot the protected
        // chevron is 1839..1879 and our slot is 1879..1919. Adding a second
        // slot shifts chevron to 1799..1839, the old slot to 1839..1879 and
        // the new slot takes 1879..1919.
        let bar = [0, 1380, 2560, 1440];
        let host = HostKey {
            hwnd: 1,
            scale_bits: (125_f32 / 96.).to_bits(),
            bar,
        };
        let parts = |tray| Parts {
            buttons: Some([868, 1380, 1692, 1440]),
            kept: None,
            start: Some([868, 1380, 924, 1440]),
            widgets: None,
            tray: Some(tray),
        };
        let guid0 = slot_guid_for(0);
        let guid1 = slot_guid_for(1);
        let observe = |now, ticket, own_used, cut, tray_rect, items: Vec<TrayItem>| Observation {
            enabled: true,
            eligible: true,
            host,
            bar,
            parts: parts(tray_rect),
            own_used,
            cut,
            plain_cut: 2,
            preferred_tray: true,
            ordinary: None,
            monitor: None,
            display: [0, 0, 2560, 1440],
            now,
            tray: TrayRead {
                tree: Some(TrayTree::Separate),
                items,
            },
            ticket,
            ..observation(true, true, cut)
        };
        let base = now();
        let start_obs = observe(
            base,
            1,
            false,
            2,
            [1879, 1380, 1919, 1440],
            vec![owned_item([1879, 1380, 1919, 1440], TrayKind::Other, None)],
        );
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, [1879, 1380, 1919, 1440]);
        fake.slot_rects.insert(1, [1879, 1380, 1919, 1440]);
        let mut reserve = Reserve::new(Box::new(fake));
        let _ = reserve.prepare_layout(&start_obs);
        reserve.observe(start_obs);
        assert_eq!(reserve.slots.len(), 1);
        let first_ticket = next_ticket();
        reserve.refresh_requested(first_ticket);
        let first_confirmed = observe(
            base + SETTLE,
            first_ticket,
            false,
            2,
            [1839, 1380, 1879, 1440],
            vec![
                owned_item([1839, 1380, 1879, 1440], TrayKind::Other, None),
                owned_item(
                    [1879, 1380, 1919, 1440],
                    TrayKind::NotificationIcon,
                    Some(guid0),
                ),
                owned_item([1919, 1380, 1959, 1440], TrayKind::NotificationIcon, None),
            ],
        );
        let first_confirmed = Observation {
            need_width: Some(40),
            ..first_confirmed
        };
        let prepared = reserve.prepare_layout(&first_confirmed);
        assert_eq!(prepared.slots[0], [1879, 1380, 1919, 1440]);
        reserve.observe(first_confirmed);
        assert_eq!(reserve.slots.len(), 2);
        let second_ticket = next_ticket();
        reserve.refresh_requested(second_ticket);
        // Explorer reflows both own slots left by 40px with the protected
        // chevron; update the live own rectangles the shell reports.
        fake_mut_of(&mut reserve)
            .icons
            .insert(0, [1839, 1380, 1879, 1440]);
        fake_mut_of(&mut reserve)
            .icons
            .insert(1, [1879, 1380, 1919, 1440]);
        let moved_items = vec![
            owned_item([1799, 1380, 1839, 1440], TrayKind::Other, None),
            owned_item(
                [1839, 1380, 1879, 1440],
                TrayKind::NotificationIcon,
                Some(guid0),
            ),
            owned_item(
                [1879, 1380, 1919, 1440],
                TrayKind::NotificationIcon,
                Some(guid1),
            ),
            owned_item([1919, 1380, 1959, 1440], TrayKind::NotificationIcon, None),
        ];
        // A ticket older than the change still does not accept the move.
        let stale = observe(
            base + SETTLE * 2,
            second_ticket - 1,
            true,
            0,
            [1799, 1380, 1839, 1440],
            moved_items.clone(),
        );
        let prepared = reserve.prepare_layout(&stale);
        assert!(prepared.slots.is_empty());
        reserve.observe(stale);
        // The covering ticket confirms the complete moved batch.
        let moved = observe(
            base + SETTLE * 2,
            second_ticket,
            true,
            0,
            [1799, 1380, 1839, 1440],
            moved_items,
        );
        let prepared = reserve.prepare_layout(&moved);
        assert_eq!(prepared.slots[0], [1839, 1380, 1879, 1440]);
        assert_eq!(prepared.slots[1], [1879, 1380, 1919, 1440]);
        reserve.observe(moved);
        assert!(reserve.active());
        assert!(!reserve.reconfirm);
        // Once confirmed, an unexpected move of either slot is rejected.
        fake_mut_of(&mut reserve)
            .icons
            .insert(0, [1829, 1380, 1869, 1440]);
        let later = observe(
            base + SETTLE * 3,
            next_ticket(),
            true,
            0,
            [1799, 1380, 1839, 1440],
            vec![
                owned_item([1799, 1380, 1839, 1440], TrayKind::Other, None),
                owned_item(
                    [1829, 1380, 1869, 1440],
                    TrayKind::NotificationIcon,
                    Some(guid0),
                ),
                owned_item(
                    [1879, 1380, 1919, 1440],
                    TrayKind::NotificationIcon,
                    Some(guid1),
                ),
                owned_item([1919, 1380, 1959, 1440], TrayKind::NotificationIcon, None),
            ],
        );
        let prepared = reserve.prepare_layout(&later);
        assert!(prepared.slots.is_empty());
        reserve.observe(later);
        assert!(!reserve.active());
    }

    #[test]
    fn reconfirming_a_batch_still_rejects_protected_overlap() {
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, [850, 0, 890, 48]);
        fake.slot_rects.insert(1, [890, 0, 930, 48]);
        let mut reserve = Reserve::new(Box::new(fake));
        let base = now();
        let start = observation(true, true, 2);
        let _ = reserve.prepare_layout(&start);
        reserve.observe(start);
        let first_ticket = next_ticket();
        reserve.refresh_requested(first_ticket);
        let first_confirmed = Observation {
            now: base + SETTLE,
            cut: 2,
            plain_cut: 2,
            need_width: Some(40),
            ticket: first_ticket,
            ..observation(true, true, 2)
        };
        let _ = reserve.prepare_layout(&first_confirmed);
        reserve.observe(first_confirmed);
        assert_eq!(reserve.slots.len(), 2);
        let second_ticket = next_ticket();
        reserve.refresh_requested(second_ticket);
        // During reconfirmation, moving a slot into the protected tray
        // control (parts.tray 1100..1200) is still refused.
        fake_mut_of(&mut reserve)
            .icons
            .insert(0, [1110, 0, 1150, 48]);
        let overlap = Observation {
            now: base + SETTLE * 2,
            cut: 0,
            plain_cut: 2,
            own_used: true,
            ticket: second_ticket,
            ..observation(true, true, 0)
        };
        let prepared = reserve.prepare_layout(&overlap);
        assert!(prepared.slots.is_empty());
        reserve.observe(overlap);
        assert!(!reserve.active());
    }

    #[test]
    fn preferred_side_gain_keeps_two_slots_and_disabling_restores_everything() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(reserve.slots.len(), 1);
        // First 40px own block fits no reading: the preferred-side cut is all
        // readings (2), even if an alternate room would show both.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                own_used: false,
                cut: 2,
                plain_cut: 1,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 2, "bounded second contiguous slot");
        // Two slots form one 80px preferred-side room and show both readings.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                own_used: true,
                cut: 0,
                plain_cut: 1,
                ..observation(true, true, 0)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 2);
        assert_eq!(fake_of(&reserve).icons.len(), 2);
        // Turning the setting off restores both icons and registry values.
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn ordinary_layout_recovering_after_apps_close_releases_even_against_stale_baseline() {
        for recovered_cut in [0, 1] {
            let mut reserve = Reserve::new(Box::new(Fake::ok()));
            // Crowded baseline starts a slot and the drawn candidate wins it.
            step(&mut reserve, observation(true, true, 3));
            step(
                &mut reserve,
                Observation {
                    now: now() + SETTLE,
                    own_used: true,
                    cut: 0,
                    plain_cut: 3,
                    ..observation(true, true, 0)
                },
            );
            assert!(reserve.active());
            assert_eq!(reserve.slots.len(), 1);
            // Closing several apps lets the ordinary layout recover, so the
            // worker draws the ordinary result (own_used=false). Even though
            // the frozen pre-reservation baseline still says 3 readings were
            // cut, the unbought slot batch must be removed, not kept or grown.
            step(
                &mut reserve,
                Observation {
                    now: now() + SETTLE * 2,
                    own_used: false,
                    cut: recovered_cut,
                    plain_cut: 3,
                    ..observation(true, true, recovered_cut)
                },
            );
            assert!(!reserve.active(), "recovered_cut={recovered_cut}");
            let fake = fake_of(&reserve);
            assert!(fake.icons.is_empty());
            assert!(fake.records.is_empty());
            assert!(fake.promoted.is_empty());
            assert!(!fake.calls.iter().any(|call| call == "add:1"));
        }
    }

    #[test]
    fn later_user_changes_are_respected_on_cleanup() {
        let mut reserve = Reserve::new(Box::new(Fake {
            promoted: BTreeMap::from([(0, Promoted::Value(0))]),
            ..Fake::ok()
        }));
        step(&mut reserve, observation(true, true, 2));
        fake_mut_of(&mut reserve)
            .promoted
            .insert(0, Promoted::Value(0));
        step(&mut reserve, observation(false, true, 2));
        let fake = fake_of(&reserve);
        assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(0)));
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn stale_or_overlapping_geometry_releases_and_write_failures_roll_back() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        let stale = Observation {
            fresh_age: Some(MAX_SAMPLE_AGE + Duration::from_millis(1)),
            now: now() + SETTLE,
            ..observation(true, true, 1)
        };
        step(&mut reserve, stale);
        assert!(!reserve.active());
        assert!(fake_of(&reserve).icons.is_empty());

        let mut reserve = Reserve::new(Box::new(Fake {
            fail_promote: Some(0),
            ..Fake::ok()
        }));
        step(&mut reserve, observation(true, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
    }

    #[test]
    fn cleanup_failure_is_retried_and_recovery_runs_before_any_slot() {
        let mut reserve = Reserve::new(Box::new(Fake {
            fail_remove_once: Some(0),
            ..Fake::ok()
        }));
        step(&mut reserve, observation(true, true, 2));
        step(&mut reserve, observation(false, true, 2));
        assert!(reserve.active());
        step(&mut reserve, observation(false, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());

        let mut reserve = Reserve::new(Box::new(Fake {
            recover_error: true,
            ..Fake::ok()
        }));
        step(&mut reserve, observation(true, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert_eq!(fake.calls, vec!["recover"]);
    }

    #[test]
    fn a_changed_host_invalidates_old_slots_before_any_reuse() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        let moved = Observation {
            host: HostKey {
                hwnd: 2,
                ..observation(true, true, 2).host
            },
            now: now() + SETTLE,
            ..observation(true, true, 2)
        };
        step(&mut reserve, moved);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn repeated_failures_have_a_cap_and_do_not_keep_probing() {
        let mut reserve = Reserve::new(Box::new(Fake {
            fail_add: Some(0),
            ..Fake::ok()
        }));
        for cut in 1..=6 {
            step(&mut reserve, observation(true, true, cut));
        }
        let fake = fake_of(&reserve);
        assert_eq!(
            fake.calls.iter().filter(|call| *call == "add:0").count(),
            MAX_ATTEMPTS as usize
        );
        assert!(reserve.slots.is_empty());
    }

    #[test]
    fn cleanup_retries_have_a_cap_after_explorer_restart() {
        struct Stuck(Fake);
        impl Shell for Stuck {
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
            fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
                self
            }
            fn available(&self) -> bool {
                self.0.available
            }
            fn recover(&mut self) -> Result<(), ()> {
                self.0.recover()
            }
            fn add(&mut self, slot: SlotId) -> Result<(), ()> {
                self.0.add(slot)
            }
            fn wait_keys(&mut self, slots: &[SlotId]) -> Result<(), ()> {
                self.0.wait_keys(slots)
            }
            fn remove(&mut self, _slot: SlotId) -> Result<(), ()> {
                self.0.calls.push("remove-stuck".into());
                Err(())
            }
            fn rect(&self, slot: SlotId) -> Option<[i32; 4]> {
                self.0.rect(slot)
            }
            fn promoted(&mut self, slot: SlotId) -> Result<Promoted, ()> {
                self.0.promoted(slot)
            }
            fn save_recovery(&mut self, slot: SlotId, edit: Edit) -> Result<(), ()> {
                self.0.save_recovery(slot, edit)
            }
            fn set_promoted(&mut self, slot: SlotId, value: Promoted) -> Result<(), ()> {
                self.0.set_promoted(slot, value)
            }
            fn clear_recovery(&mut self, slot: SlotId) -> Result<(), ()> {
                self.0.clear_recovery(slot)
            }
        }
        let mut reserve = Reserve::new(Box::new(Stuck(Fake::ok())));
        step(&mut reserve, observation(true, true, 2));
        for _ in 0..(MAX_CLEANUP_TRIES + 2) {
            step(&mut reserve, observation(false, true, 2));
        }
        // The shell still will not remove it: keep tracking it for a new
        // round instead of forgetting the icon, but stop hammering.
        assert!(reserve.active());
        let shell = reserve
            .shell
            .as_any()
            .downcast_ref::<Stuck>()
            .expect("stuck shell");
        assert!(shell.0.records.is_empty());
        assert!(shell.0.promoted.is_empty());
        assert_eq!(
            shell
                .0
                .calls
                .iter()
                .filter(|call| *call == "remove-stuck")
                .count(),
            MAX_CLEANUP_TRIES as usize
        );
        reserve.reset_round();
        step(&mut reserve, observation(false, true, 2));
        let shell = reserve
            .shell
            .as_any()
            .downcast_ref::<Stuck>()
            .expect("stuck shell");
        assert_eq!(
            shell
                .0
                .calls
                .iter()
                .filter(|call| *call == "remove-stuck")
                .count(),
            MAX_CLEANUP_TRIES as usize + 1
        );
    }

    #[test]
    fn a_slot_rect_not_ready_waits_for_its_deadline_before_aborting() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        fake_mut_of(&mut reserve).icons.remove(&0);
        let early = Observation {
            now: now() + Duration::from_millis(300),
            ..observation(true, true, 2)
        };
        let host = early.host;
        step(&mut reserve, early);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.rects_for(host).is_empty());
        let late = Observation {
            now: now() + SETTLE * 2,
            ..observation(true, true, 2)
        };
        step(&mut reserve, late);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn failed_or_uncertain_restore_keeps_the_durable_record_until_it_succeeds() {
        let mut reserve = Reserve::new(Box::new(Fake {
            fail_write_after: Some(0),
            fail_restore: true,
            ..Fake::ok()
        }));
        step(&mut reserve, observation(true, true, 2));
        let fake = fake_of(&reserve);
        assert!(fake.records.contains_key(&0));
        assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(1)));
        fake_mut_of(&mut reserve).fail_restore = false;
        step(&mut reserve, observation(false, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.icons.is_empty());

        let mut stuck = Reserve::new(Box::new(Fake {
            fail_write_after: Some(0),
            fail_restore: true,
            ..Fake::ok()
        }));
        step(&mut stuck, observation(true, true, 2));
        for _ in 0..(MAX_CLEANUP_TRIES + 2) {
            step(&mut stuck, observation(false, true, 2));
        }
        // Retries stop hammering for this round but the icon stays tracked
        // with the durable record and promoted value until recovery succeeds.
        assert!(stuck.active());
        assert_eq!(stuck.pending_cleanup.len(), 1);
        let fake = fake_of(&stuck);
        assert!(fake.records.contains_key(&0));
        assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(1)));
    }

    #[test]
    fn own_visible_slots_add_readings_to_the_actual_layout() {
        use super::super::super::taskbar_draw::Look;
        use super::super::{Geometry, lay_out_within, rooms};
        use crate::settings::{TaskbarPlace, TaskbarStyle};
        use argus_view_logic::taskbar_layout::{Cell, Fonts, Group};

        struct Font;
        impl Fonts for Font {
            fn width(&self, text: &str, _: i32, _: bool) -> i32 {
                text.chars().count() as i32 * 10
            }
            fn cap(&self, size: i32) -> f32 {
                size as f32
            }
        }
        let look = Look {
            style: TaskbarStyle::Labels,
            rows: 1,
            ..Default::default()
        };
        let groups: Vec<Group> = (0..4)
            .map(|i| Group {
                cells: vec![Cell {
                    label: "CPU".into(),
                    key: format!("core{i}"),
                    value: "60.0%".into(),
                    widest: "100.0%".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        let parts = Parts {
            buttons: Some([12, 0, 500, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(parts),
            own_slots: Vec::new(),
        };
        let host = HostKey {
            hwnd: 1,
            scale_bits: 1.0f32.to_bits(),
            bar: plain.bar,
        };
        let layout_cut = |geometry: &Geometry| {
            let room = rooms(geometry, TaskbarPlace::Tray)
                .into_iter()
                .find(|room| room.at_end)
                .expect("tray room");
            let room = room.end - room.start;
            lay_out_within(&groups, 48, 1., look, &Font, None, room)
                .cut
                .len()
        };
        let plain_cut = layout_cut(&plain);
        assert!(plain_cut > 0, "plain layout must cut some readings");
        let observation_at = |cut, plain_cut, at| Observation {
            enabled: true,
            eligible: true,
            host,
            fresh_age: Some(Duration::from_millis(200)),
            bar: plain.bar,
            parts,
            own_used: cut < plain_cut,
            cut,
            plain_cut,
            preferred_tray: true,
            need_width: Some(0),
            ordinary: None,
            monitor: Some([600, 0, 840, 48]),
            display: [0, 0, 1920, 1080],
            now: at,
            tray: TrayRead::default(),
            ticket: next_ticket(),
        };
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, [850, 0, 1150, 48]);
        let mut reserve = Reserve::new(Box::new(fake));
        step(&mut reserve, observation_at(plain_cut, plain_cut, now()));
        assert_eq!(reserve.slots.len(), 1);
        // Next observation confirms the visible own-GUID rectangle.
        step(&mut reserve, observation_at(plain_cut, plain_cut, now()));
        let slot_rects = reserve.rects_for(host);
        assert_eq!(slot_rects[0], [850, 0, 1150, 48]);
        let with_slot = Geometry {
            own_slots: slot_rects,
            ..plain
        };
        let slot_cut = layout_cut(&with_slot);
        assert!(
            slot_cut < plain_cut,
            "own slot must show more readings: plain {plain_cut}, slot {slot_cut}"
        );
        step(
            &mut reserve,
            observation_at(
                slot_cut,
                plain_cut,
                now() + SETTLE + Duration::from_millis(1),
            ),
        );
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.active());
        assert!(!fake_of(&reserve).icons.is_empty());
    }

    #[test]
    fn zero_space_hidden_layout_can_start_and_use_an_own_slot() {
        use super::super::super::taskbar_draw::Look;
        use super::super::{Geometry, lay_out_within, rooms};
        use crate::settings::{TaskbarPlace, TaskbarStyle};
        use argus_view_logic::taskbar_layout::{Cell, Fonts, Group};

        struct Font;
        impl Fonts for Font {
            fn width(&self, text: &str, _: i32, _: bool) -> i32 {
                text.chars().count() as i32 * 10
            }
            fn cap(&self, size: i32) -> f32 {
                size as f32
            }
        }
        let look = Look {
            style: TaskbarStyle::Labels,
            rows: 1,
            ..Default::default()
        };
        let groups: Vec<Group> = (0..4)
            .map(|i| Group {
                cells: vec![Cell {
                    label: "CPU".into(),
                    key: format!("core{i}"),
                    value: "60.0%".into(),
                    widest: "100.0%".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        let parts = Parts {
            buttons: Some([12, 0, 850, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(parts),
            own_slots: Vec::new(),
        };
        let host = HostKey {
            hwnd: 1,
            scale_bits: 1.0f32.to_bits(),
            bar: plain.bar,
        };
        let all_cut = groups.len();
        let observation_at = |cut, plain_cut, at| Observation {
            enabled: true,
            eligible: true,
            host,
            fresh_age: Some(Duration::from_millis(200)),
            bar: plain.bar,
            parts,
            own_used: cut < plain_cut,
            cut,
            plain_cut,
            preferred_tray: true,
            need_width: Some(0),
            ordinary: None,
            monitor: None,
            display: [0, 0, 1920, 1080],
            now: at,
            tray: TrayRead::default(),
            ticket: next_ticket(),
        };
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, [850, 0, 1150, 48]);
        let mut reserve = Reserve::new(Box::new(fake));
        // No room in the ordinary layout: every reading is hidden.
        step(&mut reserve, observation_at(all_cut, all_cut, now()));
        assert_eq!(reserve.slots.len(), 1);
        step(&mut reserve, observation_at(all_cut, all_cut, now()));
        let slot_rects = reserve.rects_for(host);
        assert_eq!(slot_rects[0], [850, 0, 1150, 48]);
        let with_slot = Geometry {
            own_slots: slot_rects,
            ..plain
        };
        let room = rooms(&with_slot, TaskbarPlace::Tray)
            .into_iter()
            .find(|room| room.at_end)
            .expect("tray room");
        let length = room.end - room.start;
        assert!(length > 0);
        let layout = lay_out_within(&groups, 48, 1., look, &Font, None, length);
        assert!(layout.width > 0 && layout.height > 0);
        let slot_cut = layout.cut.len();
        assert!(
            slot_cut < all_cut,
            "own slot must uncover hidden readings: hidden {all_cut}, slot {slot_cut}"
        );
        step(
            &mut reserve,
            observation_at(slot_cut, all_cut, now() + SETTLE + Duration::from_millis(1)),
        );
        assert!(reserve.active());
        assert_eq!(reserve.rects_for(host)[0], [850, 0, 1150, 48]);
    }

    #[test]
    fn stale_closed_old_sample_and_moved_slots_never_prepare_for_layout() {
        // Closed: no slot offered; ordinary layout then cleanup in observe.
        let mut reserve = active_reserve();
        let closed = Observation {
            enabled: false,
            ..observation(true, true, 2)
        };
        assert!(reserve.prepare(&closed).is_empty());
        assert!(reserve.active(), "prepare must not clean up before layout");
        reserve.observe(closed);
        pump(&mut reserve);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty() && fake.promoted.is_empty() && fake.records.is_empty());

        // Old UIA sample: stale age rejects every cached slot.
        let mut reserve = active_reserve();
        let stale = Observation {
            fresh_age: Some(MAX_SAMPLE_AGE + Duration::from_millis(1)),
            ..observation(true, true, 2)
        };
        assert!(reserve.prepare(&stale).is_empty());
        reserve.observe(stale);
        pump(&mut reserve);
        assert!(!reserve.active());
        assert!(fake_of(&reserve).promoted.is_empty());

        // Rearranged controls make the old rectangle cross the UIA boundary.
        let mut reserve = active_reserve();
        let mut crossed = observation(true, true, 2);
        crossed.parts.tray = Some([900, 0, 1200, 48]);
        assert!(reserve.prepare(&crossed).is_empty());
        reserve.observe(crossed);
        pump(&mut reserve);
        assert!(!reserve.active());
        assert!(fake_of(&reserve).icons.is_empty());

        // Moved own GUID rectangle no longer matches the cached batch.
        let mut reserve = active_reserve();
        fake_mut_of(&mut reserve).icons.insert(0, [700, 0, 750, 48]);
        let moved = observation(true, true, 2);
        assert!(reserve.prepare(&moved).is_empty());
        reserve.observe(moved);
        pump(&mut reserve);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty() && fake.records.is_empty() && fake.promoted.is_empty());
    }

    #[test]
    fn late_valid_rect_is_not_judged_on_a_layout_without_the_slot() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        fake_mut_of(&mut reserve).icons.remove(&0);
        let pending = Observation {
            now: base + Duration::from_millis(100),
            ..observation(true, true, 2)
        };
        let offered = reserve.prepare(&pending);
        assert!(offered.is_empty());
        reserve.observe(pending);
        pump(&mut reserve);
        assert_eq!(reserve.slots.len(), 1);
        assert!(fake_of(&reserve).records.contains_key(&0));

        // The icon appears late; this layout actually uses its rectangle.
        fake_mut_of(&mut reserve)
            .icons
            .insert(0, Fake::slot_rect(0));
        let used = Observation {
            now: base + Duration::from_millis(1250),
            own_used: true,
            cut: 0,
            plain_cut: 2,
            ..observation(true, true, 2)
        };
        let offered = reserve.prepare(&used);
        assert_eq!(offered[0], Fake::slot_rect(0));
        reserve.observe(used);
        pump(&mut reserve);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert!(fake_of(&reserve).records.contains_key(&0));
    }

    #[test]
    fn first_slot_without_gain_reaches_two_contiguous_slots_for_measured_need() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                need_width: Some(50),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 2);
        assert_eq!(fake_of(&reserve).icons.len(), 2);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                own_used: true,
                cut: 0,
                plain_cut: 2,
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 2);
        assert!(fake_of(&reserve).records.contains_key(&1));

        // A layout need exceeding the fixed batch limit keeps requesting
        // only while measured width still shrinks, and cleans up if none of
        // the added widths ever yields benefit.
        let mut failed = Reserve::new(Box::new(Fake::ok()));
        step(&mut failed, observation(true, true, 2));
        step(
            &mut failed,
            Observation {
                now: now() + SETTLE,
                need_width: Some(100),
                ..observation(true, true, 2)
            },
        );
        assert_eq!(failed.slots.len(), 3);
        step(
            &mut failed,
            Observation {
                now: now() + SETTLE * 2,
                need_width: Some(0),
                ..observation(true, true, 2)
            },
        );
        assert!(!failed.active());
        let fake = fake_of(&failed);
        assert!(fake.icons.is_empty() && fake.records.is_empty() && fake.promoted.is_empty());
    }

    fn worker_test_geometry() -> Geometry {
        Geometry {
            bar: [0, 0, 2400, 48],
            tray: Some([1050, 0, 2400, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([60, 0, 100, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(Parts {
                buttons: Some([100, 0, 500, 48]),
                kept: None,
                start: Some([60, 0, 100, 48]),
                widgets: None,
                tray: Some([1900, 0, 2380, 48]),
            }),
            own_slots: Vec::new(),
        }
    }

    fn worker_test_groups(count: usize) -> Vec<super::super::Group> {
        use argus_view_logic::taskbar_layout::Cell;
        (0..count)
            .map(|index| super::super::Group {
                cells: vec![Cell {
                    label: "CPU".into(),
                    key: format!("core{index}"),
                    value: "50%".into(),
                    widest: "99%".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn worker_layout_grows_beyond_eight_slots_and_tracks_large_small_settings() {
        use crate::settings::{TaskbarOffsets, ValueFormat};

        let geometry = worker_test_geometry();
        let baseline = geometry.clone();
        let large = worker_test_groups(30);
        let small = worker_test_groups(18);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let offsets = TaskbarOffsets::default();
        let base = now();
        let mut now = base;
        let mut ticket = next_ticket();
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let full = fixed_layout(&large, 2400, 48, 1., look, format, base, i32::MAX)
            .expect("full layout")
            .width;
        let (frames, need, cut, own_used) = drive_worker_layout(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert!(
            reserve.slots.len() > 8 && reserve.slots.len() <= 12,
            "full={full} slots={} frames={frames} need={need:?} cut={cut} own_used={own_used}",
            reserve.slots.len()
        );
        assert_eq!(cut, 0);
        assert!(own_used);
        assert!(
            frames < reserve.slots.len(),
            "batched rounds beat per-slot rounds"
        );
        assert!(reserve.active());

        // Reducing the readings configuration shrinks the retained slots via
        // a fresh covering ticket rather than keeping the old large batch.
        let large_count = reserve.slots.len();
        reserve.reconfigure(now);
        let small_full = fixed_layout(&small, 2400, 48, 1., look, format, now, i32::MAX)
            .expect("small layout")
            .width;
        let (_, need, cut, own_used) = drive_worker_layout(
            &mut reserve,
            &baseline,
            &geometry,
            &small,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert!(
            reserve.slots.len() < large_count,
            "small full={small_full} slots={} large={large_count} need={need:?} cut={cut} own_used={own_used}",
            reserve.slots.len()
        );
        assert_eq!(cut, 0);
        assert!(own_used);
        assert!(reserve.active());
        // The retained batch is contiguous and consists only of valid old slots.
        let rects = reserve.rects_for(reserve.attempt.unwrap().host);
        assert_eq!(rects.len(), reserve.slots.len());
        assert!(
            rects
                .windows(2)
                .all(|pair| pair[1][0].abs_diff(pair[0][2]) <= 1)
        );

        // Growing the settings again expands from the retained slots through
        // fresh covering samples, still without any fixed total cap.
        reserve.reconfigure(now);
        let (_, need, cut, own_used) = drive_worker_layout(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert!(
            reserve.slots.len() > 8,
            "regrow full={full} slots={} need={need:?} cut={cut} own_used={own_used}",
            reserve.slots.len()
        );
        assert_eq!(cut, 0);
        assert!(own_used);
        assert!(reserve.active());
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn worker_bad_batch_without_need_pauses_on_pre_expansion_demand() {
        use crate::settings::{TaskbarOffsets, ValueFormat};

        let geometry = worker_test_geometry();
        let baseline = geometry.clone();
        let large = worker_test_groups(30);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let offsets = TaskbarOffsets::default();
        let mut now = now();
        let mut ticket = next_ticket();
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let pre_need = start_worker_expansion(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert_eq!(reserve.slots.len(), 9);

        // The covering sample never arrives: stale-ticket Worker frames have
        // no prepared slots and therefore need_width None. After the bounded
        // deadline the unconfirmed batch rolls back with need None.
        let stale = ticket - 1;
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            stale,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert_eq!(reserve.slots.len(), 9);
        now += SETTLE;
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            stale,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(
            fake_of(&reserve).icons.keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(reserve.attempt.is_some_and(|attempt| {
            attempt.paused
                && attempt.best_len == 1
                && attempt.paused_need == Some(pre_need)
                && attempt.last_need == Some(pre_need)
        }));

        // Once cleanup's covering ticket arrives, the real layout again
        // reports a positive gap, which must not retry the same expansion.
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        ticket = next_ticket();
        reserve.refresh_requested(ticket);
        now += SETTLE;
        let adds = add_calls(&reserve);
        let (slots, need, _, own_used) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            ticket,
        );
        assert_eq!(slots.len(), 1);
        assert_eq!(need, Some(pre_need));
        assert!(own_used);
        assert_eq!(add_calls(&reserve), adds);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.paused));
        assert!(reserve.active());

        // An explicit configuration/readings change still resumes growth.
        reserve.reconfigure(now);
        let (_, _, cut, own_used) = drive_worker_layout(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert!(reserve.slots.len() > 8);
        assert_eq!(cut, 0);
        assert!(own_used);
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn worker_reconfigure_during_unconfirmed_expansion_keeps_validated_baseline() {
        use crate::settings::{TaskbarOffsets, ValueFormat};

        let geometry = worker_test_geometry();
        let baseline = geometry.clone();
        let large = worker_test_groups(30);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let offsets = TaskbarOffsets::default();
        let mut now = now();
        let mut ticket = next_ticket();
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let _ = start_worker_expansion(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert_eq!(reserve.slots.len(), 9);

        // Reconfigure between expansion and its covering sample: the eight
        // new unvalidated slots must not become best_len.
        reserve.reconfigure(now);
        assert_eq!(reserve.slots.len(), 9);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.best_len == 1));
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        let covering = next_ticket();
        reserve.refresh_requested(covering);
        // Make a newly expanded slot invalid by overlapping the validated one.
        fake_mut_of(&mut reserve)
            .icons
            .insert(1, [1050, 0, 1100, 48]);
        now += SETTLE;
        let adds = add_calls(&reserve);
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            covering,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(
            fake_of(&reserve).icons.keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(!fake_of(&reserve).records.contains_key(&1));
        assert!(reserve.attempt.is_some_and(|attempt| {
            attempt.paused && attempt.best_len == 1 && attempt.paused_need.is_none()
        }));

        // Reconfigure cleared the pre-expansion demand; an unknown pause
        // baseline stays locked even when the valid old layout needs width.
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        ticket = next_ticket();
        reserve.refresh_requested(ticket);
        now += SETTLE;
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            ticket,
        );
        assert_eq!(slots.len(), 1);
        assert!(need.is_some_and(|need| need > 0));
        assert_eq!(add_calls(&reserve), adds);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.active());

        // A later explicit change resumes growth from the retained slot.
        reserve.reconfigure(now);
        let (_, _, cut, own_used) = drive_worker_layout(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        assert!(reserve.slots.len() > 8);
        assert_eq!(cut, 0);
        assert!(own_used);
        assert!(fake_of(&reserve).records.contains_key(&0));
        assert!(!fake_of(&reserve).records.contains_key(&1));
        assert!(fake_of(&reserve).records.contains_key(&9));
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn worker_new_slot_cleanup_failures_preserve_the_validated_attempt() {
        use crate::settings::{TaskbarOffsets, ValueFormat};

        let geometry = worker_test_geometry();
        let baseline = geometry.clone();
        let large = worker_test_groups(30);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let offsets = TaskbarOffsets::default();
        let epoch = now();

        // Two transient remove failures for every new slot, then success.
        let mut now = epoch;
        let mut ticket = next_ticket();
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let pre_need = start_worker_expansion(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now,
            &mut ticket,
        );
        {
            let fake = fake_mut_of(&mut reserve);
            for slot in 1..=8 {
                fake.fail_remove_times.insert(slot, 2);
            }
            fake.icons.insert(1, [1050, 0, 1100, 48]);
        }
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            ticket,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(reserve.pending_cleanup.len(), 8);
        assert!(fake_of(&reserve).icons.len() == 9);
        assert!(reserve.attempt.is_some_and(|attempt| {
            attempt.paused && attempt.best_len == 1 && attempt.paused_need == Some(pre_need)
        }));

        for _ in 0..2 {
            assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
            ticket = next_ticket();
            reserve.refresh_requested(ticket);
            now += SETTLE;
            let (slots, need, _, _) = worker_frame(
                &mut reserve,
                &baseline,
                &geometry,
                &large,
                look,
                format,
                offsets,
                now,
                ticket,
            );
            assert!(slots.is_empty());
            assert_eq!(need, None);
            assert_eq!(reserve.slots.len(), 1);
            assert!(reserve.attempt.is_some_and(|attempt| {
                attempt.paused && attempt.best_len == 1 && attempt.paused_need == Some(pre_need)
            }));
        }
        assert!(reserve.pending_cleanup.is_empty());
        assert_eq!(
            fake_of(&reserve).icons.keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
        assert_eq!(
            fake_of(&reserve)
                .calls
                .iter()
                .filter(|call| *call == "remove:1")
                .count(),
            3,
            "two failed removals are retried to one success"
        );
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Immediate));
        ticket = next_ticket();
        reserve.refresh_requested(ticket);
        now += SETTLE;
        let adds = add_calls(&reserve);
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now,
            ticket,
        );
        assert_eq!(slots.len(), 1);
        assert_eq!(need, Some(pre_need));
        assert_eq!(add_calls(&reserve), adds);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.paused));
        assert!(reserve.active());
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());

        // Exhausting cleanup retries keeps the removed slots tracked and the
        // validated attempt recoverable for the next round.
        let mut now2 = epoch;
        let mut ticket2 = next_ticket();
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let _ = start_worker_expansion(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            &mut now2,
            &mut ticket2,
        );
        {
            let fake = fake_mut_of(&mut reserve);
            for slot in 1..=8 {
                fake.fail_remove_times.insert(slot, 100);
            }
            fake.icons.insert(1, [1050, 0, 1100, 48]);
        }
        worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now2,
            ticket2,
        );
        assert_eq!(reserve.pending_cleanup.len(), 8);
        for _ in 0..(MAX_CLEANUP_TRIES + 1) {
            if reserve.refresh_request().is_some() {
                ticket2 = next_ticket();
                reserve.refresh_requested(ticket2);
            }
            now2 += SETTLE;
            worker_frame(
                &mut reserve,
                &baseline,
                &geometry,
                &large,
                look,
                format,
                offsets,
                now2,
                ticket2,
            );
            assert_eq!(reserve.slots.len(), 1);
            assert_eq!(reserve.pending_cleanup.len(), 8);
            assert!(
                reserve
                    .attempt
                    .is_some_and(|attempt| { attempt.paused && attempt.best_len == 1 })
            );
        }
        assert!(reserve.unavailable);
        assert!(reserve.active());
        assert_eq!(fake_of(&reserve).icons.len(), 9);

        // A new round retries the still-tracked cleanup and restores the
        // validated branch instead of losing it.
        fake_mut_of(&mut reserve).fail_remove_times.clear();
        reserve.reset_round();
        if reserve.refresh_request().is_some() {
            ticket2 = next_ticket();
            reserve.refresh_requested(ticket2);
        }
        now2 += SETTLE;
        let (slots, need, _, _) = worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now2,
            ticket2,
        );
        assert!(slots.is_empty());
        assert_eq!(need, None);
        assert!(reserve.pending_cleanup.is_empty());
        assert!(!reserve.unavailable);
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(
            fake_of(&reserve).icons.keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
        assert!(reserve.attempt.is_some());
        assert!(reserve.active());
        if reserve.refresh_request().is_some() {
            ticket2 = next_ticket();
            reserve.refresh_requested(ticket2);
        }
        now2 += SETTLE;
        worker_frame(
            &mut reserve,
            &baseline,
            &geometry,
            &large,
            look,
            format,
            offsets,
            now2,
            ticket2,
        );
        assert!(reserve.active());
        assert!(fake_of(&reserve).records.contains_key(&0));
        step(&mut reserve, observation(false, true, 0));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn worker_close_exit_and_host_loss_clean_healthy_prefix_beside_failed_new_slots() {
        use crate::settings::{TaskbarOffsets, ValueFormat};
        use std::sync::atomic::{AtomicBool, Ordering};

        let geometry = worker_test_geometry();
        let baseline = geometry.clone();
        let large = worker_test_groups(30);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let offsets = TaskbarOffsets::default();
        let epoch = now();

        for trigger in 0..4 {
            let live_flag = Arc::new(AtomicBool::new(true));
            let gate = live_flag.clone();
            let live: Live = Arc::new(move || gate.load(Ordering::Acquire));
            let mut reserve = Reserve::with_live(Box::new(Fake::ok()), live);
            let mut now = epoch;
            let mut ticket = next_ticket();
            let _ = start_worker_expansion(
                &mut reserve,
                &baseline,
                &geometry,
                &large,
                look,
                format,
                offsets,
                &mut now,
                &mut ticket,
            );
            {
                let fake = fake_mut_of(&mut reserve);
                for slot in 1..=8 {
                    fake.fail_remove_times.insert(slot, 100);
                }
                fake.icons.insert(1, [1050, 0, 1100, 48]);
            }
            // Invalid moved new slot rolls the expansion back to the one
            // confirmed healthy prefix slot; its eight removals always fail.
            let (slots, need, _, _) = worker_frame(
                &mut reserve,
                &baseline,
                &geometry,
                &large,
                look,
                format,
                offsets,
                now,
                ticket,
            );
            assert!(slots.is_empty());
            assert_eq!(need, None);
            assert_eq!(reserve.slots.len(), 1);
            assert_eq!(reserve.pending_cleanup.len(), 8);
            assert!(reserve.attempt.is_some_and(|attempt| attempt.paused));
            for _ in 0..(MAX_CLEANUP_TRIES - 1) {
                if reserve.refresh_request().is_some() {
                    ticket = next_ticket();
                    reserve.refresh_requested(ticket);
                }
                now += SETTLE;
                worker_frame(
                    &mut reserve,
                    &baseline,
                    &geometry,
                    &large,
                    look,
                    format,
                    offsets,
                    now,
                    ticket,
                );
            }
            assert_eq!(reserve.slots.len(), 1);
            assert_eq!(reserve.pending_cleanup.len(), 8);
            assert!(reserve.unavailable);
            assert!(reserve.pending_cleanup.iter().all(|active| {
                active.cleanup_failures == MAX_CLEANUP_TRIES && (1..=8).contains(&active.slot)
            }));
            assert!(fake_of(&reserve).records.contains_key(&0));
            assert_eq!(
                fake_of(&reserve)
                    .calls
                    .iter()
                    .filter(|call| *call == "remove:1")
                    .count(),
                MAX_CLEANUP_TRIES as usize
            );

            match trigger {
                0 => {
                    if reserve.refresh_request().is_some() {
                        ticket = next_ticket();
                        reserve.refresh_requested(ticket);
                    }
                    now += SETTLE;
                    worker_frame_modified(
                        &mut reserve,
                        &baseline,
                        &geometry,
                        &large,
                        look,
                        format,
                        offsets,
                        now,
                        ticket,
                        |obs| obs.enabled = false,
                    );
                }
                1 => {
                    live_flag.store(false, Ordering::Release);
                    if reserve.refresh_request().is_some() {
                        ticket = next_ticket();
                        reserve.refresh_requested(ticket);
                    }
                    now += SETTLE;
                    worker_frame(
                        &mut reserve,
                        &baseline,
                        &geometry,
                        &large,
                        look,
                        format,
                        offsets,
                        now,
                        ticket,
                    );
                }
                2 => {
                    if reserve.refresh_request().is_some() {
                        ticket = next_ticket();
                        reserve.refresh_requested(ticket);
                    }
                    now += SETTLE;
                    worker_frame_modified(
                        &mut reserve,
                        &baseline,
                        &geometry,
                        &large,
                        look,
                        format,
                        offsets,
                        now,
                        ticket,
                        |obs| obs.host.hwnd = 99,
                    );
                }
                _ => reserve.release(),
            }

            // The healthy confirmed prefix is immediately removed/restored
            // while the permanently failed new slots stay tracked, with no
            // extra retry attempts reopened for them.
            assert!(reserve.slots.is_empty(), "trigger={trigger}");
            assert_eq!(reserve.pending_cleanup.len(), 8, "trigger={trigger}");
            assert!(reserve.active());
            assert!(reserve.pending_cleanup.iter().all(|active| {
                active.cleanup_failures == MAX_CLEANUP_TRIES && (1..=8).contains(&active.slot)
            }));
            let fake = fake_of(&reserve);
            assert!(!fake.icons.contains_key(&0), "trigger={trigger}");
            assert!(!fake.records.contains_key(&0), "trigger={trigger}");
            assert!(!fake.promoted.contains_key(&0), "trigger={trigger}");
            assert_eq!(
                fake.icons.keys().copied().collect::<Vec<_>>(),
                (1..=8).collect::<Vec<_>>(),
                "trigger={trigger}"
            );
            assert!(fake.records.is_empty(), "trigger={trigger}");
            assert!(fake.promoted.is_empty(), "trigger={trigger}");
            assert_eq!(
                fake.calls.iter().filter(|call| *call == "remove:0").count(),
                1,
                "healthy prefix remove must run once immediately: trigger={trigger}"
            );
            assert_eq!(
                fake.calls.iter().filter(|call| *call == "remove:1").count(),
                MAX_CLEANUP_TRIES as usize,
                "exhausted failed new slot retries stay bounded: trigger={trigger}"
            );
        }
    }

    #[test]
    fn reserve_need_width_includes_offset_and_matches_actual_layout_cut() {
        use crate::settings::{TaskbarOffsets, TaskbarPlace, ValueFormat};

        let geometry = worker_test_geometry();
        let large = worker_test_groups(30);
        let look = super::super::Look::default();
        let format = ValueFormat::default();
        let at = now();
        let full = fixed_layout(&large, 2400, 48, 1., look, format, at, i32::MAX)
            .expect("full layout")
            .width;
        let baseline_room = super::super::rooms(&geometry, TaskbarPlace::Tray)[0];
        let base_room = baseline_room.end - baseline_room.start;
        assert!(
            full > base_room && full < 1700,
            "full={full} baseline room={base_room}"
        );
        let extension = full - base_room;
        let exact_slot = [1050, 0, 1050 + extension, 48];
        let extended_slot = [1050, 0, 1050 + extension + 30, 48];
        let exact = Geometry {
            own_slots: vec![exact_slot],
            ..geometry.clone()
        };
        let no_offset = TaskbarOffsets::default();
        let offset_30 = TaskbarOffsets::default().with(TaskbarPlace::Tray, 30);
        let need = |offsets| {
            super::super::reserve_need_width(
                &large,
                48,
                1.,
                look,
                &FixedFonts,
                format,
                at,
                &super::super::WidthReserve::default(),
                super::super::own_room_width(&exact, TaskbarPlace::Tray).unwrap(),
                TaskbarPlace::Tray,
                offsets,
            )
        };
        assert_eq!(need(no_offset), Some(0));
        assert_eq!(
            need(offset_30),
            Some(30),
            "the offset consumes 30px of the exact-width room"
        );
        let obs = worker_layout_observation(
            &large,
            look,
            format,
            offset_30,
            1.,
            2400,
            48,
            &[exact_slot],
            at,
            1,
            &geometry,
            &geometry,
        );
        assert_eq!(obs.need_width, Some(30));
        assert!(obs.cut > 0, "layout at the offset still cuts readings");
        // Extending the own block by exactly the reported 30px lets the real
        // layout fit every reading at the saved offset.
        let extended = worker_layout_observation(
            &large,
            look,
            format,
            offset_30,
            1.,
            2400,
            48,
            &[extended_slot],
            at,
            2,
            &geometry,
            &geometry,
        );
        assert!(
            extended.need_width.is_some_and(|need| need <= 0),
            "extended need={:?}",
            extended.need_width
        );
        assert_eq!(extended.cut, 0);
        assert!(extended.own_used);
    }

    #[test]
    fn a_stopped_batch_does_not_allocate_more_but_keeps_checking_benefit() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        assert!(reserve.attempt.is_some_and(|attempt| !attempt.stop));
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                own_used: true,
                cut: 0,
                plain_cut: 3,
                ..observation(true, true, 3)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.attempt.is_some_and(|attempt| attempt.stop));
        let calls = fake_of(&reserve).calls.len();
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                own_used: true,
                cut: 0,
                plain_cut: 3,
                ..observation(true, true, 3)
            },
        );
        assert!(reserve.active());
        assert_eq!(fake_of(&reserve).calls.len(), calls);
        assert_eq!(reserve.slots.len(), 1);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 3,
                cut: 3,
                plain_cut: 3,
                ..observation(true, true, 3)
            },
        );
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty() && fake.records.is_empty() && fake.promoted.is_empty());
        assert!(!fake.calls.iter().any(|call| call == "add:1"));
    }

    #[test]
    fn two_contiguous_slots_are_needed_and_used_by_the_actual_layout() {
        use super::super::super::taskbar_draw::Look;
        use super::super::{Geometry, lay_out_within, rooms};
        use crate::settings::{TaskbarPlace, TaskbarStyle};
        use argus_view_logic::taskbar_layout::{Cell, Fonts, Group};

        struct Font;
        impl Fonts for Font {
            fn width(&self, text: &str, _: i32, _: bool) -> i32 {
                text.chars().count() as i32 * 30
            }
            fn cap(&self, size: i32) -> f32 {
                size as f32
            }
        }
        let look = Look {
            style: TaskbarStyle::Labels,
            rows: 1,
            ..Default::default()
        };
        let groups: Vec<Group> = (0..2)
            .map(|i| Group {
                cells: vec![Cell {
                    label: "CPU".into(),
                    key: format!("core{i}"),
                    value: "60.0%".into(),
                    widest: "100.0%".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        let parts = Parts {
            buttons: Some([12, 0, 500, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(parts),
            own_slots: Vec::new(),
        };
        let host = HostKey {
            hwnd: 1,
            scale_bits: 1.0f32.to_bits(),
            bar: plain.bar,
        };
        let cut_for = |own_slots: SlotRects| {
            let geometry = Geometry { own_slots, ..plain };
            let room = rooms(&geometry, TaskbarPlace::Tray)
                .into_iter()
                .find(|room| room.at_end)
                .expect("tray room");
            lay_out_within(&groups, 48, 1., look, &Font, None, room.end - room.start)
                .cut
                .len()
        };
        let first = [850, 0, 900, 48];
        let second = [900, 0, 1150, 48];
        let plain_cut = cut_for(Vec::new());
        let one_cut = cut_for(vec![first]);
        let both_cut = cut_for(vec![first, second]);
        assert_eq!(one_cut, plain_cut, "one slot must not fit another reading");
        assert!(both_cut < plain_cut, "two slots must show another reading");
        let observation_at = |cut, plain_cut, need_width, at| Observation {
            enabled: true,
            eligible: true,
            host,
            fresh_age: Some(Duration::from_millis(200)),
            bar: plain.bar,
            parts,
            own_used: cut < plain_cut,
            cut,
            plain_cut,
            preferred_tray: true,
            need_width,
            ordinary: None,
            monitor: Some([600, 0, 840, 48]),
            display: [0, 0, 1920, 1080],
            now: at,
            tray: TrayRead::default(),
            ticket: next_ticket(),
        };
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, first);
        fake.slot_rects.insert(1, second);
        let mut reserve = Reserve::new(Box::new(fake));
        step(
            &mut reserve,
            observation_at(plain_cut, plain_cut, Some(0), now()),
        );
        step(
            &mut reserve,
            observation_at(one_cut, plain_cut, Some(50), now() + SETTLE),
        );
        assert_eq!(reserve.slots.len(), 2);
        let offered = reserve.prepare(&observation_at(
            both_cut,
            plain_cut,
            Some(0),
            now() + SETTLE + Duration::from_millis(100),
        ));
        assert_eq!(offered[0], first);
        assert_eq!(offered[1], second);
        step(
            &mut reserve,
            observation_at(both_cut, plain_cut, Some(0), now() + SETTLE * 2),
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 2);
    }

    fn owned_item(rect: [i32; 4], kind: TrayKind, marker: Option<GUID>) -> TrayItem {
        TrayItem { rect, kind, marker }
    }

    #[test]
    fn owned_tray_matching_is_unique_marker_checked_and_protects_controls() {
        let a = slot_guid_for(0);
        let b = slot_guid_for(1);
        let other = slot_guid_for(2);
        let a_rect = [850, 10, 882, 38];
        let b_rect = [882, 10, 914, 38];
        let base = Parts {
            buttons: Some([12, 0, 120, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([850, 0, 1110, 48]),
        };
        let own = [
            OwnSlot {
                guid: Some(a),
                rect: a_rect,
            },
            OwnSlot {
                guid: Some(b),
                rect: b_rect,
            },
        ];
        let standard = || {
            vec![
                owned_item(a_rect, TrayKind::NotificationIcon, Some(a)),
                owned_item(b_rect, TrayKind::NotificationIcon, Some(b)),
                owned_item([920, 10, 952, 38], TrayKind::NotificationIcon, None),
                owned_item([1010, 0, 1110, 48], TrayKind::Clock, None),
            ]
        };
        for tree in [TrayTree::Separate, TrayTree::Merged] {
            let read = |items: Vec<TrayItem>| TrayRead {
                tree: Some(tree),
                items,
            };
            let filtered =
                exclude_owned_tray(base, &read(standard()), &own).expect("proven own leaves");
            assert_eq!(filtered.tray, Some([920, 0, 1110, 48]));
            // The normal geometry keeps every control, including our own
            // visible placeholders.
            assert_eq!(base.tray, Some([850, 0, 1110, 48]));
            // A unique full-rectangle match works without a dedicated marker.
            let unmarked = standard()
                .into_iter()
                .map(|mut item| {
                    item.marker = None;
                    item
                })
                .collect();
            assert_eq!(
                exclude_owned_tray(base, &read(unmarked), &own)
                    .expect("unique rectangle match")
                    .tray,
                Some([920, 0, 1110, 48])
            );
            // Duplicate candidate, non-owned marker at an own rectangle,
            // container/clock/overflow occupying an own rectangle and a moved
            // own icon all fall back immediately.
            let mut duplicate = standard();
            duplicate.push(owned_item(a_rect, TrayKind::NotificationIcon, None));
            assert_eq!(
                exclude_owned_tray(base, &read(duplicate), &own),
                Err(TrayGap::Conflict)
            );
            let mut crossed = standard();
            crossed[1].marker = Some(other);
            assert_eq!(
                exclude_owned_tray(base, &read(crossed), &own),
                Err(TrayGap::Conflict)
            );
            for kind in [
                TrayKind::Container,
                TrayKind::Clock,
                TrayKind::Overflow,
                TrayKind::Other,
            ] {
                let mut occupied = standard();
                occupied[0].kind = kind;
                assert_eq!(
                    exclude_owned_tray(base, &read(occupied), &own),
                    Err(TrayGap::Conflict),
                    "{kind:?} must stay protected"
                );
            }
            // A missing own leaf is pending, not a confirmed conflict, so the
            // caller may retry within its bounded deadline.
            let mut missing = standard();
            missing.remove(1);
            assert_eq!(
                exclude_owned_tray(base, &read(missing), &own),
                Err(TrayGap::Pending)
            );
            let mut moved = standard();
            moved[0].rect = [849, 10, 881, 38];
            assert_eq!(
                exclude_owned_tray(base, &read(moved), &own),
                Err(TrayGap::Conflict)
            );
            // A foreign icon overlapping an own rectangle is a confirmed
            // conflict and falls back at once.
            let mut sandwiched = standard();
            sandwiched.push(owned_item(
                [860, 10, 892, 38],
                TrayKind::NotificationIcon,
                None,
            ));
            assert_eq!(
                exclude_owned_tray(base, &read(sandwiched), &own),
                Err(TrayGap::Conflict)
            );
            let mut rounded = own;
            rounded[0].rect[2] -= 1;
            let matched = exclude_owned_tray_detailed(base, &read(standard()), &rounded)
                .expect("internal join is covered by two independently owned leaves");
            assert_eq!(matched.owned, vec![a_rect, b_rect]);
            assert_eq!(
                exclude_owned_tray(base, &read(standard()), &rounded[..1]),
                Err(TrayGap::Conflict)
            );
            let mut foreign_join = standard();
            foreign_join[0].marker = Some(other);
            assert_eq!(
                exclude_owned_tray(base, &read(foreign_join), &rounded),
                Err(TrayGap::Conflict)
            );
            // Clock and overflow stay protected even when no other icon does.
            let protected = read(vec![
                owned_item(a_rect, TrayKind::NotificationIcon, Some(a)),
                owned_item(b_rect, TrayKind::NotificationIcon, Some(b)),
                owned_item([960, 0, 980, 48], TrayKind::Overflow, None),
                owned_item([1010, 0, 1110, 48], TrayKind::Clock, None),
            ]);
            assert_eq!(
                exclude_owned_tray(base, &protected, &own)
                    .expect("protected controls remain")
                    .tray,
                Some([960, 0, 1110, 48])
            );
        }
        // Unsupported per-item data falls back to the whole normal span.
        let fallback = exclude_owned_tray(base, &TrayRead::default(), &own).expect("fallback");
        assert_eq!(fallback.tray, base.tray);
    }

    #[test]
    fn real_separate_leaf_matches_beyond_input_site_but_system_icons_stay_protected() {
        let base = Parts {
            buttons: Some([100, 1380, 1766, 1440]),
            kept: None,
            start: Some([100, 1380, 145, 1440]),
            widgets: None,
            tray: Some([1766, 1380, 1806, 1440]),
        };
        let notify = [2086, 1380, 2126, 1440];
        let items = vec![
            owned_item([1766, 1380, 1806, 1440], TrayKind::Other, None),
            owned_item(notify, TrayKind::NotificationIcon, None),
            owned_item([2206, 1380, 2246, 1440], TrayKind::Other, None),
            owned_item([2454, 1380, 2540, 1440], TrayKind::Clock, None),
            owned_item([2545, 1380, 2560, 1440], TrayKind::Other, None),
        ];
        let read = || TrayRead {
            tree: Some(TrayTree::Separate),
            items: items.clone(),
        };
        let own = [OwnSlot {
            guid: None,
            rect: notify,
        }];
        let filtered = exclude_owned_tray(base, &read(), &own).expect("leaf notification matches");
        assert_eq!(filtered.tray, Some([1766, 1380, 2560, 1440]));
        assert_eq!(base.tray, Some([1766, 1380, 1806, 1440]));
        // SystemTrayIcon (even the Image variant), clock/overflow/show desktop
        // are never excludable at their own rectangles.
        for rect in [
            [1766, 1380, 1806, 1440],
            [2206, 1380, 2246, 1440],
            [2454, 1380, 2540, 1440],
            [2545, 1380, 2560, 1440],
        ] {
            let protected = [OwnSlot { guid: None, rect }];
            assert_eq!(
                exclude_owned_tray(base, &read(), &protected),
                Err(TrayGap::Conflict),
                "{rect:?} must stay protected"
            );
        }
    }

    #[test]
    fn failed_separate_details_keep_ordinary_boundary_and_do_not_reserve() {
        let base = Parts {
            buttons: Some([100, 1380, 1766, 1440]),
            kept: None,
            start: Some([100, 1380, 145, 1440]),
            widgets: None,
            tray: Some([1766, 1380, 1806, 1440]),
        };
        let failed = TrayRead {
            tree: Some(TrayTree::Separate),
            items: Vec::new(),
        };
        let own = [OwnSlot {
            guid: None,
            rect: [2086, 1380, 2126, 1440],
        }];
        assert_eq!(
            exclude_owned_tray(base, &failed, &own),
            Err(TrayGap::Conflict)
        );
        let obs = Observation {
            enabled: true,
            eligible: true,
            host: HostKey {
                hwnd: 1,
                scale_bits: 1.0f32.to_bits(),
                bar: [0, 1380, 2560, 1440],
            },
            fresh_age: Some(Duration::from_millis(200)),
            bar: [0, 1380, 2560, 1440],
            parts: base,
            own_used: false,
            cut: 2,
            plain_cut: 2,
            preferred_tray: true,
            need_width: Some(0),
            ordinary: None,
            monitor: None,
            display: [0, 0, 2560, 1440],
            now: now(),
            tray: failed,
            ticket: next_ticket(),
        };
        let mut fake = Fake::ok();
        fake.slot_rects.insert(0, [2086, 1380, 2126, 1440]);
        let mut reserve = Reserve::new(Box::new(fake));
        let prepared = reserve.prepare_layout(&obs);
        assert!(prepared.slots.is_empty());
        assert_eq!(prepared.parts.tray, base.tray);
        reserve.observe(obs);
        assert!(reserve.slots.is_empty());
        assert!(reserve.attempt.is_none());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn ui_owned_placeholders_show_more_only_when_proven_and_fresh() {
        use super::super::super::taskbar_draw::Look;
        use super::super::{Geometry, lay_out_within, rooms};
        use crate::settings::{TaskbarPlace, TaskbarStyle};
        use argus_view_logic::taskbar_layout::{Cell, Fonts, Group};

        struct Font;
        impl Fonts for Font {
            fn width(&self, text: &str, _: i32, _: bool) -> i32 {
                text.chars().count() as i32 * 11
            }
            fn cap(&self, size: i32) -> f32 {
                size as f32
            }
        }
        let look = Look {
            style: TaskbarStyle::Labels,
            rows: 1,
            ..Default::default()
        };
        let groups: Vec<Group> = (0..8)
            .map(|i| Group {
                cells: vec![Cell {
                    label: "CPU".into(),
                    key: format!("core{i}"),
                    value: "60%".into(),
                    widest: "100%".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        let a_rect = [850, 10, 882, 38];
        let b_rect = [882, 10, 914, 38];
        let parts = Parts {
            buttons: Some([12, 0, 120, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([850, 0, 1110, 48]),
        };
        let plain_geometry = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            clock: None,
            feeds: None,
            next_band: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            content_missing: false,
            parts: Some(parts),
            own_slots: Vec::new(),
        };
        let host = HostKey {
            hwnd: 1,
            scale_bits: 1.0f32.to_bits(),
            bar: [0, 0, 1200, 48],
        };
        let cut_for = |geometry: &Geometry| {
            let room = rooms(geometry, TaskbarPlace::Tray)
                .into_iter()
                .find(|room| room.at_end)
                .expect("tray room");
            lay_out_within(&groups, 48, 1., look, &Font, None, room.end - room.start)
                .cut
                .len()
        };
        let plain_cut = cut_for(&plain_geometry);
        assert!(plain_cut > 0, "the ordinary layout cuts a reading");
        let filtered_parts = Parts {
            tray: Some([920, 0, 1110, 48]),
            ..parts
        };
        let candidate_geometry = Geometry {
            parts: Some(filtered_parts),
            own_slots: vec![a_rect, b_rect],
            ..plain_geometry.clone()
        };
        let candidate_cut = cut_for(&candidate_geometry);
        assert!(
            candidate_cut < plain_cut,
            "proven own slots must show more: plain {plain_cut}, candidate {candidate_cut}"
        );
        assert_eq!(
            candidate_cut, 0,
            "the useful trial fits every reading: plain {plain_cut}, candidate {candidate_cut}"
        );
        assert_eq!(
            cut_for(&Geometry {
                own_slots: vec![a_rect, b_rect],
                ..plain_geometry.clone()
            }),
            plain_cut,
            "without exclusion the real layout cannot bypass the protected tray"
        );

        let a = slot_guid_for(0);
        let b = slot_guid_for(1);
        let observation = |cut, plain_cut, at, ticket, tree, items| Observation {
            enabled: true,
            eligible: true,
            host,
            fresh_age: Some(Duration::from_millis(200)),
            bar: [0, 0, 1200, 48],
            parts,
            own_used: cut < plain_cut,
            cut,
            plain_cut,
            preferred_tray: true,
            need_width: Some(if cut == plain_cut { 32 } else { 0 }),
            ordinary: None,
            monitor: None,
            display: [0, 0, 1920, 1080],
            now: at,
            tray: TrayRead {
                tree: Some(tree),
                items,
            },
            ticket,
        };
        for tree in [TrayTree::Separate, TrayTree::Merged] {
            let mut fake = Fake::ok();
            fake.slot_rects.insert(0, a_rect);
            fake.slot_rects.insert(1, b_rect);
            let mut reserve = Reserve::new(Box::new(fake));
            let start = now();
            let start_ticket = next_ticket();
            // Ordinary layout with no reserved room starts the bounded trial.
            let trustworthy = vec![owned_item([1010, 0, 1110, 48], TrayKind::Clock, None)];
            let start_obs =
                observation(plain_cut, plain_cut, start, start_ticket, tree, trustworthy);
            step(&mut reserve, start_obs);
            assert_eq!(reserve.slots.len(), 1);
            // The first slot is insufficient: its real layout cuts the same count
            // as ordinary; it stays through its settle window and the remaining
            // 32px needed width adds the second slot.
            let first_obs = observation(
                plain_cut,
                plain_cut,
                start + SETTLE,
                next_ticket(),
                tree,
                vec![
                    owned_item(a_rect, TrayKind::NotificationIcon, Some(a)),
                    owned_item([920, 10, 952, 38], TrayKind::NotificationIcon, None),
                    owned_item([1010, 0, 1110, 48], TrayKind::Clock, None),
                ],
            );
            let first_obs = Observation {
                need_width: Some(32),
                ..first_obs
            };
            step(&mut reserve, first_obs);
            assert_eq!(reserve.slots.len(), 2);
            // Both own leaves also appear in UIA input; only the proven A/B
            // leaves are excluded and the real layout shows more readings.
            let items = || {
                vec![
                    owned_item(a_rect, TrayKind::NotificationIcon, Some(a)),
                    owned_item(b_rect, TrayKind::NotificationIcon, Some(b)),
                    owned_item([920, 10, 952, 38], TrayKind::NotificationIcon, None),
                    owned_item([1010, 0, 1110, 48], TrayKind::Clock, None),
                ]
            };
            let second_obs = observation(
                candidate_cut,
                plain_cut,
                start + SETTLE * 2,
                next_ticket(),
                tree,
                items(),
            );
            let prepared = reserve.prepare_layout(&second_obs);
            assert_eq!(prepared.slots[0], a_rect);
            assert_eq!(prepared.slots[1], b_rect);
            assert_eq!(prepared.parts.tray, Some([920, 0, 1110, 48]));
            assert_eq!(second_obs.parts.tray, Some([850, 0, 1110, 48]));
            reserve.observe(second_obs);
            pump(&mut reserve);
            assert!(reserve.active());
            assert_eq!(reserve.slots.len(), 2);
        }
    }

    #[test]
    fn mutated_placeholders_require_a_covering_refresh_ticket_not_a_new_timestamp() {
        let slot_rect = Fake::slot_rect(0);
        let guid = slot_guid_for(0);
        let obs = |at, ticket| {
            let mut obs = observation(true, true, 2);
            obs.now = at;
            obs.ticket = ticket;
            obs.monitor = None;
            obs.parts.tray = Some([950, 0, 1200, 48]);
            obs.tray = TrayRead {
                tree: Some(TrayTree::Separate),
                items: vec![
                    owned_item(slot_rect, TrayKind::NotificationIcon, Some(guid)),
                    owned_item([1100, 0, 1200, 48], TrayKind::Clock, None),
                ],
            };
            obs
        };
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        // No slots: starting the attempt mutates placeholders; the Worker
        // binds the next Reader::refresh ticket to that change.
        let start = obs(base, 10);
        let _ = reserve.prepare_layout(&start);
        reserve.observe(start);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.needs_refresh());
        let change_ticket = 11;
        reserve.refresh_requested(change_ticket);
        assert!(reserve.awaiting_enumeration());
        // Later coordinates of cached elements with a later timestamp but an
        // older ticket must not be offered to layout or clear the wait.
        let stale_time = base + Duration::from_millis(400);
        let stale = obs(stale_time, 10);
        let prepared = reserve.prepare_layout(&stale);
        assert!(prepared.slots.is_empty());
        assert_eq!(prepared.parts.tray, Some([950, 0, 1200, 48]));
        reserve.observe(stale);
        assert!(reserve.awaiting_enumeration());
        assert_eq!(reserve.slots.len(), 1, "covering ticket is still pending");
        // The same coordinates from a sample covering the change ticket are
        // accepted.
        let fresh = obs(stale_time, change_ticket);
        let prepared = reserve.prepare_layout(&fresh);
        assert_eq!(prepared.slots[0], slot_rect);
        assert_eq!(prepared.parts.tray, Some([1100, 0, 1200, 48]));
        reserve.observe(fresh);
        pump(&mut reserve);
        assert!(reserve.active());
    }

    /// A tray sample with our own notification leaf and the clock, or a
    /// variant with a confirmed conflict at the slot rectangle.
    fn slot_tray(slot: SlotId, conflict: Option<SlotId>) -> TrayRead {
        let rect = Fake::slot_rect(slot);
        let guid = slot_guid_for(slot);
        let leaf = match conflict {
            None => owned_item(rect, TrayKind::NotificationIcon, Some(guid)),
            Some(0) => owned_item(rect, TrayKind::Container, Some(guid)),
            Some(1) => owned_item(rect, TrayKind::NotificationIcon, Some(slot_guid_for(2))),
            _ => owned_item(rect, TrayKind::NotificationIcon, Some(guid)),
        };
        let mut items = vec![leaf, owned_item([1100, 0, 1200, 48], TrayKind::Clock, None)];
        if conflict == Some(2) {
            items.push(owned_item(rect, TrayKind::NotificationIcon, None));
        }
        TrayRead {
            tree: Some(TrayTree::Separate),
            items,
        }
    }

    fn slot_observation(at: Instant, ticket: u64, tray: TrayRead) -> Observation {
        let mut obs = observation(true, true, 2);
        obs.now = at;
        obs.ticket = ticket;
        obs.monitor = None;
        obs.parts.tray = Some([950, 0, 1200, 48]);
        obs.tray = tray;
        obs
    }

    #[test]
    fn same_ticket_late_leaf_is_pending_until_it_appears() {
        let slot_rect = Fake::slot_rect(0);
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        let start = slot_observation(base, 10, slot_tray(0, None));
        let _ = reserve.prepare_layout(&start);
        reserve.observe(start);
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.needs_refresh());
        let change_ticket = 11;
        reserve.refresh_requested(change_ticket);

        // The covering enumeration arrives before Explorer shows the new leaf:
        // stay active within the bounded deadline and ask for a fresh read.
        let missing = slot_observation(
            base + Duration::from_millis(100),
            change_ticket,
            TrayRead {
                tree: Some(TrayTree::Separate),
                items: vec![owned_item([1100, 0, 1200, 48], TrayKind::Clock, None)],
            },
        );
        let prepared = reserve.prepare_layout(&missing);
        assert!(prepared.slots.is_empty());
        reserve.observe(missing);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Paced));
        // A paced recheck requires a genuinely newer covering ticket; a late
        // sample carrying the older ticket is ignored.
        reserve.refresh_requested(change_ticket + 1);
        let late_stale = slot_observation(
            base + Duration::from_millis(250),
            change_ticket,
            slot_tray(0, None),
        );
        let prepared = reserve.prepare_layout(&late_stale);
        assert!(prepared.slots.is_empty());
        reserve.observe(late_stale);
        assert!(reserve.active());
        assert!(!reserve.needs_refresh());
        let late = slot_observation(
            base + Duration::from_millis(300),
            change_ticket + 1,
            slot_tray(0, None),
        );
        let prepared = reserve.prepare_layout(&late);
        assert_eq!(prepared.slots[0], slot_rect);
        assert_eq!(prepared.parts.tray, Some([1100, 0, 1200, 48]));
        reserve.observe(late);
        assert!(reserve.active());
        assert!(!reserve.needs_refresh());
    }

    #[test]
    fn confirmed_conflict_rejects_immediately_without_waiting_for_deadline() {
        for conflict in 0..=2 {
            let mut reserve = Reserve::new(Box::new(Fake::ok()));
            let base = now();
            let start = slot_observation(base, 10, slot_tray(0, None));
            let _ = reserve.prepare_layout(&start);
            reserve.observe(start);
            assert_eq!(reserve.slots.len(), 1);
            let change_ticket = 11;
            reserve.refresh_requested(change_ticket);
            // Well before the settle deadline, a duplicate, occupied type or
            // mismatched marker proves a conflict and falls back at once.
            let conflict_obs = slot_observation(
                base + Duration::from_millis(50),
                change_ticket,
                slot_tray(0, Some(conflict)),
            );
            let prepared = reserve.prepare_layout(&conflict_obs);
            assert!(prepared.slots.is_empty());
            reserve.observe(conflict_obs);
            assert!(!reserve.active(), "conflict {conflict} must fall back");
            let fake = fake_of(&reserve);
            assert!(fake.icons.is_empty());
            assert!(fake.records.is_empty());
            assert!(fake.promoted.is_empty());
        }
    }

    #[test]
    fn missing_leaf_retries_within_deadline_then_cleans_up() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        let start = slot_observation(base, 10, slot_tray(0, None));
        let _ = reserve.prepare_layout(&start);
        reserve.observe(start);
        assert_eq!(reserve.slots.len(), 1);
        let change_ticket = 11;
        reserve.refresh_requested(change_ticket);
        let missing_tray = || TrayRead {
            tree: Some(TrayTree::Separate),
            items: vec![owned_item([1100, 0, 1200, 48], TrayKind::Clock, None)],
        };
        let first = slot_observation(base, change_ticket, missing_tray());
        let prepared = reserve.prepare_layout(&first);
        assert!(prepared.slots.is_empty());
        reserve.observe(first);
        assert!(reserve.active());
        assert_eq!(reserve.refresh_request(), Some(RefreshKind::Paced));
        reserve.refresh_requested(change_ticket + 1);
        assert_eq!(reserve.refresh_request(), None);
        let before_deadline = slot_observation(
            base + SETTLE - Duration::from_millis(1),
            change_ticket,
            missing_tray(),
        );
        let prepared = reserve.prepare_layout(&before_deadline);
        assert!(prepared.slots.is_empty());
        reserve.observe(before_deadline);
        assert!(reserve.active(), "deadline not reached yet");
        assert_eq!(reserve.refresh_request(), None);
        let at_deadline = slot_observation(base + SETTLE, change_ticket, missing_tray());
        let prepared = reserve.prepare_layout(&at_deadline);
        assert!(prepared.slots.is_empty());
        reserve.observe(at_deadline);
        assert!(!reserve.active(), "deadline must fall back and clean up");
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn old_host_ticket_never_covers_a_change_and_stale_host_cleans_up() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        let base = now();
        let start = slot_observation(base, 10, slot_tray(0, None));
        let _ = reserve.prepare_layout(&start);
        reserve.observe(start);
        assert_eq!(reserve.slots.len(), 1);
        let change_ticket = 11;
        reserve.refresh_requested(change_ticket);
        // A sample for another host window with a covering ticket must not
        // complete this host's change; observing it cleans up the old host.
        let mut other = slot_observation(
            base + Duration::from_millis(50),
            change_ticket,
            slot_tray(0, None),
        );
        other.host.hwnd = 2;
        let prepared = reserve.prepare_layout(&other);
        assert!(prepared.slots.is_empty());
        reserve.observe(other);
        pump(&mut reserve);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn switching_off_or_closing_during_add_or_key_wait_aborts_before_promotion() {
        for flip_on_add in [true, false] {
            let gate = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let mut fake = Fake::ok();
            fake.gate = Some(gate.clone());
            fake.flip_on_add = flip_on_add;
            fake.flip_on_wait = !flip_on_add;
            let live = gate.clone();
            let mut reserve = Reserve::with_live(
                Box::new(fake),
                Arc::new(move || live.load(std::sync::atomic::Ordering::Acquire)),
            );
            step(&mut reserve, observation(true, true, 2));
            assert!(!reserve.active(), "flip_on_add={flip_on_add}");
            let fake = fake_of(&reserve);
            assert!(fake.icons.is_empty(), "flip_on_add={flip_on_add}");
            assert!(fake.records.is_empty(), "flip_on_add={flip_on_add}");
            assert!(fake.promoted.is_empty(), "flip_on_add={flip_on_add}");
            assert!(fake.calls.iter().any(|call| call == "add:0"));
            assert!(fake.calls.iter().any(|call| call == "remove:0"));
            assert!(
                !fake
                    .calls
                    .iter()
                    .any(|call| call == "save:0" || call == "write:0"),
                "no promotion write may follow cancellation: {:?}",
                fake.calls
            );
        }
    }

    #[test]
    fn successful_add_with_key_failure_keeps_tracking_until_first_remove_retry_succeeds() {
        let mut fake = Fake::ok();
        fake.fail_wait_key = true;
        fake.fail_remove_once = Some(0);
        let mut reserve = Reserve::new(Box::new(fake));
        step(&mut reserve, observation(true, true, 2));
        assert!(reserve.active());
        assert_eq!(reserve.pending_cleanup.len(), 1);
        let fake = fake_of(&reserve);
        assert_eq!(fake.icons.len(), 1);
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(
            !fake
                .calls
                .iter()
                .any(|call| call == "save:0" || call == "write:0")
        );

        step(&mut reserve, observation(false, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
        assert_eq!(
            fake.calls.iter().filter(|call| *call == "remove:0").count(),
            2
        );
    }

    #[test]
    fn save_record_failure_after_add_keeps_tracking_until_removed() {
        let mut fake = Fake::ok();
        fake.fail_save = true;
        fake.fail_remove_once = Some(0);
        let mut reserve = Reserve::new(Box::new(fake));
        step(&mut reserve, observation(true, true, 2));
        assert!(reserve.active());
        assert_eq!(reserve.pending_cleanup.len(), 1);
        let fake = fake_of(&reserve);
        assert_eq!(fake.icons.len(), 1);
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
        assert!(fake.calls.iter().any(|call| call == "save:0"));
        assert!(!fake.calls.iter().any(|call| call == "write:0"));

        step(&mut reserve, observation(false, true, 2));
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }

    #[test]
    fn toggle_host_change_and_lock_release_restore_bounded_attempts() {
        fn add_attempts(reserve: &Reserve) -> usize {
            fake_of(reserve)
                .calls
                .iter()
                .filter(|call| *call == "add:0")
                .count()
        }
        let exhausted = || {
            let mut reserve = Reserve::new(Box::new(Fake {
                fail_add: Some(0),
                ..Fake::ok()
            }));
            for cut in 1..=4 {
                step(&mut reserve, observation(true, true, cut));
            }
            assert_eq!(add_attempts(&reserve), MAX_ATTEMPTS as usize);
            reserve
        };

        let mut reserve = exhausted();
        step(&mut reserve, observation(false, true, 1));
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(add_attempts(&reserve), MAX_ATTEMPTS as usize + 1);

        let mut reserve = exhausted();
        let moved = Observation {
            host: HostKey {
                hwnd: 2,
                ..observation(true, true, 1).host
            },
            now: now() + SETTLE,
            ..observation(true, true, 1)
        };
        step(&mut reserve, moved);
        assert_eq!(add_attempts(&reserve), MAX_ATTEMPTS as usize + 1);

        let mut reserve = exhausted();
        fake_mut_of(&mut reserve).available = false;
        step(&mut reserve, observation(true, true, 1));
        fake_mut_of(&mut reserve).available = true;
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(add_attempts(&reserve), MAX_ATTEMPTS as usize + 1);

        let mut reserve = exhausted();
        reserve.reset_round();
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(add_attempts(&reserve), MAX_ATTEMPTS as usize + 1);
    }

    #[test]
    fn recovery_failures_are_bounded_per_round_and_retry_after_toggle_or_lock_release() {
        fn recover_calls(reserve: &Reserve) -> usize {
            fake_of(reserve)
                .calls
                .iter()
                .filter(|call| *call == "recover")
                .count()
        }
        let mut reserve = Reserve::new(Box::new(Fake {
            recover_error: true,
            ..Fake::ok()
        }));
        for cut in 1..=5 {
            step(&mut reserve, observation(true, true, cut));
        }
        assert_eq!(recover_calls(&reserve), MAX_ATTEMPTS as usize);
        step(&mut reserve, observation(false, true, 1));
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(recover_calls(&reserve), MAX_ATTEMPTS as usize + 1);

        let mut reserve = Reserve::new(Box::new(Fake {
            recover_error: true,
            ..Fake::ok()
        }));
        fake_mut_of(&mut reserve).available = false;
        for cut in 1..=5 {
            step(&mut reserve, observation(true, true, cut));
        }
        assert_eq!(recover_calls(&reserve), 0);
        fake_mut_of(&mut reserve).available = true;
        step(&mut reserve, observation(true, true, 1));
        assert_eq!(recover_calls(&reserve), 1);
    }

    #[test]
    fn fast_off_on_epoch_change_cancels_the_old_attempt_until_the_next_round() {
        use std::sync::atomic::{AtomicU64, Ordering};
        for bump_on_add in [true, false] {
            let current = Arc::new(AtomicU64::new(1));
            let bound = Arc::new(AtomicU64::new(1));
            let mut fake = Fake::ok();
            fake.epoch = Some((current.clone(), bound.clone()));
            fake.bump_epoch_on_add = bump_on_add;
            fake.bump_epoch_on_wait = !bump_on_add;
            let live = {
                let current = current.clone();
                let bound = bound.clone();
                Arc::new(move || current.load(Ordering::Acquire) == bound.load(Ordering::Acquire))
            };
            let mut reserve = Reserve::with_live(Box::new(fake), live);
            step(&mut reserve, observation(true, true, 2));
            assert!(!reserve.active(), "bump_on_add={bump_on_add}");
            let fake = fake_of(&reserve);
            assert!(fake.icons.is_empty());
            assert!(fake.records.is_empty());
            assert!(fake.promoted.is_empty());
            assert!(fake.calls.iter().any(|call| call == "add:0"));
            assert!(fake.calls.iter().any(|call| call == "remove:0"));
            assert!(
                !fake
                    .calls
                    .iter()
                    .any(|call| call == "save:0" || call == "write:0")
            );

            // The next worker refresh rebinds the gate epoch and starts fresh.
            bound.store(current.load(Ordering::Acquire), Ordering::Release);
            reserve.reset_round();
            step(&mut reserve, observation(true, true, 2));
            assert!(reserve.active(), "bump_on_add={bump_on_add}");
            let fake = fake_of(&reserve);
            assert_eq!(fake.icons.len(), 1);
            assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(1)));
        }
    }

    #[test]
    fn own_slots_after_a_protected_chevron_never_cover_it_and_only_their_block_may_hold_the_monitor()
     {
        let chevron = [1100, 0, 1140, 48];
        let own = [1140, 0, 1180, 48];
        let other = [1180, 0, 1220, 48];
        let clock = [1250, 0, 1290, 48];
        let parts = Parts {
            buttons: Some([12, 0, 500, 48]),
            kept: None,
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1100, 0, 1290, 48]),
        };
        let mut obs = observation(true, true, 2);
        obs.bar = [0, 0, 1300, 48];
        obs.host.bar = obs.bar;
        obs.display = [0, 0, 1600, 900];
        obs.parts = parts;
        obs.monitor = Some(own);
        let controls = [chevron, other, clock];
        // The slot sits right of the protected show-hidden button and left
        // of the next real notification icon: valid, and a monitor wholly
        // inside that own block is valid.
        assert!(geometry_ok(&obs, &parts, &controls, &[own]));
        obs.monitor = Some([1142, 0, 1178, 48]);
        assert!(geometry_ok(&obs, &parts, &controls, &[own]));
        // Covering the protected chevron or a real notification icon is
        // refused even if the own rectangle itself is valid.
        obs.monitor = Some([1120, 0, 1180, 48]);
        assert!(!geometry_ok(&obs, &parts, &controls, &[own]));
        obs.monitor = Some([1160, 0, 1220, 48]);
        assert!(!geometry_ok(&obs, &parts, &controls, &[own]));
        // An unowned gap between protected controls is not free space.
        obs.monitor = Some([1222, 0, 1248, 48]);
        assert!(!geometry_ok(&obs, &parts, &controls, &[own]));
        // A slot overlapping the protected chevron or another icon is
        // refused outright, so API success alone never validates a slot.
        assert!(!geometry_ok(
            &obs,
            &parts,
            &controls,
            &[[1120, 0, 1160, 48]]
        ));
        assert!(!geometry_ok(
            &obs,
            &parts,
            &controls,
            &[[1160, 0, 1200, 48]]
        ));
    }

    #[test]
    fn kept_buttons_are_protected_without_widening_the_reserve_room() {
        let mut obs = observation(true, true, 2);
        obs.bar = [0, 0, 1300, 48];
        obs.host.bar = obs.bar;
        obs.monitor = None;
        let parts = Parts {
            buttons: Some([500, 0, 900, 48]),
            kept: Some([0, 0, 140, 48]),
            start: Some([0, 0, 48, 48]),
            widgets: None,
            tray: Some([1150, 0, 1250, 48]),
        };
        obs.parts = parts;
        let gap = [140, 0, 180, 48];
        // A slot in the gap between kept and centred buttons is still room.
        assert_eq!(usable_slot_block(&obs, &parts, &[], &[gap]), Ok(vec![gap]));
        assert_eq!(check_geometry(&obs, &parts, &[], &[gap], Some(gap)), Ok(()));
        // A slot chain over kept is clipped to the free edge instead of
        // covering the fixed buttons or widening around them.
        assert_eq!(
            usable_slot_block(&obs, &parts, &[], &[[100, 0, 180, 48]]),
            Ok(vec![gap])
        );
        assert_eq!(
            usable_slot_block(&obs, &parts, &[], &[[20, 0, 60, 48]]),
            Err("no-clear-own-slots")
        );
        assert_eq!(
            check_geometry(&obs, &parts, &[], &[[130, 0, 170, 48]], None),
            Err("own-slot-overlaps-taskbar")
        );
        assert_eq!(
            check_geometry(&obs, &parts, &[], &[gap], Some([120, 0, 180, 48])),
            Err("monitor-overlaps-control")
        );
        let outside = Parts {
            kept: Some([1260, 0, 1320, 48]),
            ..parts
        };
        assert_eq!(
            check_geometry(&obs, &outside, &[], &[], None),
            Err("invalid-kept")
        );
    }

    #[test]
    fn host_loss_cleanup_ends_tracking_without_blocking_a_new_round() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert!(reserve.active());
        fake_mut_of(&mut reserve).host_lost = true;
        step(&mut reserve, observation(true, true, 2));
        assert!(!reserve.active());
        assert!(!reserve.unavailable);
        assert!(reserve.pending_cleanup.is_empty());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());

        fake_mut_of(&mut reserve).host_lost = false;
        step(&mut reserve, observation(true, true, 2));
        assert!(reserve.active());
        assert_eq!(fake_of(&reserve).icons.len(), 1);
    }
}

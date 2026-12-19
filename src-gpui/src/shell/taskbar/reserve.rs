//! Transparent tray placeholders that ask a crowded Windows 11 taskbar for
//! a small segment beside the readings. The controller is independent of the
//! shell: production only injects the unavailable adapter until a real-shell
//! verification enables a platform adapter; tests inject a fake shell.
//!
//! The platform contract (implemented by a future shell adapter) owns its
//! dedicated GUID slots, verifies full GUID + executable path uniquely before
//! reading or writing `IsPromoted`, saves a recovery record before a write,
//! restores only the value it wrote, never deletes Explorer keys and never
//! touches normal Argus tray icons.
mod platform;

use super::parts::{Parts, TrayItem, TrayKind, TrayRead, TrayTree};
use sha2::{Digest, Sha256};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::core::GUID;

/// A small fixed set of transparent tray slots; never a rotation of batches.
pub(super) const MAX_SLOTS: u8 = 3;
/// Visible rectangles of at most [`MAX_SLOTS`] confirmed own slots.
pub(super) type SlotRects = [Option<[i32; 4]>; MAX_SLOTS as usize];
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
pub(super) fn slot_guid(identifier: &str, executable: &Path, slot: u8) -> Option<GUID> {
    if slot >= MAX_SLOTS {
        return None;
    }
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
    hash.update([slot]);
    let mut bytes: [u8; 16] = hash.finalize()[..16].try_into().expect("SHA-256 prefix");
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Some(GUID::from_u128(u128::from_be_bytes(bytes)))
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
    fn add(&mut self, slot: u8) -> Result<(), ()>;
    fn remove(&mut self, slot: u8) -> Result<(), ()>;
    fn rect(&self, slot: u8) -> Option<[i32; 4]>;
    /// The dedicated GUID this shell owns for `slot`, when known.
    fn guid(&self, _slot: u8) -> Option<GUID> {
        None
    }
    fn promoted(&mut self, slot: u8) -> Result<Promoted, ()>;
    fn save_recovery(&mut self, slot: u8, edit: Edit) -> Result<(), ()>;
    fn set_promoted(&mut self, slot: u8, value: Promoted) -> Result<(), ()>;
    fn clear_recovery(&mut self, slot: u8) -> Result<(), ()>;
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
    fn add(&mut self, _slot: u8) -> Result<(), ()> {
        Err(())
    }
    fn remove(&mut self, _slot: u8) -> Result<(), ()> {
        Err(())
    }
    fn rect(&self, _slot: u8) -> Option<[i32; 4]> {
        None
    }
    fn promoted(&mut self, _slot: u8) -> Result<Promoted, ()> {
        Err(())
    }
    fn save_recovery(&mut self, _slot: u8, _edit: Edit) -> Result<(), ()> {
        Err(())
    }
    fn set_promoted(&mut self, _slot: u8, _value: Promoted) -> Result<(), ()> {
        Err(())
    }
    fn clear_recovery(&mut self, _slot: u8) -> Result<(), ()> {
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
    /// Readings cut with the confirmed own slots in the layout.
    pub cut: usize,
    /// Readings cut by the ordinary layout with the same readings and no
    /// own slots; the difference is the benefit the slots actually gave.
    pub plain_cut: usize,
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
    next_slot: u8,
    settle_until: Instant,
    rect_deadline: Option<Instant>,
    stop: bool,
    failed_cut: Option<usize>,
    /// The bounded two-consecutive-slot trial after one slot showed no gain.
    paired_trial: bool,
}

enum SlotCheck {
    Ready {
        live: Vec<[i32; 4]>,
        parts: Parts,
    },
    /// An own slot or its notification leaf has not appeared yet; retry
    /// within the bounded deadline instead of treating it as a failure.
    Pending,
    Invalid,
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
}

/// One active own slot's identity for matching the current tray controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnSlot {
    guid: Option<GUID>,
    rect: [i32; 4],
}

struct ActiveSlot {
    slot: u8,
    edit: Option<Edit>,
    /// Only a slot whose own GUID rectangle was read fresh and passed the
    /// geometry checks this frame is offered to the Worker layout.
    rect: Option<[i32; 4]>,
}

/// Coordinates at most [`MAX_SLOTS`] dedicated placeholders and their
/// restore records; never writes while disabled, secondary, vertical or on
/// a stand-in/test taskbar.
pub(super) struct Reserve {
    shell: Box<dyn Shell>,
    recovered: bool,
    unavailable: bool,
    slots: Vec<ActiveSlot>,
    pending_cleanup: Vec<ActiveSlot>,
    attempt: Option<Attempt>,
    attempts: u32,
    cleanup_tries: u32,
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
}

impl Reserve {
    fn new(shell: Box<dyn Shell>) -> Self {
        Self {
            shell,
            recovered: false,
            unavailable: false,
            slots: Vec::new(),
            pending_cleanup: Vec::new(),
            attempt: None,
            attempts: 0,
            cleanup_tries: 0,
            prepared: None,
            host: None,
            changed: false,
            change_host: None,
            awaiting: None,
            recheck: false,
        }
    }

    /// The ordinary launch has no verified platform adapter yet: the switch
    /// makes no shell calls. The compiled Win32 adapter is reachable only
    /// through the explicit isolated verification entry.
    pub(super) fn production(identifier: &str, control: HWND) -> Self {
        match platform::adapter(identifier, control) {
            Some(shell) => {
                let mut reserve = Self::new(Box::new(shell));
                // Same test identity launch recovers durable records even when
                // the preference is off, the taskbar roomy or the monitor
                // never tries a slot.
                if reserve.shell.recover().is_ok() {
                    reserve.recovered = true;
                    reserve.mutated();
                }
                reserve
            }
            None => Self::new(Box::new(Disabled)),
        }
    }

    pub(super) fn active(&self) -> bool {
        !self.slots.is_empty() || !self.pending_cleanup.is_empty()
    }

    #[cfg(test)]
    /// The confirmed visible own-slot rectangles last accepted for the host
    /// they were checked on, for outside readers and diagnosis only: layouts
    /// must use [`Self::prepare`], which rechecks live rectangles and bounds.
    pub(super) fn rects_for(&self, host: HostKey) -> SlotRects {
        let mut rects = [None; MAX_SLOTS as usize];
        if self.attempt.is_some_and(|attempt| attempt.host == host) {
            for active in &self.slots {
                rects[active.slot as usize] = active.rect;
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
        let mut rects = [None; MAX_SLOTS as usize];
        let mut parts = obs.parts;
        let host_matches = self.attempt.is_some_and(|attempt| attempt.host == obs.host);
        let ready = if self.awaiting.is_none()
            && !self.unavailable
            && self.pending_cleanup.is_empty()
            && obs.enabled
            && obs.eligible
            && !self.slots.is_empty()
            && self.shell.available()
            && host_matches
        {
            match self.check(obs) {
                SlotCheck::Ready {
                    live,
                    parts: checked,
                } => Some((live, checked)),
                SlotCheck::Pending => {
                    self.recheck = true;
                    None
                }
                SlotCheck::Invalid => None,
            }
        } else {
            None
        };
        if let Some((live, checked)) = ready {
            self.recheck = false;
            for (active, rect) in self.slots.iter_mut().zip(&live) {
                active.rect = Some(*rect);
                rects[active.slot as usize] = Some(*rect);
            }
            parts = checked;
        }
        self.prepared = Some(rects);
        Prepared {
            slots: rects,
            parts,
        }
    }

    #[cfg(test)]
    pub(super) fn prepare(&mut self, obs: &Observation) -> SlotRects {
        self.prepare_layout(obs).slots
    }

    fn check(&self, obs: &Observation) -> SlotCheck {
        if obs.fresh_age.is_none_or(|age| age > MAX_SAMPLE_AGE) {
            return SlotCheck::Invalid;
        }
        if self.awaiting.is_some() {
            return SlotCheck::Invalid;
        }
        let mut live = Vec::with_capacity(self.slots.len());
        for active in &self.slots {
            let Some(rect) = self.shell.rect(active.slot) else {
                return SlotCheck::Pending;
            };
            live.push(rect);
        }
        for (active, rect) in self.slots.iter().zip(&live) {
            if active.rect.is_some_and(|stored| stored != *rect) {
                return SlotCheck::Invalid;
            }
        }
        let mut own = Vec::with_capacity(self.slots.len());
        for (active, rect) in self.slots.iter().zip(&live) {
            own.push(OwnSlot {
                guid: self.shell.guid(active.slot),
                rect: *rect,
            });
        }
        let parts = match exclude_owned_tray(obs.parts, &obs.tray, &own) {
            Ok(parts) => parts,
            Err(TrayGap::Pending) => return SlotCheck::Pending,
            Err(TrayGap::Conflict) => return SlotCheck::Invalid,
        };
        if !geometry_ok(obs, &parts, &live) {
            return SlotCheck::Invalid;
        }
        SlotCheck::Ready { live, parts }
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
    }

    pub(super) fn needs_refresh(&self) -> bool {
        self.changed || self.recheck
    }

    /// Binds the Worker's Reader::refresh ticket to the completed change.
    pub(super) fn refresh_requested(&mut self, ticket: u64) {
        if self.changed {
            let host = self.change_host.or(self.host);
            if let Some(host) = host {
                self.changed = false;
                self.change_host = None;
                self.awaiting = Some(Awaiting { host, ticket });
            }
        }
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

    pub(super) fn observe(&mut self, obs: Observation) {
        self.note(&obs);
        let prepared = self.prepared.take();
        self.retry_cleanup();
        if !self.pending_cleanup.is_empty() {
            self.attempt = None;
            return;
        }
        if !obs.enabled || !obs.eligible || !self.shell.available() {
            self.release_all();
            return;
        }
        if self.unavailable {
            self.release_all();
            return;
        }
        if let Some(attempt) = self.attempt
            && attempt.host != obs.host
        {
            self.abort(obs.host, obs.cut, obs.now);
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
                    self.abort(obs.host, obs.cut, obs.now);
                }
                return;
            }
            let had_rects = self.slots.iter().all(|active| active.rect.is_some());
            match self.check(&obs) {
                SlotCheck::Pending => {
                    // A placeholder or its own notification leaf has not
                    // appeared in the fresh enumeration yet: retry within
                    // the bounded deadline instead of treating it as failure.
                    let deadline = *attempt.rect_deadline.get_or_insert(obs.now + SETTLE);
                    self.attempt = Some(attempt);
                    if obs.now >= deadline {
                        self.abort(obs.host, obs.cut, obs.now);
                    } else {
                        self.recheck = true;
                    }
                    return;
                }
                SlotCheck::Invalid => {
                    // A moved or blocked own slot has already fallen back to
                    // the ordinary layout this round; clean it up now.
                    self.abort(obs.host, obs.cut, obs.now);
                    return;
                }
                SlotCheck::Ready { live, .. } => {
                    self.recheck = false;
                    for (active, rect) in self.slots.iter_mut().zip(&live) {
                        active.rect = Some(*rect);
                    }
                }
            }
            let mut current: SlotRects = [None; MAX_SLOTS as usize];
            for active in &self.slots {
                current[active.slot as usize] = active.rect;
            }
            let layout_slots = match prepared {
                Some(slots) => slots,
                None if had_rects || obs.cut < obs.plain_cut => current,
                None => [None; MAX_SLOTS as usize],
            };
            if current != layout_slots {
                // This round's cut came from a layout that did not consume
                // the same slot geometry: wait instead of judging benefit.
                let deadline = *attempt.rect_deadline.get_or_insert(obs.now + SETTLE);
                self.attempt = Some(attempt);
                if obs.now >= deadline {
                    self.abort(obs.host, obs.cut, obs.now);
                }
                return;
            }
            attempt.rect_deadline = None;
            if obs.now < attempt.settle_until {
                self.attempt = Some(attempt);
                return;
            }
            // The same readings without the own slots are the ordinary
            // layout; a slot batch that does not show more than it is torn
            // down. With one slot that showed no gain, try the bounded
            // second contiguous slot once before falling back.
            if obs.cut >= obs.plain_cut {
                if !attempt.stop
                    && self.slots.len() == 1
                    && !attempt.paired_trial
                    && attempt.next_slot < MAX_SLOTS
                {
                    let slot = attempt.next_slot;
                    attempt.next_slot = attempt.next_slot.saturating_add(1);
                    attempt.paired_trial = true;
                    attempt.settle_until = obs.now + SETTLE;
                    self.attempt = Some(attempt);
                    if !self.add_slot(slot) {
                        self.abort(obs.host, obs.cut, obs.now);
                    }
                    return;
                }
                self.abort(obs.host, obs.cut, obs.now);
                return;
            }
            if attempt.stop {
                // No more slots are allocated, but the kept batch keeps
                // proving its benefit on every settled layout.
                self.attempt = Some(attempt);
                return;
            }
            if obs.cut < attempt.last_cut {
                attempt.last_cut = obs.cut;
                if obs.cut == 0 || attempt.next_slot >= MAX_SLOTS {
                    attempt.stop = true;
                    self.attempt = Some(attempt);
                    return;
                }
                let slot = attempt.next_slot;
                attempt.next_slot = attempt.next_slot.saturating_add(1);
                attempt.settle_until = obs.now + SETTLE;
                self.attempt = Some(attempt);
                if !self.add_slot(slot) {
                    self.abort(obs.host, obs.cut, obs.now);
                }
                return;
            } else if self.slots.len() > 1 {
                // The newest slot gave no further gain: keep the smaller
                // working batch and stop adding.
                if let Some(active) = self.slots.pop() {
                    attempt.stop = true;
                    attempt.settle_until = obs.now + SETTLE;
                    self.attempt = Some(attempt);
                    if !self.cleanup_slot(&active) {
                        self.pending_cleanup.push(active);
                    }
                }
                return;
            } else {
                // One useful slot whose gain shifted with the readings: keep
                // it while the ordinary baseline is beaten.
                attempt.last_cut = obs.cut;
                self.attempt = Some(attempt);
                return;
            }
        }
        if self.slots.is_empty() {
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
            if self.attempts >= MAX_ATTEMPTS
                || !separate_details_trusted(&obs.tray)
                || !geometry_ok(&obs, &obs.parts, &[])
            {
                return;
            }
            if !self.recovered {
                if self.shell.recover().is_err() {
                    self.unavailable = true;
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
                settle_until: obs.now + SETTLE,
                rect_deadline: None,
                stop: false,
                failed_cut: None,
                paired_trial: false,
            };
            self.attempt = Some(attempt);
            if !self.add_slot(0) {
                self.abort(obs.host, obs.cut, obs.now);
            }
        }
    }

    fn retry_cleanup(&mut self) {
        if self.pending_cleanup.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending_cleanup);
        self.attempt_cleanup(pending);
    }

    fn attempt_cleanup(&mut self, pending: Vec<ActiveSlot>) -> bool {
        let mut again = Vec::new();
        for active in pending {
            if !self.cleanup_slot(&active) {
                again.push(active);
            }
        }
        if again.is_empty() {
            self.cleanup_tries = 0;
            self.pending_cleanup.clear();
            return true;
        }
        self.cleanup_tries = self.cleanup_tries.saturating_add(1);
        if self.cleanup_tries >= MAX_CLEANUP_TRIES {
            // Stop retrying a shell that will not let go; recovery on the
            // next launch retries the persisted record.
            self.unavailable = true;
            self.pending_cleanup.clear();
        } else {
            self.pending_cleanup = again;
        }
        false
    }

    fn release_all(&mut self) {
        self.attempt = None;
        self.prepared = None;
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
            settle_until: now + SETTLE,
            rect_deadline: None,
            stop: true,
            failed_cut: Some(cut),
            paired_trial: false,
        });
    }

    fn cleanup_slot(&mut self, active: &ActiveSlot) -> bool {
        let ok = cleanup_slot(self.shell.as_mut(), active);
        self.mutated();
        ok
    }

    fn add_slot(&mut self, slot: u8) -> bool {
        let ok = self.try_add_slot(slot);
        self.mutated();
        ok
    }

    fn try_add_slot(&mut self, slot: u8) -> bool {
        if self.shell.add(slot).is_err() {
            return false;
        }
        let before = match self.shell.promoted(slot) {
            Ok(value) => value,
            Err(()) => {
                let _ = self.shell.remove(slot);
                return false;
            }
        };
        let Some(edit) = edit_before(before) else {
            self.slots.push(ActiveSlot {
                slot,
                edit: None,
                rect: None,
            });
            return true;
        };
        if self.shell.save_recovery(slot, edit).is_err() {
            let _ = self.shell.remove(slot);
            return false;
        }
        if self
            .shell
            .set_promoted(slot, Promoted::Value(edit.wrote))
            .is_err()
            || self.shell.promoted(slot) != Ok(Promoted::Value(edit.wrote))
        {
            // Roll back through the same durable cleanup as normal removal:
            // a failed or uncertain restore keeps the recovery record.
            let active = ActiveSlot {
                slot,
                edit: Some(edit),
                rect: None,
            };
            if !cleanup_slot(self.shell.as_mut(), &active) {
                self.pending_cleanup.push(active);
            }
            return false;
        }
        self.slots.push(ActiveSlot {
            slot,
            edit: Some(edit),
            rect: None,
        });
        true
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
/// or foreign controls overlapping an own rectangle are `Conflict` and fall
/// back immediately. A known Separate tree whose detail read failed keeps no
/// excludable items and conflicts rather than bypassing matching. Unsupported
/// per-item trees keep the whole normal geometry (`Ok(base)`). The normal
/// `Parts` is never permanently stripped.
fn exclude_owned_tray(base: Parts, tray: &TrayRead, own: &[OwnSlot]) -> Result<Parts, TrayGap> {
    if own.is_empty() {
        return Ok(base);
    }
    if !separate_details_trusted(tray) {
        return Err(TrayGap::Conflict);
    }
    if tray.tree.is_none() {
        return Ok(base);
    }
    let mut excluded = vec![false; tray.items.len()];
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
            if let Some(guid) = slot.guid
                && item.marker == Some(guid)
                && item.rect != slot.rect
            {
                return Err(TrayGap::Conflict);
            }
            if item.rect != slot.rect {
                if overlaps(item.rect, slot.rect) {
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
    }
    if missing {
        return Err(TrayGap::Pending);
    }
    let Some(tray_span) = remaining_tray_span(&tray.items, &excluded) else {
        return Err(TrayGap::Conflict);
    };
    Ok(Parts {
        tray: Some(tray_span),
        ..base
    })
}

/// Fresh visible taskbar, tray and task-button bounds on the primary display
/// must contain every confirmed own placeholder, and neither the monitor nor
/// a placeholder may cover system controls or each other; the monitor may
/// cover only confirmed own placeholders.
fn geometry_ok(obs: &Observation, parts: &Parts, slots: &[[i32; 4]]) -> bool {
    if !obs.eligible
        || obs.bar[2] - obs.bar[0] <= obs.bar[3] - obs.bar[1]
        || !inside(obs.bar, obs.display)
    {
        return false;
    }
    if obs.fresh_age.is_none_or(|age| age > MAX_SAMPLE_AGE) {
        return false;
    }
    let Some(start) = parts
        .start
        .filter(|rect| inside(*rect, obs.bar) && inside(*rect, obs.display))
    else {
        return false;
    };
    let Some(buttons) = parts.buttons.filter(|rect| inside(*rect, obs.bar)) else {
        return false;
    };
    let Some(tray) = parts.tray.filter(|rect| inside(*rect, obs.bar)) else {
        return false;
    };
    if let Some(widgets) = parts.widgets
        && (!inside(widgets, obs.bar) || !inside(widgets, obs.display))
    {
        return false;
    }
    if !inside(buttons, obs.display) || !inside(tray, obs.display) {
        return false;
    }
    let controls = [Some(start), parts.widgets];
    let mut ordered: Vec<[i32; 4]> = slots.to_vec();
    ordered.sort_by_key(|rect| rect[0]);
    for (index, &slot) in ordered.iter().enumerate() {
        if !inside(slot, obs.bar)
            || !inside(slot, obs.display)
            || slot[2] > tray[0]
            || ordered[..index].iter().any(|other| overlaps(slot, *other))
            || overlaps(slot, buttons)
            || controls
                .into_iter()
                .flatten()
                .any(|rect| overlaps(slot, rect))
            || overlaps(slot, tray)
        {
            return false;
        }
    }
    if ordered.windows(2).any(|pair| pair[1][0] > pair[0][2] + 1) {
        return false;
    }
    if let Some(monitor) = obs.monitor
        && (!inside(monitor, obs.bar)
            || !inside(monitor, obs.display)
            || overlaps(monitor, buttons)
            || controls
                .into_iter()
                .flatten()
                .any(|rect| overlaps(monitor, rect))
            || overlaps(monitor, tray))
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::parts::TrayTree;
    use super::*;
    use std::collections::BTreeMap;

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
        assert_eq!(offered[0], Some(Fake::slot_rect(0)));
        reserve.observe(probe);
        pump(&mut reserve);
        assert!(reserve.active());
        reserve
    }

    fn parts() -> Parts {
        Parts {
            buttons: Some([100, 0, 500, 48]),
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
            cut,
            plain_cut: cut,
            monitor: Some([750, 0, 990, 48]),
            display: [0, 0, 1920, 1080],
            now: now(),
            tray: TrayRead::default(),
            ticket: next_ticket(),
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

    #[derive(Default)]
    struct Fake {
        available: bool,
        recovered: bool,
        icons: BTreeMap<u8, [i32; 4]>,
        slot_rects: BTreeMap<u8, [i32; 4]>,
        promoted: BTreeMap<u8, Promoted>,
        records: BTreeMap<u8, Edit>,
        calls: Vec<String>,
        fail_add: Option<u8>,
        fail_remove_once: Option<u8>,
        fail_promote: Option<u8>,
        fail_write_after: Option<u8>,
        fail_restore: bool,
        recover_error: bool,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                available: true,
                ..Self::default()
            }
        }
        fn slot_rect(slot: u8) -> [i32; 4] {
            let left = 950 + i32::from(slot) * 50;
            [left, 0, left + 50, 48]
        }
    }

    /// Deterministic dedicated GUIDs for slots in tests.
    fn slot_guid_for(slot: u8) -> GUID {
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
            self.available
        }
        fn recover(&mut self) -> Result<(), ()> {
            self.calls.push("recover".into());
            if self.recover_error {
                return Err(());
            }
            self.recovered = true;
            Ok(())
        }
        fn add(&mut self, slot: u8) -> Result<(), ()> {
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
            Ok(())
        }
        fn remove(&mut self, slot: u8) -> Result<(), ()> {
            self.calls.push(format!("remove:{slot}"));
            if self.fail_remove_once == Some(slot) {
                self.fail_remove_once = None;
                return Err(());
            }
            self.icons.remove(&slot);
            Ok(())
        }
        fn rect(&self, slot: u8) -> Option<[i32; 4]> {
            self.icons.get(&slot).copied()
        }
        fn guid(&self, slot: u8) -> Option<GUID> {
            (slot < MAX_SLOTS).then(|| slot_guid_for(slot))
        }
        fn promoted(&mut self, slot: u8) -> Result<Promoted, ()> {
            self.calls.push(format!("read:{slot}"));
            Ok(self
                .promoted
                .get(&slot)
                .copied()
                .unwrap_or(Promoted::Missing))
        }
        fn save_recovery(&mut self, slot: u8, edit: Edit) -> Result<(), ()> {
            self.calls.push(format!("save:{slot}"));
            self.records.insert(slot, edit);
            Ok(())
        }
        fn set_promoted(&mut self, slot: u8, value: Promoted) -> Result<(), ()> {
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
        fn clear_recovery(&mut self, slot: u8) -> Result<(), ()> {
            self.calls.push(format!("clear:{slot}"));
            self.records.remove(&slot);
            Ok(())
        }
    }

    #[test]
    fn dedicated_guids_are_distinct_and_capped() {
        let path = Path::new(r"C:\Program Files\Argus\argus.exe");
        let normal = super::super::super::tray_identity::guid("dev.argus.taskmanager", path);
        let one = slot_guid("dev.argus.taskmanager", path, 0).unwrap();
        let two = slot_guid("dev.argus.taskmanager", path, 1).unwrap();
        assert_ne!(one, normal);
        assert_ne!(one, two);
        assert_eq!(
            one,
            slot_guid(
                "dev.argus.taskmanager",
                Path::new("C:/Program Files/Argus/ARGUS.EXE"),
                0
            )
            .unwrap()
        );
        assert_ne!(
            one,
            slot_guid("dev.argus.taskmanager.other", path, 0).unwrap()
        );
        assert_ne!(
            one,
            slot_guid("dev.argus.taskmanager", Path::new(r"D:\Argus\argus.exe"), 0).unwrap()
        );
        assert!(slot_guid("dev.argus.taskmanager", path, MAX_SLOTS).is_none());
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
    fn no_benefit_tries_one_second_slot_then_cleans_every_slot_and_falls_back() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        assert_eq!(reserve.slots.len(), 1);
        let fake = fake_of(&reserve);
        assert_eq!(fake.icons.len(), 1);
        assert_eq!(fake.promoted.get(&0), Some(&Promoted::Value(1)));
        assert!(fake.records.contains_key(&0));
        // A first slot that cannot fit a reading yet gets one bounded trial
        // of a second contiguous slot.
        let after = Observation {
            now: now() + SETTLE,
            ..observation(true, true, 2)
        };
        step(&mut reserve, after);
        assert_eq!(reserve.slots.len(), 2);
        assert_eq!(fake_of(&reserve).icons.len(), 2);
        assert_eq!(
            fake_of(&reserve).promoted.get(&1),
            Some(&Promoted::Value(1))
        );
        // Two slots without gain still fall back and clean up both.
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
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
    fn real_benefit_keeps_the_smallest_working_batch_and_cleanup_restores_it() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        assert_eq!(reserve.slots.len(), 1);
        let improved = Observation {
            now: now() + SETTLE,
            plain_cut: 3,
            ..observation(true, true, 2)
        };
        step(&mut reserve, improved);
        assert_eq!(reserve.slots.len(), 2);
        let solved = Observation {
            now: now() + SETTLE * 2,
            plain_cut: 3,
            ..observation(true, true, 0)
        };
        step(&mut reserve, solved);
        assert_eq!(reserve.slots.len(), 2);
        let no_loss = Observation {
            now: now() + SETTLE * 3,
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
            fn add(&mut self, slot: u8) -> Result<(), ()> {
                self.0.add(slot)
            }
            fn remove(&mut self, _slot: u8) -> Result<(), ()> {
                Err(())
            }
            fn rect(&self, slot: u8) -> Option<[i32; 4]> {
                self.0.rect(slot)
            }
            fn promoted(&mut self, slot: u8) -> Result<Promoted, ()> {
                self.0.promoted(slot)
            }
            fn save_recovery(&mut self, slot: u8, edit: Edit) -> Result<(), ()> {
                self.0.save_recovery(slot, edit)
            }
            fn set_promoted(&mut self, slot: u8, value: Promoted) -> Result<(), ()> {
                self.0.set_promoted(slot, value)
            }
            fn clear_recovery(&mut self, slot: u8) -> Result<(), ()> {
                self.0.clear_recovery(slot)
            }
        }
        let mut reserve = Reserve::new(Box::new(Stuck(Fake::ok())));
        step(&mut reserve, observation(true, true, 2));
        for _ in 0..(MAX_CLEANUP_TRIES + 2) {
            step(&mut reserve, observation(false, true, 2));
        }
        assert!(!reserve.active());
        let shell = reserve
            .shell
            .as_any()
            .downcast_ref::<Stuck>()
            .expect("stuck shell");
        // Restore and record cleanup succeeded once and were not repeated.
        assert!(shell.0.records.is_empty());
        assert!(shell.0.promoted.is_empty());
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
        assert!(reserve.rects_for(host).iter().all(Option::is_none));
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
        assert!(!stuck.active());
        let fake = fake_of(&stuck);
        // Retries stopped, but the persisted record and promoted value stay.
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
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            feeds: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            parts: Some(parts),
            own_slots: [None; MAX_SLOTS as usize],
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
            cut,
            plain_cut,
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
        assert_eq!(slot_rects[0], Some([850, 0, 1150, 48]));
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
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            feeds: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            parts: Some(parts),
            own_slots: [None; MAX_SLOTS as usize],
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
            cut,
            plain_cut,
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
        assert_eq!(slot_rects[0], Some([850, 0, 1150, 48]));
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
        assert_eq!(reserve.rects_for(host)[0], Some([850, 0, 1150, 48]));
    }

    #[test]
    fn stale_closed_old_sample_and_moved_slots_never_prepare_for_layout() {
        // Closed: no slot offered; ordinary layout then cleanup in observe.
        let mut reserve = active_reserve();
        let closed = Observation {
            enabled: false,
            ..observation(true, true, 2)
        };
        assert!(reserve.prepare(&closed).iter().all(Option::is_none));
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
        assert!(reserve.prepare(&stale).iter().all(Option::is_none));
        reserve.observe(stale);
        pump(&mut reserve);
        assert!(!reserve.active());
        assert!(fake_of(&reserve).promoted.is_empty());

        // Rearranged controls make the old rectangle cross the UIA boundary.
        let mut reserve = active_reserve();
        let mut crossed = observation(true, true, 2);
        crossed.parts.tray = Some([900, 0, 1200, 48]);
        assert!(reserve.prepare(&crossed).iter().all(Option::is_none));
        reserve.observe(crossed);
        pump(&mut reserve);
        assert!(!reserve.active());
        assert!(fake_of(&reserve).icons.is_empty());

        // Moved own GUID rectangle no longer matches the cached batch.
        let mut reserve = active_reserve();
        fake_mut_of(&mut reserve).icons.insert(0, [700, 0, 750, 48]);
        let moved = observation(true, true, 2);
        assert!(reserve.prepare(&moved).iter().all(Option::is_none));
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
        assert!(offered.iter().all(Option::is_none));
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
            cut: 0,
            plain_cut: 2,
            ..observation(true, true, 2)
        };
        let offered = reserve.prepare(&used);
        assert_eq!(offered[0], Some(Fake::slot_rect(0)));
        reserve.observe(used);
        pump(&mut reserve);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert!(fake_of(&reserve).records.contains_key(&0));
    }

    #[test]
    fn first_slot_without_gain_tries_two_contiguous_slots_and_falls_back_when_they_fail() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 2));
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                ..observation(true, true, 2)
            },
        );
        assert_eq!(reserve.slots.len(), 2);
        assert_eq!(fake_of(&reserve).icons.len(), 2);
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
                cut: 0,
                plain_cut: 2,
                ..observation(true, true, 2)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 2);
        assert!(fake_of(&reserve).records.contains_key(&1));

        let mut failed = Reserve::new(Box::new(Fake::ok()));
        step(&mut failed, observation(true, true, 2));
        step(
            &mut failed,
            Observation {
                now: now() + SETTLE,
                ..observation(true, true, 2)
            },
        );
        assert_eq!(failed.slots.len(), 2);
        step(
            &mut failed,
            Observation {
                now: now() + SETTLE * 2,
                ..observation(true, true, 2)
            },
        );
        assert!(!failed.active());
        let fake = fake_of(&failed);
        assert!(fake.icons.is_empty() && fake.records.is_empty() && fake.promoted.is_empty());
    }

    #[test]
    fn a_stopped_batch_does_not_allocate_more_but_keeps_checking_benefit() {
        let mut reserve = Reserve::new(Box::new(Fake::ok()));
        step(&mut reserve, observation(true, true, 3));
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE,
                cut: 0,
                plain_cut: 3,
                ..observation(true, true, 3)
            },
        );
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        let calls = fake_of(&reserve).calls.len();
        step(
            &mut reserve,
            Observation {
                now: now() + SETTLE * 2,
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
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([1150, 0, 1200, 48]),
        };
        let plain = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            feeds: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            parts: Some(parts),
            own_slots: [None; MAX_SLOTS as usize],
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
        let plain_cut = cut_for([None, None, None]);
        let one_cut = cut_for([Some(first), None, None]);
        let both_cut = cut_for([Some(first), Some(second), None]);
        assert_eq!(one_cut, plain_cut, "one slot must not fit another reading");
        assert!(both_cut < plain_cut, "two slots must show another reading");
        let observation_at = |cut, plain_cut, at| Observation {
            enabled: true,
            eligible: true,
            host,
            fresh_age: Some(Duration::from_millis(200)),
            bar: plain.bar,
            parts,
            cut,
            plain_cut,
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
        step(&mut reserve, observation_at(plain_cut, plain_cut, now()));
        step(
            &mut reserve,
            observation_at(one_cut, plain_cut, now() + SETTLE),
        );
        assert_eq!(reserve.slots.len(), 2);
        let offered = reserve.prepare(&observation_at(
            both_cut,
            plain_cut,
            now() + SETTLE + Duration::from_millis(100),
        ));
        assert_eq!(offered[0], Some(first));
        assert_eq!(offered[1], Some(second));
        step(
            &mut reserve,
            observation_at(both_cut, plain_cut, now() + SETTLE * 2),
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
            cut: 2,
            plain_cut: 2,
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
        assert!(prepared.slots.iter().all(Option::is_none));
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
            start: Some([12, 0, 57, 48]),
            widgets: None,
            tray: Some([850, 0, 1110, 48]),
        };
        let plain_geometry = Geometry {
            bar: [0, 0, 1200, 48],
            tray: Some([850, 0, 1200, 48]),
            feeds: None,
            classic_buttons: None,
            windows11: true,
            centred: false,
            widgets: false,
            start: Some([12, 0, 57, 48]),
            leading: None,
            scale: 1.,
            content: None,
            parts: Some(parts),
            own_slots: [None; MAX_SLOTS as usize],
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
            own_slots: [Some(a_rect), Some(b_rect), None],
            ..plain_geometry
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
                own_slots: [Some(a_rect), Some(b_rect), None],
                ..plain_geometry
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
            cut,
            plain_cut,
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
            // First slot is insufficient: its real layout cuts the same count
            // as ordinary; it stays through its settle window and adds the
            // bounded second slot.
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
            assert_eq!(prepared.slots[0], Some(a_rect));
            assert_eq!(prepared.slots[1], Some(b_rect));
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
        assert!(prepared.slots.iter().all(Option::is_none));
        assert_eq!(prepared.parts.tray, Some([950, 0, 1200, 48]));
        reserve.observe(stale);
        assert!(reserve.awaiting_enumeration());
        assert_eq!(reserve.slots.len(), 1, "covering ticket is still pending");
        // The same coordinates from a sample covering the change ticket are
        // accepted.
        let fresh = obs(stale_time, change_ticket);
        let prepared = reserve.prepare_layout(&fresh);
        assert_eq!(prepared.slots[0], Some(slot_rect));
        assert_eq!(prepared.parts.tray, Some([1100, 0, 1200, 48]));
        reserve.observe(fresh);
        pump(&mut reserve);
        assert!(reserve.active());
    }

    /// A tray sample with our own notification leaf and the clock, or a
    /// variant with a confirmed conflict at the slot rectangle.
    fn slot_tray(slot: u8, conflict: Option<u8>) -> TrayRead {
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
        assert!(prepared.slots.iter().all(Option::is_none));
        reserve.observe(missing);
        assert!(reserve.active());
        assert_eq!(reserve.slots.len(), 1);
        assert!(reserve.needs_refresh());
        // Even if a recheck request is issued, a late leaf arriving on the
        // same covering ticket is still accepted.
        reserve.refresh_requested(change_ticket + 1);
        let late = slot_observation(
            base + Duration::from_millis(250),
            change_ticket,
            slot_tray(0, None),
        );
        let prepared = reserve.prepare_layout(&late);
        assert_eq!(prepared.slots[0], Some(slot_rect));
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
            assert!(prepared.slots.iter().all(Option::is_none));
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
        assert!(prepared.slots.iter().all(Option::is_none));
        reserve.observe(first);
        assert!(reserve.active());
        assert!(reserve.needs_refresh());
        reserve.refresh_requested(change_ticket + 1);
        let before_deadline = slot_observation(
            base + SETTLE - Duration::from_millis(1),
            change_ticket,
            missing_tray(),
        );
        let prepared = reserve.prepare_layout(&before_deadline);
        assert!(prepared.slots.iter().all(Option::is_none));
        reserve.observe(before_deadline);
        assert!(reserve.active(), "deadline not reached yet");
        let at_deadline = slot_observation(base + SETTLE, change_ticket, missing_tray());
        let prepared = reserve.prepare_layout(&at_deadline);
        assert!(prepared.slots.iter().all(Option::is_none));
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
        assert!(prepared.slots.iter().all(Option::is_none));
        reserve.observe(other);
        pump(&mut reserve);
        assert!(!reserve.active());
        let fake = fake_of(&reserve);
        assert!(fake.icons.is_empty());
        assert!(fake.records.is_empty());
        assert!(fake.promoted.is_empty());
    }
}

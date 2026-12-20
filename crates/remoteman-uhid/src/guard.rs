//! Deadman held-input lease guard and per-chord pointer ownership guard.
//!
//! Models the Windows HID driver lease discipline (`windows/hid-driver/lease.h`)
//! so that stuck holds automatically tear down after [`LEASE_TIMEOUT`] and
//! relative/absolute pointer backends never hold or cross-release buttons
//! simultaneously.

use std::time::{Duration, Instant};

use remoteman_proto::input::Button;

use crate::types::PointerOwner;

/// Maximum time any key or mouse button may remain held without activity or a
/// healthy keepalive tick.
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Periodic maintenance cadence expected from the input worker.
pub const MAINTAIN_INTERVAL: Duration = Duration::from_millis(100);

/// Deadman timer for held UHID inputs (keys, consumer buttons, mouse buttons).
///
/// Only armed while at least one input is held. Once a rejection occurs while
/// inputs are held, the guard enters `release_only` mode so input activity does
/// not extend the deadline, while healthy worker keepalive ticks still renew
/// the lease; normal operation resumes only after all held inputs are released.
#[derive(Debug, Clone)]
pub struct HoldGuard {
    held_since: Option<Instant>,
    last_renewed: Option<Instant>,
    release_only: bool,
    timeout: Duration,
}

impl HoldGuard {
    /// Creates a guard with the default [`LEASE_TIMEOUT`] (2 seconds).
    pub fn new() -> Self {
        Self::with_timeout(LEASE_TIMEOUT)
    }

    /// Creates a guard with a custom expiration timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            held_since: None,
            last_renewed: None,
            release_only: false,
            timeout,
        }
    }

    /// Updates the guard after an accepted input report.
    ///
    /// - When `!any_held`: disarms the timer and clears `release_only`.
    /// - When `any_held`: arms `held_since` if needed and renews `last_renewed`
    ///   unless the guard is currently restricted to `release_only`.
    pub fn on_activity(&mut self, now: Instant, any_held: bool) {
        if !any_held {
            self.held_since = None;
            self.last_renewed = None;
            self.release_only = false;
            return;
        }
        if self.held_since.is_none() {
            self.held_since = Some(now);
        }
        if !self.release_only {
            self.last_renewed = Some(now);
        }
    }

    /// Renews the deadman lease on a healthy worker keepalive tick, including
    /// while `release_only` is active so a user holding modifiers after a
    /// refused combo does not trigger spurious device teardown.
    ///
    /// - When `!any_held`: disarms the timer and clears `release_only`.
    /// - When `any_held`: arms `held_since` if needed and renews `last_renewed`
    ///   while preserving `release_only`.
    pub fn renew_keepalive(&mut self, now: Instant, any_held: bool) {
        if !any_held {
            self.held_since = None;
            self.last_renewed = None;
            self.release_only = false;
            return;
        }
        if self.held_since.is_none() {
            self.held_since = Some(now);
        }
        self.last_renewed = Some(now);
    }

    /// Marks the guard as `release_only` if any input is currently held,
    /// without extending the existing expiration deadline.
    pub fn on_rejected_while_held(&mut self, any_held: bool) {
        if any_held {
            self.release_only = true;
        }
    }

    /// Returns `true` iff at least one input is held and the time elapsed since
    /// `last_renewed` has reached or exceeded the configured timeout.
    pub fn check_expired(&self, now: Instant, any_held: bool) -> bool {
        if !any_held {
            return false;
        }
        self.last_renewed
            .is_some_and(|renewed| now.saturating_duration_since(renewed) >= self.timeout)
    }

    /// Returns `true` when only input releases are permitted until all held
    /// state returns to neutral.
    pub fn is_release_only(&self) -> bool {
        self.release_only
    }

    /// Timestamp when the current unbroken hold began, if armed.
    pub fn held_since(&self) -> Option<Instant> {
        self.held_since
    }

    /// Timestamp of the last deadline renewal, if armed.
    pub fn last_renewed(&self) -> Option<Instant> {
        self.last_renewed
    }

    /// Configured deadman timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Disarms the guard and clears `release_only`, preserving `timeout`.
    pub fn reset(&mut self) {
        self.held_since = None;
        self.last_renewed = None;
        self.release_only = false;
    }
}

impl Default for HoldGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Routing decision produced by [`PointerChordGuard::begin_button`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerButtonDecision {
    /// Route this button edge to the chosen pointer owner.
    Route(PointerOwner),
    /// Redundant edge or unmatched release during an active chord; do not emit.
    Ignore,
}

/// Maps a protocol mouse button to its 5-bit HID button mask.
pub const fn button_bit(button: Button) -> u8 {
    match button {
        Button::Left => 1 << 0,
        Button::Right => 1 << 1,
        Button::Middle => 1 << 2,
        Button::Back => 1 << 3,
        Button::Forward => 1 << 4,
    }
}

/// Keeps every mouse button chord bound to a single [`PointerOwner`].
///
/// While any button in the 5-button mask is held:
/// - Releases for held buttons always route back to the original owner, even if
///   subsequent pointer motion or `allow_uhid_abs` transitions switched between
///   `Relative`, `AbsUhid`, and `Fallback`.
/// - Additional button presses route to the active chord owner so the relative,
///   UHID absolute, and desktop fallback pointer paths never hold buttons
///   simultaneously.
/// - Once the last held button is released (`held_mask == 0`), ownership clears
///   so the next press can follow the latest pointer target.
#[derive(Debug, Clone, Default)]
pub struct PointerChordGuard {
    owner: Option<PointerOwner>,
    held_mask: u8,
}

impl PointerChordGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves which [`PointerOwner`] must receive a button transition and
    /// updates chord state accordingly.
    pub fn begin_button(
        &mut self,
        target: PointerOwner,
        button: Button,
        down: bool,
    ) -> PointerButtonDecision {
        let bit = button_bit(button);
        if down {
            match self.owner {
                None => {
                    self.owner = Some(target);
                    self.held_mask |= bit;
                    PointerButtonDecision::Route(target)
                }
                Some(current) => {
                    if self.held_mask & bit != 0 {
                        return PointerButtonDecision::Ignore;
                    }
                    self.held_mask |= bit;
                    PointerButtonDecision::Route(current)
                }
            }
        } else {
            match self.owner {
                Some(current) => {
                    if self.held_mask & bit == 0 {
                        return PointerButtonDecision::Ignore;
                    }
                    self.held_mask &= !bit;
                    if self.held_mask == 0 {
                        self.owner = None;
                    }
                    PointerButtonDecision::Route(current)
                }
                None => PointerButtonDecision::Route(target),
            }
        }
    }

    /// Owner of the currently held button chord, if any button is down.
    pub fn owner(&self) -> Option<PointerOwner> {
        self.owner
    }

    /// 5-bit mask of currently held mouse buttons.
    pub fn held_mask(&self) -> u8 {
        self.held_mask
    }

    /// Clears chord ownership and held button bits.
    pub fn reset(&mut self) {
        self.owner = None;
        self.held_mask = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_guard_expires_only_when_held_past_timeout() {
        let mut guard = HoldGuard::new();
        let t0 = Instant::now();

        // Idle never expires.
        assert!(!guard.check_expired(t0 + Duration::from_secs(10), false));

        // Arm when first input is held.
        guard.on_activity(t0, true);
        assert_eq!(guard.held_since(), Some(t0));
        assert_eq!(guard.last_renewed(), Some(t0));
        assert!(!guard.check_expired(t0 + Duration::from_millis(1999), true));
        assert!(guard.check_expired(t0 + LEASE_TIMEOUT, true));
        assert!(!guard.check_expired(t0 + LEASE_TIMEOUT, false));

        // Renew extends the deadline while keeping held_since.
        let t1 = t0 + Duration::from_millis(1500);
        guard.on_activity(t1, true);
        assert_eq!(guard.held_since(), Some(t0));
        assert_eq!(guard.last_renewed(), Some(t1));
        assert!(!guard.check_expired(t0 + LEASE_TIMEOUT, true));
        assert!(!guard.check_expired(t1 + Duration::from_millis(1999), true));
        assert!(guard.check_expired(t1 + LEASE_TIMEOUT, true));

        // Releasing all inputs disarms the guard.
        let t2 = t1 + Duration::from_millis(500);
        guard.on_activity(t2, false);
        assert_eq!(guard.held_since(), None);
        assert_eq!(guard.last_renewed(), None);
        assert!(!guard.check_expired(t2 + Duration::from_secs(10), true));
    }

    #[test]
    fn hold_guard_release_only_blocks_renewal_until_all_released() {
        let mut guard = HoldGuard::with_timeout(Duration::from_millis(500));
        let t0 = Instant::now();

        // Rejection while idle does not enter release_only.
        guard.on_rejected_while_held(false);
        assert!(!guard.is_release_only());

        // Start a hold, then reject while held.
        guard.on_activity(t0, true);
        guard.on_rejected_while_held(true);
        assert!(guard.is_release_only());

        // Subsequent activity while still held must NOT extend the deadline.
        let t1 = t0 + Duration::from_millis(300);
        guard.on_activity(t1, true);
        assert_eq!(guard.last_renewed(), Some(t0));
        assert!(guard.is_release_only());
        assert!(!guard.check_expired(t0 + Duration::from_millis(499), true));
        assert!(guard.check_expired(t0 + Duration::from_millis(500), true));

        // Releasing everything clears release_only and disarms.
        guard.on_activity(t1 + Duration::from_millis(50), false);
        assert!(!guard.is_release_only());
        assert_eq!(guard.held_since(), None);
        assert_eq!(guard.last_renewed(), None);
    }

    #[test]
    fn hold_guard_renew_keepalive_keeps_release_only_alive_and_disarms_when_idle() {
        let mut guard = HoldGuard::new();
        let t0 = Instant::now();

        guard.on_activity(t0, true);
        guard.on_rejected_while_held(true);
        assert!(guard.is_release_only());

        // Healthy keepalive renews last_renewed past 2s without leaving release_only.
        let t1 = t0 + Duration::from_secs(1);
        guard.renew_keepalive(t1, true);
        assert!(guard.is_release_only());
        assert_eq!(guard.held_since(), Some(t0));
        assert_eq!(guard.last_renewed(), Some(t1));

        let t2 = t0 + Duration::from_secs(2);
        assert!(!guard.check_expired(t2, true));
        guard.renew_keepalive(t2, true);
        assert!(guard.is_release_only());

        let t3 = t0 + Duration::from_millis(2500);
        assert!(!guard.check_expired(t3, true));
        assert!(guard.is_release_only());

        // Without further keepalive, lease still expires 2s after last renewal.
        assert!(guard.check_expired(t2 + LEASE_TIMEOUT, true));

        // Keepalive while idle disarms and clears release_only.
        guard.renew_keepalive(t3, false);
        assert!(!guard.is_release_only());
        assert_eq!(guard.held_since(), None);
        assert_eq!(guard.last_renewed(), None);
    }

    #[test]
    fn hold_guard_reset_clears_state_and_preserves_timeout() {
        let mut guard = HoldGuard::with_timeout(Duration::from_millis(750));
        let t0 = Instant::now();
        guard.on_activity(t0, true);
        guard.on_rejected_while_held(true);

        guard.reset();
        assert!(!guard.is_release_only());
        assert_eq!(guard.held_since(), None);
        assert_eq!(guard.last_renewed(), None);
        assert_eq!(guard.timeout(), Duration::from_millis(750));
        assert!(!guard.check_expired(t0 + Duration::from_secs(5), true));
    }

    #[test]
    fn chord_guard_routes_release_to_original_owner_after_mode_switch() {
        let mut chord = PointerChordGuard::new();

        // Press Left on AbsUhid.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::AbsUhid));
        assert_eq!(chord.held_mask(), button_bit(Button::Left));

        // Switch pointer to Relative; release MUST still go to AbsUhid.
        assert_eq!(
            chord.begin_button(PointerOwner::Relative, Button::Left, false),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);

        // Next press on Relative now cleanly claims Relative.
        assert_eq!(
            chord.begin_button(PointerOwner::Relative, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::Relative));
        assert_eq!(chord.held_mask(), button_bit(Button::Left));

        // Release targeting Fallback still routes back to Relative.
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Left, false),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);
    }

    #[test]
    fn chord_guard_isolates_abs_uhid_and_fallback_across_flips() {
        let mut chord = PointerChordGuard::new();

        // Chord started on AbsUhid stays on AbsUhid even if allow_uhid_abs flips false (Fallback).
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Right, true),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Left, false),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::AbsUhid));
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Right, false),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);

        // Chord started on Fallback stays on Fallback even if allow_uhid_abs flips true (AbsUhid).
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::Fallback)
        );
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Right, true),
            PointerButtonDecision::Route(PointerOwner::Fallback)
        );
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, false),
            PointerButtonDecision::Route(PointerOwner::Fallback)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::Fallback));
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Right, false),
            PointerButtonDecision::Route(PointerOwner::Fallback)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);

        // Once released, next press cleanly claims AbsUhid.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::AbsUhid));
    }

    #[test]
    fn chord_guard_prevents_split_multi_button_holds() {
        let mut chord = PointerChordGuard::new();

        // Press Left on Relative.
        assert_eq!(
            chord.begin_button(PointerOwner::Relative, Button::Left, true),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );

        // Second button arrives targeting AbsUhid while Left is held:
        // keep the entire chord on Relative so devices never split holds.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Right, true),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::Relative));
        assert_eq!(
            chord.held_mask(),
            button_bit(Button::Left) | button_bit(Button::Right)
        );

        // Duplicate press of already-held button is ignored.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, true),
            PointerButtonDecision::Ignore
        );

        // Unheld Middle release during active chord is ignored (never cross-released).
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Middle, false),
            PointerButtonDecision::Ignore
        );

        // Releasing Left keeps Relative owner until Right is also released.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Left, false),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );
        assert_eq!(chord.owner(), Some(PointerOwner::Relative));
        assert_eq!(chord.held_mask(), button_bit(Button::Right));

        // Releasing Right finishes the chord.
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Right, false),
            PointerButtonDecision::Route(PointerOwner::Relative)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);
    }

    #[test]
    fn chord_guard_orphan_release_and_reset() {
        let mut chord = PointerChordGuard::new();

        // With no active chord, release routes to target without claiming ownership.
        assert_eq!(
            chord.begin_button(PointerOwner::AbsUhid, Button::Back, false),
            PointerButtonDecision::Route(PointerOwner::AbsUhid)
        );
        assert_eq!(
            chord.begin_button(PointerOwner::Fallback, Button::Back, false),
            PointerButtonDecision::Route(PointerOwner::Fallback)
        );
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);

        // Reset clears active state.
        chord.begin_button(PointerOwner::Relative, Button::Forward, true);
        assert_eq!(chord.owner(), Some(PointerOwner::Relative));
        chord.reset();
        assert_eq!(chord.owner(), None);
        assert_eq!(chord.held_mask(), 0);
    }
}

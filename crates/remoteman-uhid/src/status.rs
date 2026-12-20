//! Thread-safe UHID input route and counter telemetry.
//!
//! Mirrors the Windows HID status schema (`crates/remoteman-host-windows/src/hid/status.rs`):
//! only route transitions and status reads acquire the lock; hot-path report
//! counters use relaxed atomics and record event classes only, never input
//! contents.

use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};

use serde::{Deserialize, Serialize};

use crate::types::InputBackendMode;

/// Lifecycle state of the Linux UHID input route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteState {
    Idle,
    Pending,
    Active,
    Suspended,
    Fallback,
    Revoked,
    Error,
}

impl RouteState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Fallback => "fallback",
            Self::Revoked => "revoked",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for RouteState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable point-in-time snapshot of the UHID input route and counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub requested: String,
    pub active: Option<String>,
    pub state: RouteState,
    pub reason: Option<String>,
    pub uhid_mouse: u64,
    pub uhid_relative: u64,
    pub uhid_keyboard: u64,
    pub uhid_abs: u64,
    pub fallback_routed: u64,
    pub wheel_hi_res_multiplier: u8,
}

#[derive(Debug, Clone)]
struct RouteMeta {
    requested: String,
    active: Option<String>,
    state: RouteState,
    reason: Option<String>,
}

/// Lock-minimal status tracker shared across the input worker and telemetry
/// endpoints.
#[derive(Debug)]
pub struct StatusTracker {
    meta: Mutex<RouteMeta>,
    uhid_mouse: AtomicU64,
    uhid_relative: AtomicU64,
    uhid_keyboard: AtomicU64,
    uhid_abs: AtomicU64,
    fallback_routed: AtomicU64,
    wheel_hi_res_multiplier: AtomicU8,
}

impl StatusTracker {
    /// Creates a new tracker initialized to [`RouteState::Idle`] with zero
    /// counters and wheel resolution multiplier `1`.
    pub fn new(requested: InputBackendMode) -> Self {
        Self {
            meta: Mutex::new(RouteMeta {
                requested: requested.as_str().to_owned(),
                active: None,
                state: RouteState::Idle,
                reason: None,
            }),
            uhid_mouse: AtomicU64::new(0),
            uhid_relative: AtomicU64::new(0),
            uhid_keyboard: AtomicU64::new(0),
            uhid_abs: AtomicU64::new(0),
            fallback_routed: AtomicU64::new(0),
            wheel_hi_res_multiplier: AtomicU8::new(1),
        }
    }

    /// Updates the configured requested input backend mode.
    pub fn set_requested(&self, requested: InputBackendMode) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.requested = requested.as_str().to_owned();
    }

    /// Transitions the active backend label, route state, and optional reason.
    pub fn set_route(&self, active: Option<&str>, state: RouteState, reason: Option<&str>) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.active = active.map(str::to_owned);
        meta.state = state;
        meta.reason = reason.map(str::to_owned);
    }

    /// Records the currently negotiated kernel wheel resolution multiplier.
    pub fn set_multiplier(&self, mult: u8) {
        self.wheel_hi_res_multiplier.store(mult, Relaxed);
    }

    /// Increments the total UHID relative-mouse report counter.
    pub fn inc_mouse(&self) {
        self.uhid_mouse.fetch_add(1, Relaxed);
    }

    /// Increments the UHID relative pointer motion report counter.
    pub fn inc_relative(&self) {
        self.uhid_relative.fetch_add(1, Relaxed);
    }

    /// Increments the UHID keyboard/consumer report counter.
    pub fn inc_keyboard(&self) {
        self.uhid_keyboard.fetch_add(1, Relaxed);
    }

    /// Increments the UHID absolute pointer report counter.
    pub fn inc_abs(&self) {
        self.uhid_abs.fetch_add(1, Relaxed);
    }

    /// Increments the counter of events routed to the desktop fallback backend.
    pub fn inc_fallback(&self) {
        self.fallback_routed.fetch_add(1, Relaxed);
    }

    /// Resets route state to [`RouteState::Idle`] and clears all counters,
    /// preserving the requested backend mode.
    pub fn reset(&self) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.active = None;
        meta.state = RouteState::Idle;
        meta.reason = None;
        self.uhid_mouse.store(0, Relaxed);
        self.uhid_relative.store(0, Relaxed);
        self.uhid_keyboard.store(0, Relaxed);
        self.uhid_abs.store(0, Relaxed);
        self.fallback_routed.store(0, Relaxed);
        self.wheel_hi_res_multiplier.store(1, Relaxed);
    }

    /// Captures a consistent snapshot of the current route metadata and
    /// atomic counters.
    pub fn snapshot(&self) -> StatusSnapshot {
        let meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        StatusSnapshot {
            requested: meta.requested.clone(),
            active: meta.active.clone(),
            state: meta.state,
            reason: meta.reason.clone(),
            uhid_mouse: self.uhid_mouse.load(Relaxed),
            uhid_relative: self.uhid_relative.load(Relaxed),
            uhid_keyboard: self.uhid_keyboard.load(Relaxed),
            uhid_abs: self.uhid_abs.load(Relaxed),
            fallback_routed: self.fallback_routed.load(Relaxed),
            wheel_hi_res_multiplier: self.wheel_hi_res_multiplier.load(Relaxed),
        }
    }

    /// Serializes the current snapshot into JSON aligned with the host status
    /// wire schema.
    pub fn to_json(&self) -> serde_json::Value {
        let snap = self.snapshot();
        serde_json::json!({
            "requested": snap.requested,
            "active": snap.active,
            "state": snap.state,
            "reason": snap.reason,
            "uhid_mouse": snap.uhid_mouse,
            "uhid_relative": snap.uhid_relative,
            "uhid_keyboard": snap.uhid_keyboard,
            "uhid_abs": snap.uhid_abs,
            "fallback_routed": snap.fallback_routed,
            "wheel_hi_res_multiplier": snap.wheel_hi_res_multiplier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn tracker_is_send_and_sync() {
        assert_send_sync::<StatusTracker>();
    }

    #[test]
    fn initial_snapshot_and_json_schema_parity() {
        let tracker = StatusTracker::new(InputBackendMode::Auto);
        let snap = tracker.snapshot();
        assert_eq!(
            snap,
            StatusSnapshot {
                requested: "auto".into(),
                active: None,
                state: RouteState::Idle,
                reason: None,
                uhid_mouse: 0,
                uhid_relative: 0,
                uhid_keyboard: 0,
                uhid_abs: 0,
                fallback_routed: 0,
                wheel_hi_res_multiplier: 1,
            }
        );

        let json = tracker.to_json();
        let fields = json.as_object().expect("status JSON must be an object");
        let expected_keys = [
            "requested",
            "active",
            "state",
            "reason",
            "uhid_mouse",
            "uhid_relative",
            "uhid_keyboard",
            "uhid_abs",
            "fallback_routed",
            "wheel_hi_res_multiplier",
        ];
        assert_eq!(fields.len(), expected_keys.len());
        for key in expected_keys {
            assert!(fields.contains_key(key), "missing key {key}");
        }
        assert_eq!(json["requested"], "auto");
        assert!(json["active"].is_null());
        assert_eq!(json["state"], "idle");
        assert!(json["reason"].is_null());
        assert_eq!(json["wheel_hi_res_multiplier"], 1);
    }

    #[test]
    fn totals_follow_route_transitions_and_round_trip_serde() {
        let tracker = StatusTracker::new(InputBackendMode::Uhid);
        tracker.set_route(Some("uhid-hybrid"), RouteState::Active, None);
        tracker.set_multiplier(120);
        tracker.inc_mouse();
        tracker.inc_relative();
        tracker.inc_mouse();
        tracker.inc_keyboard();
        tracker.inc_fallback();

        let active_snap = tracker.snapshot();
        assert_eq!(active_snap.requested, "uhid");
        assert_eq!(active_snap.active.as_deref(), Some("uhid-hybrid"));
        assert_eq!(active_snap.state, RouteState::Active);
        assert_eq!(active_snap.reason, None);
        assert_eq!(active_snap.uhid_mouse, 2);
        assert_eq!(active_snap.uhid_relative, 1);
        assert_eq!(active_snap.uhid_keyboard, 1);
        assert_eq!(active_snap.uhid_abs, 0);
        assert_eq!(active_snap.fallback_routed, 1);
        assert_eq!(active_snap.wheel_hi_res_multiplier, 120);

        // Upgrade to uhid-full and later transition to fallback.
        tracker.set_requested(InputBackendMode::UhidFull);
        tracker.set_route(Some("uhid-full"), RouteState::Active, None);
        tracker.inc_abs();
        tracker.set_route(Some("eis"), RouteState::Fallback, Some("helper-unavailable"));
        tracker.inc_fallback();

        let json = tracker.to_json();
        let parsed: StatusSnapshot =
            serde_json::from_value(json.clone()).expect("snapshot must deserialize");
        assert_eq!(parsed, tracker.snapshot());
        assert_eq!(json["requested"], "uhid-full");
        assert_eq!(json["active"], "eis");
        assert_eq!(json["state"], "fallback");
        assert_eq!(json["reason"], "helper-unavailable");
        assert_eq!(json["uhid_abs"], 1);
        assert_eq!(json["fallback_routed"], 2);

        // Reset clears route and counters while retaining requested mode.
        tracker.reset();
        let reset_snap = tracker.snapshot();
        assert_eq!(reset_snap.requested, "uhid-full");
        assert_eq!(reset_snap.active, None);
        assert_eq!(reset_snap.state, RouteState::Idle);
        assert_eq!(reset_snap.reason, None);
        assert_eq!(reset_snap.uhid_mouse, 0);
        assert_eq!(reset_snap.uhid_relative, 0);
        assert_eq!(reset_snap.uhid_keyboard, 0);
        assert_eq!(reset_snap.uhid_abs, 0);
        assert_eq!(reset_snap.fallback_routed, 0);
        assert_eq!(reset_snap.wheel_hi_res_multiplier, 1);
    }

    #[test]
    fn route_state_serializes_kebab_case() {
        let cases = [
            (RouteState::Idle, "idle"),
            (RouteState::Pending, "pending"),
            (RouteState::Active, "active"),
            (RouteState::Suspended, "suspended"),
            (RouteState::Fallback, "fallback"),
            (RouteState::Revoked, "revoked"),
            (RouteState::Error, "error"),
        ];
        for (state, expected) in cases {
            assert_eq!(state.as_str(), expected);
            assert_eq!(serde_json::to_value(state).unwrap(), expected);
        }
    }
}

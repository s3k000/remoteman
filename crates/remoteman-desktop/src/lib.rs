//! The desktop side of a host: a virtual display for the client, a way to put its input in,
//! and the clipboard shared with it.
//! Three backends: GNOME, through Mutter's ScreenCast and RemoteDesktop D-Bus interfaces (marked
//! private by Mutter, so every call to them lives in this crate); KDE Plasma, through the
//! desktop portals and KScreen; and wlroots-style compositors (Hyprland), through their own
//! Wayland protocols and control socket. [`VirtualDisplay`] picks the one this session has.

pub mod advertise;
pub mod clipboard;
mod eis;
pub mod hyprland;
pub mod kde;
pub mod logind;
pub mod mutter;
mod wl_clipboard;
pub mod wlroots;

use std::future::Future;
use std::pin::Pin;

use anyhow::Result;
pub use mutter::Mirrored;
use remoteman_proto::control::{Placement, Side};
use remoteman_proto::input::Event;

/// A virtual monitor for the client and the session that takes its input, on whichever
/// desktop this is.
pub enum VirtualDisplay {
    Gnome(mutter::VirtualDisplay),
    Kde(kde::VirtualDisplay),
    Wlroots(wlroots::VirtualDisplay),
}

/// Where the display's picture comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Picture {
    /// A PipeWire node (Mutter's or the portal's screen cast).
    Node(u32),
    /// A Wayland output of this name, captured by the compositor's own protocol.
    Output(String),
}

/// Current display layout metadata used by the input router to decide whether
/// a single-output kernel absolute pointer device can map directly to this display.
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutInfo {
    pub backend_name: &'static str,
    pub single_output_at_origin: bool,
    pub output_name: Option<String>,
    pub scale: f32,
}

type Placing = Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;

impl VirtualDisplay {
    /// Make a virtual monitor (see [`mutter::VirtualDisplay::create`]).
    pub async fn create(cursor_apart: bool, mirror: bool) -> Result<Self> {
        Ok(if kde::present().await {
            Self::Kde(kde::VirtualDisplay::create(cursor_apart, mirror).await?)
        } else if wlroots::present() {
            Self::Wlroots(wlroots::VirtualDisplay::create(cursor_apart, mirror).await?)
        } else {
            Self::Gnome(mutter::VirtualDisplay::create(cursor_apart, mirror).await?)
        })
    }

    /// A second virtual monitor for the same client, beside its first.
    pub async fn create_beside(cursor_apart: bool) -> Result<Self> {
        Ok(if kde::present().await {
            Self::Kde(kde::VirtualDisplay::create_beside(cursor_apart).await?)
        } else if wlroots::present() {
            Self::Wlroots(wlroots::VirtualDisplay::create_beside(cursor_apart).await?)
        } else {
            Self::Gnome(mutter::VirtualDisplay::create_beside(cursor_apart).await?)
        })
    }

    /// Where the monitor's picture comes from.
    pub fn picture(&self) -> Picture {
        match self {
            Self::Gnome(d) => Picture::Node(d.node),
            Self::Kde(d) => Picture::Node(d.node),
            Self::Wlroots(d) => Picture::Output(d.output.clone()),
        }
    }

    /// Set when the client is shown one of the computer's own monitors.
    pub fn mirrored(&self) -> Option<Mirrored> {
        match self {
            Self::Gnome(d) => d.mirrored,
            Self::Kde(d) => d.mirrored,
            Self::Wlroots(d) => d.mirrored,
        }
    }

    /// Current display layout metadata used by the input router.
    pub fn layout_info(&self) -> LayoutInfo {
        match self {
            Self::Kde(d) => d.layout_info(),
            Self::Wlroots(d) => d.layout_info(),
            Self::Gnome(_) => gnome_layout_info(),
        }
    }

    /// Bind a UHID absolute pointer device (identified by its sysfs `uniq` string) to this
    /// display's output when the compositor supports explicit per-device output binding.
    /// Returns `None` on backends without D-Bus output binding.
    pub fn bind_uhid_abs_output(&self, uniq: &str) -> Option<Pin<Box<dyn Future<Output = Result<bool>> + Send + 'static>>> {
        match self {
            Self::Kde(d) => Some(Box::pin(d.bind_input_device_output(uniq.to_owned()))),
            Self::Wlroots(_) | Self::Gnome(_) => None,
        }
    }

    /// Request KWin's flat (unaccelerated) pointer acceleration profile for a UHID relative
    /// mouse device identified by its sysfs `uniq` string. Returns `None` on backends without
    /// per-device KWin D-Bus acceleration configuration.
    pub fn set_uhid_mouse_flat_accel(&self, uniq: &str) -> Option<Pin<Box<dyn Future<Output = Result<bool>> + Send + 'static>>> {
        match self {
            Self::Kde(d) => Some(Box::pin(d.set_input_device_flat_accel(uniq.to_owned()))),
            Self::Wlroots(_) | Self::Gnome(_) => None,
        }
    }

    /// Get the monitor ready for a stream of this size, scale and refresh rate, before the
    /// stream is connected. Mutter takes all three from the stream; KDE needs them set.
    pub async fn prepare(&self, width: u32, height: u32, scale: f32, refresh: u32) -> Result<()> {
        match self {
            Self::Gnome(_) => Ok(()),
            Self::Kde(d) => d.prepare(width, height, scale, refresh).await,
            Self::Wlroots(d) => d.prepare(width, height, scale, refresh).await,
        }
    }

    /// Put this display where the client wants it among the computer's own.
    pub fn place(&self, placement: Placement) -> Placing {
        match self {
            Self::Gnome(d) => Box::pin(d.place(placement)),
            Self::Kde(d) => Box::pin(d.place(placement)),
            Self::Wlroots(d) => Box::pin(d.place(placement)),
        }
    }

    /// Put a display that sits beside the others on the side the client names.
    pub fn place_on(&self, side: Side) -> Placing {
        match self {
            Self::Gnome(d) => Box::pin(d.place_on(side)),
            Self::Kde(d) => Box::pin(d.place_on(side)),
            Self::Wlroots(d) => Box::pin(d.place_on(side)),
        }
    }

    /// Put one input event into the desktop synchronously without going through Tokio when
    /// the backend supports direct synchronous injection (KDE EIS or wlroots Wayland).
    /// Returns `None` if the event must be dispatched through async [`Self::inject`].
    pub fn try_inject_sync(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        match self {
            Self::Gnome(_) => None,
            Self::Kde(d) => d.try_inject_sync(event, size, scale),
            Self::Wlroots(d) => d.try_inject_sync(event, size, scale),
        }
    }

    /// Like [`Self::try_inject_sync`], queuing the event into the compositor's socket buffer
    /// without flushing so consecutive buffered events can be flushed once via [`Self::flush_sync`].
    pub fn try_inject_sync_no_flush(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        match self {
            Self::Gnome(_) => None,
            Self::Kde(d) => d.try_inject_sync_no_flush(event, size, scale),
            Self::Wlroots(d) => d.try_inject_sync_no_flush(event, size, scale),
        }
    }

    /// Flush any events queued with [`Self::try_inject_sync_no_flush`].
    pub fn flush_sync(&self) -> Result<()> {
        match self {
            Self::Gnome(_) => Ok(()),
            Self::Kde(d) => d.flush_sync(),
            Self::Wlroots(d) => d.flush_sync(),
        }
    }

    /// Put one input event into the desktop.
    pub async fn inject(&self, event: &Event, size: (u32, u32), scale: f32) -> Result<()> {
        match self {
            Self::Gnome(d) => d.inject(event, size, scale).await,
            Self::Kde(d) => d.inject(event, size, scale).await,
            Self::Wlroots(d) => d.inject(event, size, scale).await,
        }
    }

    /// Whether the desktop needs a brief settle delay between the first pointer move and the
    /// first button press of a session (`true` only for GNOME/Mutter).
    pub fn needs_first_click_settle(&self) -> bool {
        matches!(self, Self::Gnome(_))
    }

    /// Linear scale factor mapping relative pointer deltas (logical units) to stream pixels,
    /// when the backend injects 1:1 unaccelerated relative deltas (KDE EIS or wlroots).
    /// Returns `None` for Mutter or when KDE fell back to portal D-Bus without EIS.
    pub fn pointer_curve_linear_scale(&self, display_scale: f32) -> Option<f32> {
        let direct_linear = match self {
            Self::Gnome(_) => false,
            Self::Kde(d) => d.has_eis(),
            Self::Wlroots(_) => true,
        };
        linear_pointer_scale(direct_linear, display_scale)
    }

    /// End the session; the virtual monitor goes with it.
    pub async fn close(self) {
        match self {
            Self::Gnome(d) => d.close().await,
            Self::Kde(d) => d.close().await,
            Self::Wlroots(d) => d.close().await,
        }
    }
}

/// What a client that asks to mirror would be shown now: the computer's main monitor.
pub async fn mirror_target() -> Result<Mirrored> {
    if kde::present().await {
        return kde::mirror_target().await;
    }
    if wlroots::present() {
        return wlroots::mirror_target().await;
    }
    mutter::mirror_target().await
}

fn gnome_layout_info() -> LayoutInfo {
    LayoutInfo {
        backend_name: "mutter",
        single_output_at_origin: false,
        output_name: None,
        scale: 1.0,
    }
}

fn linear_pointer_scale(direct_linear: bool, display_scale: f32) -> Option<f32> {
    direct_linear.then(|| display_scale.max(0.25))
}

#[cfg(test)]
mod tests {
    use super::{LayoutInfo, gnome_layout_info, linear_pointer_scale};

    #[test]
    fn pointer_curve_linear_scale_by_backend_and_scale() {
        // Mutter or KDE D-Bus fallback without EIS: no linear curve override.
        assert_eq!(linear_pointer_scale(false, 1.0), None);
        assert_eq!(linear_pointer_scale(false, 2.0), None);
        // KDE EIS and wlroots: display_scale clamped at >= 0.25.
        assert_eq!(linear_pointer_scale(true, 1.0), Some(1.0));
        assert_eq!(linear_pointer_scale(true, 1.5), Some(1.5));
        assert_eq!(linear_pointer_scale(true, 2.0), Some(2.0));
        assert_eq!(linear_pointer_scale(true, 0.0), Some(0.25));
        assert_eq!(linear_pointer_scale(true, -1.0), Some(0.25));
        assert_eq!(linear_pointer_scale(true, f32::NAN), Some(0.25));
    }

    #[test]
    fn layout_info_defaults_and_equality() {
        assert_eq!(
            gnome_layout_info(),
            LayoutInfo {
                backend_name: "mutter",
                single_output_at_origin: false,
                output_name: None,
                scale: 1.0,
            }
        );
        let kde = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: true,
            output_name: Some("Virtual-virtual-xdp-kde-dev.remoteman.Host".into()),
            scale: 1.5,
        };
        assert_eq!(kde.clone(), kde);
        assert_ne!(kde, gnome_layout_info());
        assert!(format!("{kde:?}").contains("single_output_at_origin: true"));
    }
}

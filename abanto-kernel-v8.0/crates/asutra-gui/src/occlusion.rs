//! Zero-Heap Z-Order Occlusion Culling (`#![no_std]`)
//!
//! Computes a stack-allocated `[bool; MAX_PANELS]` visibility mask back-to-front across
//! active non-minimized windows so fully covered background windows skip drop shadows,
//! title bar rendering, `WINDOW_SURFACE_CACHE` updates, and `SurfaceGrant` pixel blits.

use crate::window::{win_ref, WindowManager, MAX_WINDOWS};

/// Maximum tracked window panels in the stack-allocated occlusion mask.
pub const MAX_PANELS: usize = MAX_WINDOWS;

#[inline]
fn effective_bounds(wm: &WindowManager, slot: usize) -> (i32, i32, i32, i32) {
    let r = win_ref(slot).rect;
    let is_dragging = wm.dragging_win == Some(slot);
    let w = if is_dragging && wm.drag_locked_w > 0 {
        wm.drag_locked_w
    } else {
        r.w
    };
    let h = if is_dragging && wm.drag_locked_h > 0 {
        wm.drag_locked_h
    } else {
        r.h
    };
    (r.x, r.y, r.x.saturating_add(w), r.y.saturating_add(h))
}

/// Returns a stack-allocated occlusion mask indexed by window slot ID.
///
/// Walks Z-order back-to-front: when glass translucency is disabled (`!glass_enabled`)
/// and we are not in Activities Overview, any active background window completely covered
/// by an opaque foreground window (`front_x1 <= back_x1 && front_y1 <= back_y1 &&
/// front_x2 >= back_x2 && front_y2 >= back_y2`) is marked `true` (occluded).
pub fn compute_occluded_mask(wm: &WindowManager, glass_enabled: bool) -> [bool; MAX_PANELS] {
    let mut occluded = [false; MAX_PANELS];
    if glass_enabled || wm.overview_open {
        return occluded;
    }

    let z_count = wm.z_count.min(MAX_PANELS);
    for i in 0..z_count {
        let back_slot = wm.z_order[i];
        if back_slot >= MAX_PANELS {
            continue;
        }
        let back = win_ref(back_slot);
        if !back.active || back.minimized {
            continue;
        }
        let (back_x1, back_y1, back_x2, back_y2) = effective_bounds(wm, back_slot);

        for j in (i + 1)..z_count {
            let front_slot = wm.z_order[j];
            if front_slot >= MAX_PANELS {
                continue;
            }
            let front = win_ref(front_slot);
            if !front.active || front.minimized {
                continue;
            }
            let (front_x1, front_y1, front_x2, front_y2) = effective_bounds(wm, front_slot);
            if front_x1 <= back_x1
                && front_y1 <= back_y1
                && front_x2 >= back_x2
                && front_y2 >= back_y2
            {
                occluded[back_slot] = true;
                break;
            }
        }
    }

    occluded
}

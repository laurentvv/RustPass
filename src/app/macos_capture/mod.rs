//! Experimental single-window Glow capture path. The bridge receives pixels, never structured vault data.
use crate::i18n::{Language, Texts};
use eframe::{egui, egui_glow::CallbackFn};
use egui::{PaintCallback, Shape, epaint::ClippedShape};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

unsafe extern "C" {
    fn rp_caption(
        title: *const u8,
        title_len: usize,
        first: *const u8,
        first_len: usize,
        second: *const u8,
        second_len: usize,
    );
    fn rp_attach(view: *mut core::ffi::c_void);
    fn rp_mode(enabled: i32);
    fn rp_start(w: u32, h: u32);
    fn rp_finish() -> i32;
}

static FAILED: AtomicBool = AtomicBool::new(false);

pub(super) fn failed() -> bool {
    FAILED.load(Ordering::Acquire)
}

pub(super) fn caption(language: Language) {
    let t = crate::i18n::texts(language);
    let (title, a, b) = (t.capture_title, t.capture_line1, t.capture_line2);
    // SAFETY: these are static UTF-8 slices. AppKit copies exactly the supplied lengths.
    unsafe {
        rp_caption(
            title.as_ptr(),
            title.len(),
            a.as_ptr(),
            a.len(),
            b.as_ptr(),
            b.len(),
        )
    }
}

struct Capture {
    active: bool,
}

fn boundary(ctx: egui::Context, rect: egui::Rect, first: bool) -> ClippedShape {
    let callback = CallbackFn::new(move |info, _| {
        // SAFETY: eframe's native Glow painter runs on the main thread with a
        // current context. The bridge holds only a weak reference to the view.
        unsafe {
            if first {
                let [w, h] = info.screen_size_px;
                rp_start(w, h);
            } else {
                let delay = rp_finish();
                if delay < 0 {
                    FAILED.store(true, Ordering::Release);
                    ctx.request_repaint();
                } else if delay > 0 {
                    ctx.request_repaint_after(std::time::Duration::from_millis(delay as u64));
                }
            }
        }
    });
    ClippedShape::new(
        rect,
        Shape::Callback(PaintCallback {
            rect,
            callback: Arc::new(callback),
        }),
    )
}

impl egui::Plugin for Capture {
    fn debug_name(&self) -> &'static str {
        "RustPass macOS capture"
    }

    fn output_hook(&mut self, ctx: &egui::Context, out: &mut egui::FullOutput) {
        if !self.active {
            return;
        }
        let rect = ctx.viewport_rect();
        if !rect.is_positive() || ctx.viewport_id() != egui::ViewportId::ROOT {
            out.shapes.clear();
            return;
        }
        out.shapes.insert(0, boundary(ctx.clone(), rect, true));
        out.shapes.push(boundary(ctx.clone(), rect, false));
    }
}

#[cfg(test)]
pub(super) fn install_test(ctx: &egui::Context) {
    ctx.add_plugin(Capture { active: false });
}

pub(super) fn install(cc: &eframe::CreationContext<'_>) {
    if cc.gl.is_some()
        && let Ok(window) = cc.window_handle()
        && let RawWindowHandle::AppKit(handle) = window.as_raw()
    {
        // SAFETY: the handle belongs to the live eframe root window.
        unsafe { rp_attach(handle.ns_view.as_ptr()) }
    }
    cc.egui_ctx.add_plugin(Capture { active: false });
}

pub(super) fn set(ctx: &egui::Context, active: bool) {
    // SAFETY: called synchronously from the root event loop before output_hook.
    unsafe { rp_mode(i32::from(active)) }
    ctx.plugin::<Capture>().lock().active = active;
    FAILED.store(false, Ordering::Release);
    ctx.request_repaint();
}

/// Returns true only when the user explicitly chooses to resume without protection.
pub(super) fn recovery(ui: &mut egui::Ui, t: &Texts) -> bool {
    ui.ctx().plugin::<Capture>().lock().active = false;
    ui.vertical_centered(|ui| {
        ui.add_space(80.0);
        ui.heading("RustPass");
        ui.label(t.capture_unavailable);
        if ui.button(t.capture_retry).clicked() {
            set(ui.ctx(), true);
            return false;
        }
        ui.add_space(12.0);
        ui.label(t.capture_disable_warning);
        ui.button(t.capture_disable).clicked()
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::epaint::Primitive;

    #[test]
    fn glow_boundaries_surround_meshes_only_while_enabled() {
        let ctx = egui::Context::default();
        ctx.add_plugin(Capture { active: false });
        for active in [true, false, true] {
            ctx.plugin::<Capture>().lock().active = active;
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.label("Test");
            });
            // This headless test inspects paint order without uploading textures.
            out.textures_delta.clear();
            let primitives = ctx.tessellate(out.shapes, out.pixels_per_point);
            let mut markers = Vec::new();
            let mut meshes = 0;
            for (i, p) in primitives.iter().enumerate() {
                match &p.primitive {
                    Primitive::Callback(c) => {
                        assert!(c.rect.is_positive() && c.callback.is::<CallbackFn>());
                        markers.push(i);
                    }
                    Primitive::Mesh(_) => meshes += 1,
                    _ => {}
                }
            }
            assert!(meshes > 0);
            if active {
                assert_eq!(markers, vec![0, primitives.len() - 1]);
            } else {
                assert!(markers.is_empty());
            }
        }
    }
}

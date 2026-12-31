use super::*;

#[derive(Default)]
pub(super) struct PasswordDraft {
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    confirm: Zeroizing<String>,
    show: bool,
}

impl PasswordDraft {
    fn valid(&self) -> bool {
        !self.new.is_empty() && self.current != self.new && self.new == self.confirm
    }
    pub(super) fn take(&mut self) -> (Zeroizing<String>, Zeroizing<String>) {
        (
            std::mem::take(&mut self.current),
            std::mem::take(&mut self.new),
        )
    }
    pub(super) fn render(
        &mut self,
        ctx: &egui::Context,
        palette: &VaultPalette,
        t: &Texts,
        ready: bool,
    ) -> (bool, bool) {
        let ((submit, cancel), dismissed) = crate::ui::widgets::form_dialog(
            ctx,
            "change_master_password",
            (t.dbs_change_password, t.cancel),
            480.0,
            palette,
            |ui| {
                ui.label(
                    RichText::new(if ready {
                        t.dbs_change_hint
                    } else {
                        t.dbs_save_first
                    })
                    .color(palette.text_muted),
                );
                ui.add_space(6.0);
                ui.push_id("current", |ui| {
                    let label =
                        ui.label(semibold_text(t.dbs_current, 14.5).color(palette.text_primary));
                    input_field(ui, &mut self.current, true, "", None, palette)
                        .0
                        .labelled_by(label.id);
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(semibold_text(t.dbs_new, 14.5).color(palette.text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if settings_secondary(ui, t.btn_generate, palette)
                            && let Ok(pw) = PasswordGeneratorOptions::default().generate()
                        {
                            self.new = Zeroizing::new(pw.as_str().to_owned());
                            self.confirm = Zeroizing::default();
                            self.show = false;
                        }
                    });
                });
                let eye = if self.show {
                    (Icon::EyeOff, t.btn_hide)
                } else {
                    (Icon::Eye, t.btn_show)
                };
                self.show ^= input_field(ui, &mut self.new, !self.show, "", Some(eye), palette).1;
                ui.horizontal(|ui| {
                    let est = estimate_password(&self.new);
                    let color = strength_color(est.level, palette);
                    strength_bar(
                        ui,
                        140.0,
                        (est.entropy_bits / 110.0).clamp(0.0, 1.0) as f32,
                        color,
                        palette,
                    );
                    if !self.new.is_empty() {
                        ui.colored_label(
                            color,
                            format!("{} · {:.0} bits", est.level.label(t.lang), est.entropy_bits),
                        );
                    }
                });
                ui.push_id("confirm", |ui| {
                    let label = ui
                        .label(semibold_text(t.confirm_password, 14.5).color(palette.text_primary));
                    input_field(ui, &mut self.confirm, true, "", None, palette)
                        .0
                        .labelled_by(label.id);
                });
                let warning = if !self.new.is_empty() && self.new == self.current {
                    t.dbs_different
                } else if !self.confirm.is_empty() && self.confirm != self.new {
                    t.wl_pw_mismatch
                } else {
                    ""
                };
                ui.colored_label(palette.warning, warning);
                dialog_buttons(
                    ui,
                    primary_button(t.dbs_change_password, palette),
                    ready && self.valid(),
                    palette,
                    t,
                )
            },
        );
        (submit, cancel || dismissed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn master_password_requires_confirmation_and_renders_in_each_language() {
        let ctx = egui::Context::default();
        crate::ui::fonts::configure_fonts(&ctx);
        let palette = crate::ui::themes::apply_theme(&ctx, crate::settings::ThemeChoice::RelayDark);
        let mut draft = PasswordDraft::default();
        assert!(!draft.valid());
        draft.current.push_str("old");
        draft.new.push_str("old");
        draft.confirm.push_str("old");
        assert!(!draft.valid());
        draft.new.push('2');
        assert!(!draft.valid());
        draft.confirm.push('2');
        assert!(draft.valid());
        for &lang in Language::ALL {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                assert_eq!(
                    draft.render(ui.ctx(), &palette, texts(lang), true),
                    (false, false)
                );
            });
            output.textures_delta.clear();
        }
    }
}

//! Markdown formatting on the editable source. No preview buffer or rendered copy to sync.
use super::*;
use crate::ui::fonts::semibold;
use egui::text::{LayoutJob, TextFormat};

pub(super) fn show(ui: &mut egui::Ui, notes: &mut String, palette: &VaultPalette, height: f32) {
    let body = egui::TextStyle::Body.resolve(ui.style());
    let mut layout = |ui: &egui::Ui, text: &dyn egui::TextBuffer, width: f32| {
        let mut job = styled_notes(text.as_str(), palette, body.clone());
        job.wrap.max_width = width;
        ui.painter().layout_job(job)
    };
    egui::ScrollArea::vertical()
        .id_salt("ed_live_notes")
        .max_height(height)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(notes)
                    .margin(egui::Margin::symmetric(10, 8))
                    .desired_width(f32::INFINITY)
                    .min_size(egui::vec2(0.0, (height - 16.0).max(0.0)))
                    .layouter(&mut layout),
            );
        });
}

// The read-only renderer trims whitespace and substitutes images. TextEdit needs every
// character, including unfinished delimiters, for selection, undo and IME cursor positions.
fn styled_notes(source: &str, palette: &VaultPalette, font_id: egui::FontId) -> LayoutJob {
    let mut job = LayoutJob::default();
    let body = TextFormat {
        font_id,
        color: palette.text_primary,
        ..Default::default()
    };
    let mut code = body.clone();
    code.font_id.family = egui::FontFamily::Monospace;
    code.background = palette.soft_surface();
    let mut fenced = false;
    for (index, line) in source.split('\n').enumerate() {
        if index > 0 {
            job.append("\n", 0.0, body.clone());
        }
        let start = line.trim_start();
        if start.starts_with("```") {
            fenced = !fenced;
            let mut fence = code.clone();
            fence.color = palette.text_muted;
            job.append(line, 0.0, fence);
        } else if fenced {
            job.append(line, 0.0, code.clone());
        } else {
            let mut style = body.clone();
            let hashes = start.bytes().take_while(|&b| b == b'#').count();
            let mut marker = 0;
            if (1..=4).contains(&hashes) && start[hashes..].starts_with(' ') {
                style.font_id.family = semibold();
                style.font_id.size += [9.0, 6.0, 4.0, 2.0][hashes - 1];
                marker = hashes + 1;
            } else if start.starts_with('>') {
                style.italics = true;
                style.color = palette.text_muted;
                marker = 1;
            } else if start.starts_with("- ") || start.starts_with("* ") {
                marker = 2;
                let item = &start[2..];
                if item.starts_with("[x] ") || item.starts_with("[X] ") {
                    marker += 4;
                    style.color = palette.text_muted;
                    style.strikethrough = egui::Stroke::new(1.0, style.color);
                } else if item.starts_with("[ ] ") {
                    marker += 4;
                }
            }
            let cut = line.len() - start.len() + marker;
            if cut > 0 {
                let mut prefix = body.clone();
                prefix.color = palette.accent;
                job.append(&line[..cut], 0.0, prefix);
            }
            inline(&mut job, &line[cut..], &style, &code, palette);
        }
    }
    job
}

fn inline(
    job: &mut LayoutJob,
    line: &str,
    base: &TextFormat,
    code: &TextFormat,
    palette: &VaultPalette,
) {
    let mut syntax = base.clone();
    syntax.color = palette.text_muted;
    let mut rest = line;
    let mut from = 0;
    while let Some(offset) = rest[from..].find(['*', '`', '[']) {
        let pos = from + offset;
        let tail = &rest[pos..];
        from = pos + 1;
        let mut style = base.clone();
        let (open, close) = if tail.starts_with('`') {
            style = code.clone();
            ("`", "`")
        } else if tail.starts_with("**") {
            style.font_id.family = semibold();
            ("**", "**")
        } else if tail.starts_with('*') {
            style.italics = true;
            ("*", "*")
        } else {
            style.color = palette.accent;
            style.underline = egui::Stroke::new(1.0, style.color);
            ("[", "]")
        };
        let inner = &tail[open.len()..];
        // Stop at the next opener to bound rescans of incomplete link syntax.
        let inner = if open == "[" {
            inner.split('[').next().unwrap_or_default()
        } else {
            inner
        };
        let Some((value, after)) = inner.split_once(close) else {
            if open == "[" {
                continue;
            }
            break;
        };
        if value.is_empty() {
            continue;
        }
        let mut suffix = close.len();
        if open == "[" {
            let Some((url, _)) = after.strip_prefix('(').and_then(|s| s.split_once(')')) else {
                continue;
            };
            if !crate::ui::markdown::is_safe_http_url(url) || rest[..pos].ends_with('!') {
                continue;
            }
            suffix += url.len() + 2;
        }
        job.append(&rest[..pos], 0.0, base.clone());
        job.append(open, 0.0, syntax.clone());
        job.append(value, 0.0, style);
        let end = open.len() + value.len();
        job.append(&tail[end..end + suffix], 0.0, syntax.clone());
        rest = &tail[end + suffix..];
        from = 0;
    }
    job.append(rest, 0.0, base.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(text: &str) -> LayoutJob {
        let palette = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        styled_notes(text, &palette, egui::FontId::proportional(14.0))
    }

    #[test]
    fn typing_preserves_source_at_every_character_boundary() {
        let text = "\n\n  # Žinutė 🔑\r\n- [x] **bold** *italic* `code`\n[文](https://example.org)\n![img](url)\n\n```sh\n**literal**\n```\n";
        for (end, _) in text.char_indices().chain([(text.len(), ' ')]) {
            let source = &text[..end];
            assert_eq!(layout(source).text, source);
        }
    }

    #[test]
    fn styles_text_but_leaves_fenced_markup_literal() {
        let job = layout("**bold** *italic*\n```\n**literal**\n```");
        let format = |s: &str| {
            &job.sections
                .iter()
                .find(|part| &job.text[part.byte_range.start.0..part.byte_range.end.0] == s)
                .unwrap()
                .format
        };
        assert_eq!(format("bold").font_id.family, semibold());
        assert!(format("italic").italics);
        assert_eq!(
            format("**literal**").font_id.family,
            egui::FontFamily::Monospace
        );
    }
}

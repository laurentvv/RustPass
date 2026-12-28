//! Render inactive blocks with the vault renderer. Only the focused block edits source.
use super::*;
use crate::ui::fonts::semibold;
use crate::ui::markdown::render_markdown_preview;
use egui::text::{LayoutJob, TextFormat};
use std::ops::Range;

#[derive(Clone)]
struct Active {
    range: Range<usize>,
    fresh: bool,
}

pub(super) fn show(
    ui: &mut egui::Ui,
    notes: &mut String,
    palette: &VaultPalette,
    height: f32,
    entry: Uuid,
) {
    let id = ui.make_persistent_id(("live_notes", entry));
    let mut active = ui
        .ctx()
        .data(|data| data.get_temp::<Active>(id))
        .filter(|a| notes.get(a.range.clone()).is_some());
    let mut clicked = None;
    let mut change = None;
    egui::Frame::group(ui.style())
        .fill(palette.bg_surface)
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            let height = (height - 18.0).max(24.0);
            egui::ScrollArea::vertical()
                .id_salt(id)
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut ranges = Vec::new();
                    if let Some(a) = &active {
                        blocks(&notes[..a.range.start], 0, &mut ranges);
                        ranges.push(a.range.clone());
                        blocks(&notes[a.range.end..], a.range.end, &mut ranges);
                    } else {
                        blocks(notes, 0, &mut ranges);
                    }
                    let append = notes.len()..notes.len();
                    if ranges.last() != Some(&append) {
                        ranges.push(append.clone());
                    }
                    let top = ui.cursor().top();
                    for range in ranges {
                        let source = &notes[range.clone()];
                        if let Some(a) = active.as_mut().filter(|a| a.range == range) {
                            let mut draft = Zeroizing::new(source.to_owned());
                            if a.fresh {
                                // Never carry selection or undo history to a different block.
                                egui::TextEdit::store_state(ui.ctx(), id, Default::default());
                                ui.ctx().memory_mut(|m| m.request_focus(id));
                                a.fresh = false;
                            }
                            let response = edit(ui, &mut draft, palette, id);
                            if response.changed() {
                                change = Some((range, draft));
                            }
                            if !response.has_focus() && !ui.input(|i| i.pointer.primary_down()) {
                                active = None;
                                ui.ctx().request_repaint();
                            }
                        } else {
                            let row_id = id.with(range.start);
                            let response = ui
                                .scope(|ui| {
                                    ui.set_width(ui.available_width());
                                    if source.trim().is_empty() {
                                        let remaining = if range == append {
                                            height - (ui.cursor().top() - top)
                                        } else {
                                            0.0
                                        };
                                        ui.set_min_height(
                                            remaining
                                                .max(ui.text_style_height(&egui::TextStyle::Body)),
                                        );
                                    } else {
                                        // Only the editing target handles clicks here, including on links.
                                        let opacity = ui.opacity();
                                        ui.disable();
                                        ui.set_opacity(opacity);
                                        render_markdown_preview(ui, source, palette, row_id);
                                    }
                                })
                                .response;
                            if ui
                                .interact(response.rect, row_id, egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::Text)
                                .clicked()
                            {
                                clicked = Some(range);
                            }
                        }
                    }
                });
        });
    if let Some((range, draft)) = change {
        let updated = replace(notes, range, &draft);
        if let Some(a) = &mut active {
            a.range = updated;
        }
        // A simultaneous paste may have invalidated the clicked byte offsets.
        clicked = None;
    }
    if let Some(range) = clicked {
        active = Some(Active { range, fresh: true });
        ui.ctx().request_repaint();
    }
    ui.ctx().data_mut(|data| {
        if let Some(active) = active {
            data.insert_temp(id, active);
        } else {
            data.remove::<Active>(id);
            data.remove::<egui::text_edit::TextEditState>(id);
        }
    });
}

// Keep surrounding whitespace and CRLF intact. Clicking below the last block alone
// must never add a newline or mark the entry dirty.
fn replace(notes: &mut String, range: Range<usize>, draft: &str) -> Range<usize> {
    if range.start == notes.len() && !notes.is_empty() && !draft.is_empty() {
        let newline = if notes.contains("\r\n") { "\r\n" } else { "\n" };
        if !notes.ends_with('\n') {
            notes.push_str(newline);
        }
        if !notes.ends_with("\n\n") && !notes.ends_with("\n\r\n") {
            notes.push_str(newline);
        }
        let start = notes.len();
        notes.push_str(draft);
        return start..notes.len();
    }
    let start = range.start;
    notes.replace_range(range, draft);
    start..start + draft.len()
}

// Identify editable source spans without reconstructing text from the preview AST.
fn blocks(source: &str, offset: usize, out: &mut Vec<Range<usize>>) {
    let mut lines = source.split_inclusive('\n').peekable();
    let mut cursor = offset;
    while let Some(first) = lines.next() {
        let start = cursor;
        cursor += first.len();
        let head = first.trim();
        let mut last = first;
        if head.starts_with("```") {
            for next in lines.by_ref() {
                cursor += next.len();
                last = next;
                if next.trim_start().starts_with("```") {
                    break;
                }
            }
        } else if head.starts_with('>') || head.contains('|') {
            let quote = head.starts_with('>');
            while let Some(next) = lines.next_if(|s| {
                if quote {
                    s.trim_start().starts_with('>')
                } else {
                    s.contains('|')
                }
            }) {
                cursor += next.len();
                last = next;
            }
        }
        let ending = last.len() - last.trim_end_matches(['\n', '\r']).len();
        // The suffix of an active range starts with its own line ending.
        if !(offset > 0 && start == offset && first.len() == ending) {
            out.push(start..cursor - ending);
        }
    }
}

fn edit(
    ui: &mut egui::Ui,
    notes: &mut String,
    palette: &VaultPalette,
    id: egui::Id,
) -> egui::Response {
    let body = egui::TextStyle::Body.resolve(ui.style());
    let mut layout = |ui: &egui::Ui, text: &dyn egui::TextBuffer, width: f32| {
        let mut job = styled_notes(text.as_str(), palette, body.clone());
        job.wrap.max_width = width;
        ui.painter().layout_job(job)
    };
    ui.add(
        egui::TextEdit::multiline(notes)
            .id(id)
            .desired_rows(1)
            .desired_width(f32::INFINITY)
            .layouter(&mut layout),
    )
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

    #[test]
    fn table_fence_quote_and_task_have_independent_edit_ranges() {
        let source = "# Heading\r\n\r\n| A | B |\r\n|---|---|\r\n| α | β |\r\n```sh\r\n\r\n# code\r\n```\r\n> a\r\n> b\r\n- [ ] task\r\n";
        let mut ranges = Vec::new();
        blocks(source, 0, &mut ranges);
        let parts: Vec<_> = ranges.iter().map(|r| &source[r.clone()]).collect();
        assert_eq!(
            parts,
            [
                "# Heading",
                "",
                "| A | B |\r\n|---|---|\r\n| α | β |",
                "```sh\r\n\r\n# code\r\n```",
                "> a\r\n> b",
                "- [ ] task"
            ]
        );
        let mut edited = source.to_owned();
        let span = replace(&mut edited, ranges[2].clone(), "Žinutė\n\n**new**");
        assert_eq!(&edited[span.clone()], "Žinutė\n\n**new**");
        assert_eq!(edited, source.replace(parts[2], "Žinutė\n\n**new**"));
        let mut suffix = Vec::new();
        blocks(&edited[span.end..], span.end, &mut suffix);
        assert_eq!(&edited[suffix[0].clone()], parts[3]);
    }

    #[test]
    fn adding_a_paragraph_preserves_existing_line_endings() {
        for (source, expected) in [
            ("", "abc"),
            ("first", "first\n\nabc"),
            ("first\r\n", "first\r\n\r\nabc"),
            ("first\n\n", "first\n\nabc"),
        ] {
            let mut notes = source.to_owned();
            let end = notes.len();
            let span = replace(&mut notes, end..end, "a");
            replace(&mut notes, span, "abc");
            assert_eq!(notes, expected);
        }
    }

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

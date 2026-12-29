//! A single editable Markdown buffer. Decorations preserve character indices,
//! including the delimiters that reappear at the caret.
use super::*;
use crate::ui::fonts::semibold;
use egui::text::{CCursor, LayoutJob, TextFormat};

pub(super) fn show(
    ui: &mut egui::Ui,
    notes: &mut String,
    palette: &VaultPalette,
    height: f32,
    entry: Uuid,
) {
    let id = egui::Id::unique(("relay_note", entry));
    let focused = ui.memory(|m| m.has_focus(id));
    let caret = egui::TextEdit::load_state(ui.ctx(), id)
        .and_then(|s| s.cursor.char_range())
        .filter(|_| focused)
        .map(|r| r.primary.index.0);
    let body = egui::TextStyle::Body.resolve(ui.style());
    egui::Frame::NONE
        .fill(palette.bg_canvas)
        .inner_margin(12.)
        .stroke(egui::Stroke::new(
            1.,
            if focused {
                palette.accent
            } else {
                palette.border
            },
        ))
        .corner_radius(9.)
        .show(ui, |ui| {
            let height = (height - 26.).max(24.);
            egui::ScrollArea::vertical()
                .id_salt(id.with("scroll"))
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut marks = Vec::new();
                    let mut layout = |ui: &egui::Ui, text: &dyn egui::TextBuffer, width: f32| {
                        marks.clear();
                        let mut job = styled_notes(
                            text.as_str(),
                            palette,
                            body.clone(),
                            caret,
                            &mut marks,
                            ui,
                            width,
                        );
                        job.wrap.max_width = width;
                        ui.painter().layout_job(job)
                    };
                    let out = egui::TextEdit::multiline(notes)
                        .id(id)
                        .frame(egui::Frame::NONE)
                        .margin(0)
                        .desired_width(f32::INFINITY)
                        .desired_rows(1)
                        .min_size(egui::vec2(0., height))
                        .layouter(&mut layout)
                        .show(ui);
                    let next = out
                        .cursor_range
                        .filter(|_| out.response.has_focus())
                        .map(|r| r.primary.index.0);
                    if next != caret {
                        ui.ctx().request_repaint();
                    }
                    let painter = ui.painter().with_clip_rect(out.text_clip_rect);
                    for (index, mark) in marks {
                        let pos = out
                            .galley
                            .pos_from_cursor(CCursor::new(index))
                            .translate(out.galley_pos.to_vec2());
                        let center = egui::pos2(out.galley_pos.x + 8., pos.center().y);
                        let rect = egui::Rect::from_center_size(center, egui::vec2(14., 14.));
                        if !painter.clip_rect().intersects(rect) {
                            continue;
                        }
                        match mark {
                            Mark::Task(byte, checked) => {
                                let fill = if checked {
                                    palette.accent
                                } else {
                                    palette.bg_canvas
                                };
                                painter.rect_filled(rect, 3., fill);
                                painter.rect_stroke(
                                    rect,
                                    3.,
                                    egui::Stroke::new(1., palette.accent),
                                    egui::StrokeKind::Inside,
                                );
                                if checked {
                                    painter.add(egui::Shape::line(
                                        vec![
                                            center + egui::vec2(-4., 0.),
                                            center + egui::vec2(-1., 3.),
                                            center + egui::vec2(4., -3.),
                                        ],
                                        egui::Stroke::new(1.6, palette.on_accent),
                                    ));
                                }
                                if ui
                                    .interact(rect, id.with(("task", index)), egui::Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                    && !out.response.changed()
                                {
                                    notes.replace_range(
                                        byte..byte + 1,
                                        if checked { " " } else { "x" },
                                    );
                                    ui.ctx().request_repaint();
                                }
                            }
                            Mark::Bullet => {
                                painter.circle_filled(center, 2.5, palette.accent);
                            }
                            Mark::Quote => {
                                painter.vline(
                                    center.x - 5.,
                                    pos.y_range(),
                                    egui::Stroke::new(3., palette.accent),
                                );
                            }
                            Mark::Rule => {
                                painter.hline(
                                    out.text_clip_rect.x_range(),
                                    center.y,
                                    egui::Stroke::new(1., palette.border),
                                );
                            }
                        }
                    }
                    if !out.response.has_focus() {
                        let mut state = out.state;
                        state.clear_undoer();
                        state.store(ui.ctx(), id);
                    }
                });
        });
}

enum Mark {
    Task(usize, bool),
    Bullet,
    Quote,
    Rule,
}

// Keep the original text for TextEdit's selection, copy and undo operations.
fn hidden(base: &TextFormat) -> TextFormat {
    TextFormat {
        font_id: egui::FontId::proportional(0.1),
        color: egui::Color32::TRANSPARENT,
        line_height: base.line_height,
        ..Default::default()
    }
}

fn cells(row: &str) -> Option<Vec<&str>> {
    let inner = row.strip_prefix('|')?.strip_suffix('|')?;
    if inner.contains("\\|") || inner.matches('|').count() >= 12 {
        return None;
    }
    Some(inner.split('|').collect())
}
fn divider(row: &str) -> bool {
    cells(row).is_some_and(|parts| {
        parts.iter().all(|part| {
            let s = part.trim().trim_matches(':');
            !s.is_empty() && s.bytes().all(|b| b == b'-')
        })
    })
}

fn styled_notes(
    source: &str,
    palette: &VaultPalette,
    font_id: egui::FontId,
    caret: Option<usize>,
    marks: &mut Vec<(usize, Mark)>,
    ui: &egui::Ui,
    width: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let body = TextFormat {
        line_height: Some(font_id.size + 8.),
        font_id,
        color: palette.text_primary,
        ..Default::default()
    };
    let mut code = body.clone();
    code.font_id.family = egui::FontFamily::Monospace;
    code.background = palette.soft_surface();
    code.color = palette.accent;
    let mut fenced = false;
    let mut table = 0;
    let mut offset = 0;
    let mut lines = source.split('\n').peekable();
    while let Some(line) = lines.next() {
        if offset > 0 {
            let mut newline = body.clone();
            if line.is_empty() {
                newline.line_height = Some(8.);
            }
            job.append("\n", 0., newline);
        }
        let count = line.chars().count();
        let local = caret
            .and_then(|n| n.checked_sub(offset))
            .filter(|n| *n <= count)
            .map(|n| line.char_indices().nth(n).map_or(line.len(), |(i, _)| i));
        let index = offset;
        offset += count + 1;
        let start = line.trim_start();
        if start.starts_with("```") {
            table = 0;
            fenced = !fenced;
            let mut fence = code.clone();
            if local.is_none() {
                fence = hidden(&body);
                fence.line_height = Some(5.);
            }
            job.append(line, 0., fence);
            continue;
        }
        if fenced {
            job.append(line, 0., code.clone());
            continue;
        }
        let row = cells(line);
        let header = row.is_some() && lines.peek().is_some_and(|l| divider(l));
        if header || row.is_none() {
            table = row.as_ref().map_or(0, Vec::len);
        }
        if let Some(parts) = row
            && parts.len() == table
            && local.is_none()
        {
            if divider(line) {
                let mut fmt = hidden(&body);
                fmt.line_height = Some(6.);
                marks.push((index, Mark::Rule));
                job.append(line, 0., fmt);
                continue;
            }
            let mut fmt = body.clone();
            fmt.line_height = Some(28.);
            if header {
                fmt.font_id.family = semibold();
                fmt.color = palette.accent;
            }
            let col = (width - 12.) / table as f32;
            let widths = ui.fonts_mut(|fonts| {
                parts
                    .iter()
                    .map(|part| {
                        fonts
                            .layout_no_wrap((*part).to_owned(), fmt.font_id.clone(), fmt.color)
                            .size()
                            .x
                    })
                    .collect::<Vec<_>>()
            });
            if widths.iter().all(|w| *w + 4. < col) {
                let mut gap = 0.;
                for (part, w) in parts.iter().zip(widths) {
                    job.append("|", gap, hidden(&body));
                    job.append(part, 0., fmt.clone());
                    gap = col - w;
                }
                job.append("|", 0., hidden(&body));
                continue;
            }
        }
        let mut style = body.clone();
        let hashes = start.bytes().take_while(|&b| b == b'#').count();
        let indent = line.len() - start.len();
        let mut marker = 0;
        let mut mark = None;
        if (1..=6).contains(&hashes) && start[hashes..].starts_with(' ') {
            style.font_id.family = semibold();
            style.font_id.size += [9., 6., 4., 2., 1., 0.][hashes - 1];
            style.line_height = Some(style.font_id.size + 10.);
            marker = hashes + 1;
        } else if start.starts_with('>') {
            style.color = palette.text_muted;
            marker = if start.starts_with("> ") { 2 } else { 1 };
            mark = Some(Mark::Quote);
        } else if start.starts_with("- ") || start.starts_with("* ") {
            marker = 2;
            let item = &start[2..];
            let checked = item.starts_with("[x] ") || item.starts_with("[X] ");
            if checked || item.starts_with("[ ] ") {
                marker += 4;
                mark = Some(Mark::Task(job.text.len() + indent + 3, checked));
                if checked {
                    style.color = palette.text_muted;
                    style.strikethrough = egui::Stroke::new(1., style.color);
                }
            } else {
                mark = Some(Mark::Bullet);
            }
        }
        let cut = indent + marker;
        if indent > 0 {
            job.append(&line[..indent], 0., body.clone());
        }
        if marker > 0 {
            let show = local.is_some_and(|n| n < cut);
            let mut fmt = if show { body.clone() } else { hidden(&body) };
            if show {
                fmt.color = palette.accent;
            }
            let gap = if !show && let Some(m) = mark {
                marks.push((index, m));
                22.
            } else {
                0.
            };
            job.append(&line[indent..cut], gap, fmt);
        }
        inline(
            &mut job,
            &line[cut..],
            &style,
            &code,
            palette,
            local.and_then(|n| n.checked_sub(cut)),
        );
    }
    job
}
fn inline(
    job: &mut LayoutJob,
    line: &str,
    base: &TextFormat,
    code: &TextFormat,
    palette: &VaultPalette,
    caret: Option<usize>,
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
        let begin = line.len() - rest.len() + pos;
        let visible =
            caret.is_some_and(|n| (begin..=begin + open.len() + value.len() + suffix).contains(&n));
        let delimiter = if visible {
            syntax.clone()
        } else {
            hidden(base)
        };
        job.append(open, 0., delimiter.clone());
        job.append(value, 0.0, style);
        let end = open.len() + value.len();
        job.append(&tail[end..end + suffix], 0.0, delimiter);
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
        let mut result = LayoutJob::default();
        egui::__run_test_ui(|ui| {
            result = styled_notes(
                text,
                &palette,
                egui::FontId::proportional(14.),
                None,
                &mut vec![],
                ui,
                650.,
            );
        });
        result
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

    #[test]
    fn only_the_expression_at_the_caret_exposes_delimiters() {
        let palette = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        egui::__run_test_ui(|ui| {
            let source = "Ž **bold** and `code`";
            let job = styled_notes(
                source,
                &palette,
                egui::FontId::proportional(14.),
                Some(5),
                &mut vec![],
                ui,
                650.,
            );
            assert_eq!(job.text, source);
            for section in &job.sections {
                let part = &job.text[section.byte_range.start.0..section.byte_range.end.0];
                if part == "**" {
                    assert_ne!(section.format.color, egui::Color32::TRANSPARENT);
                }
                if part == "`" {
                    assert_eq!(section.format.color, egui::Color32::TRANSPARENT);
                }
            }
        });
    }
    #[test]
    fn decorations_keep_the_buffer_and_utf8_task_offset_intact() {
        let palette = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        egui::__run_test_ui(|ui| {
            let mut source = "Žodis **bold**

- [x] done
> quote
| A | B |
|---|---|
| a | b |
```sh
- [ ] literal
```"
            .to_owned();
            let mut marks = Vec::new();
            let job = styled_notes(
                &source,
                &palette,
                egui::FontId::proportional(14.),
                None,
                &mut marks,
                ui,
                650.,
            );
            assert_eq!(job.text, source);
            assert_eq!(marks.len(), 3);
            let Mark::Task(byte, true) = marks[0].1 else {
                panic!()
            };
            assert_eq!(&source[byte..byte + 1], "x");
            let original = source.clone();
            show(ui, &mut source, &palette, 340., Uuid::nil());
            assert_eq!(source, original);
        });
    }
    #[test]
    fn replace_and_undo_across_markdown_blocks() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        let entry = Uuid::nil();
        let id = egui::Id::unique(("relay_note", entry));
        let original = "Žinutė **bold**\n\n- [x] done\n> quote";
        let mut notes = original.to_owned();
        let frame = |notes: &mut String, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| show(ui, notes, &palette, 360., entry));
            output.textures_delta.clear();
        };
        frame(&mut notes, vec![]);
        ctx.memory_mut(|m| m.request_focus(id));
        frame(&mut notes, vec![]);
        let mut state = egui::TextEdit::load_state(&ctx, id).unwrap();
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                CCursor::new(7usize),
                CCursor::end_of_str(original),
            )));
        state.store(&ctx, id);
        frame(&mut notes, vec![egui::Event::Text("nauja".into())]);
        assert_eq!(notes, "Žinutė nauja");
        frame(
            &mut notes,
            vec![egui::Event::Key {
                key: egui::Key::Z,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::COMMAND,
            }],
        );
        assert_eq!(notes, original);
    }
}

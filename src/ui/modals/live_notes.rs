//! A single editable Markdown buffer. Decorations preserve character indices,
//! including the delimiters that reappear at the caret.
use super::*;
use crate::ui::fonts::semibold;
use crate::ui::markdown::{append_code, code_caption, code_surface, language_label};
use egui::text::{CCursor, LayoutJob, TextFormat};

pub(super) fn show(
    ui: &mut egui::Ui,
    notes: &mut String,
    palette: &VaultPalette,
    height: f32,
    entry: Uuid,
    t: &Texts,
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
                        let mut job =
                            styled_notes(text.as_str(), palette, body.clone(), caret, &mut marks);
                        job.wrap.max_width = width;
                        ui.painter().layout_job(job)
                    };
                    // Reserve a layer below selection, glyphs and the caret.
                    let back = ui.painter().add(egui::Shape::Noop);
                    let mut backgrounds = Vec::new();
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
                    // TextEdit clips glyphs to the measured text. Block decorations
                    // span the full editor even when all the lines are short.
                    let painter = ui.painter().with_clip_rect(out.response.rect);
                    let mut cell_change = None;
                    for (index, mark) in marks {
                        let pos = out
                            .galley
                            .pos_from_cursor(CCursor::new(index))
                            .translate(out.galley_pos.to_vec2());
                        if let Mark::Code {
                            end,
                            label,
                            content,
                        } = &mark
                        {
                            let bottom = out.galley.pos_from_cursor(CCursor::new(*end)).bottom()
                                + out.galley_pos.y;
                            let rect = egui::Rect::from_min_max(
                                egui::pos2(out.galley_pos.x, pos.top()),
                                egui::pos2(out.galley_pos.x + out.response.rect.width(), bottom),
                            );
                            if rect.intersects(painter.clip_rect()) {
                                backgrounds.push(egui::Shape::rect_filled(
                                    rect,
                                    8.,
                                    code_surface(palette),
                                ));
                                if !label.is_empty() {
                                    let anchor = rect.right_top() + egui::vec2(-12., 12.);
                                    code_caption(
                                        ui,
                                        id.with(("code_caption", index)),
                                        anchor,
                                        label,
                                        &notes[content.clone()],
                                        palette,
                                    );
                                }
                            }
                            continue;
                        }
                        let center = egui::pos2(out.galley_pos.x + 8., pos.center().y);
                        let rect = egui::Rect::from_center_size(center, egui::vec2(14., 14.));
                        if !painter.clip_rect().intersects(rect.expand(16.)) {
                            continue;
                        }
                        match mark {
                            Mark::Code { .. } => unreachable!(),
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
                            Mark::Row(row) => {
                                let rect = egui::Rect::from_min_size(
                                    egui::pos2(out.galley_pos.x, pos.top()),
                                    egui::vec2(out.response.rect.width(), pos.height()),
                                );
                                if let Some(edit) = row.edit(ui, notes, rect, id, palette, t) {
                                    cell_change = Some(edit);
                                }
                            }
                        }
                    }
                    painter.set(back, egui::Shape::Vec(backgrounds));
                    // Apply only after every cell has read the original byte ranges.
                    if let Some((range, value)) = cell_change {
                        notes.replace_range(range, &value);
                        ui.ctx().request_repaint();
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
    Code {
        end: usize,
        label: String,
        content: Range<usize>,
    },
    Task(usize, bool),
    Bullet,
    Quote,
    Row(TableRow),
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

use std::ops::Range;

struct TableRow {
    table_start: usize,
    start: usize,
    header: bool,
    spans: Vec<Range<usize>>,
}

// Keep whitespace, separator alignment and line endings outside the edit.
fn cells(line: &str, offset: usize) -> Option<Vec<Range<usize>>> {
    let row = line.trim();
    if !row.contains('|') || row.contains("\\|") {
        return None;
    }
    let inner = row.strip_prefix('|').unwrap_or(row);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut start =
        offset + line.len() - line.trim_start().len() + usize::from(row.starts_with('|'));
    let mut spans = Vec::new();
    for part in inner.split('|') {
        if spans.len() == 12 {
            return None;
        }
        // Reserve only the conventional pair of spaces. Keep additional spaces
        // in the editor so typing a second word does not swallow its separator.
        let pad = usize::from(part.len() >= 2 && part.starts_with(' ') && part.ends_with(' '));
        spans.push(start + pad..start + part.len() - pad);
        start += part.len() + 1;
    }
    (spans.len() >= 2).then_some(spans)
}

fn divider(row: &str, columns: usize) -> bool {
    cells(row, 0).is_some_and(|parts| {
        parts.len() == columns
            && parts.iter().all(|r| {
                let s = row[r.clone()].trim().trim_matches(':');
                !s.is_empty() && s.bytes().all(|b| b == b'-')
            })
    })
}

#[derive(Clone, Copy)]
enum TableAction {
    Above,
    Below,
    DeleteRow,
    Insert(usize),
    DeleteColumn(usize),
}

impl TableRow {
    fn actions(&self, ui: &mut egui::Ui, t: &Texts, col: usize) -> Option<TableAction> {
        use crate::ui::widgets::{menu_item, menu_spacing, submenu};
        use TableAction::*;
        let mut action = None;
        menu_spacing(ui);
        if menu_item(ui, !self.header, Icon::ChevronUp, t.md_row_above) {
            action = Some(Above);
        }
        if menu_item(ui, true, Icon::ChevronDown, t.md_row_below) {
            action = Some(Below);
        }
        ui.separator();
        let can_add = self.spans.len() < 12;
        if menu_item(ui, can_add, Icon::ArrowLeft, t.md_col_left) {
            action = Some(Insert(col));
        }
        if menu_item(ui, can_add, Icon::ChevronRight, t.md_col_right) {
            action = Some(Insert(col + 1));
        }
        ui.separator();
        submenu(ui, Icon::Trash, t.md_remove, |ui| {
            if menu_item(ui, !self.header, Icon::Trash, t.md_remove_row) {
                action = Some(DeleteRow);
            }
            if menu_item(ui, self.spans.len() > 2, Icon::Trash, t.md_remove_col) {
                action = Some(DeleteColumn(col));
            }
        });
        action
    }

    // Return one replacement so edits to a column include the header and alignment
    // row, without touching other tables, code fences or surrounding paragraphs.
    fn modify(
        &self,
        notes: &str,
        action: TableAction,
    ) -> Option<(Range<usize>, Zeroizing<String>)> {
        use TableAction::*;
        let start = self.table_start;
        let n = self.spans.len();
        let table = notes.get(start..)?;
        let mut lines = table.split_inclusive('\n');
        let first = lines.next()?;
        let second = lines.next()?;
        if !divider(second, n) {
            return None;
        }
        let newline = if first.ends_with("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let mut result = Zeroizing::new(String::new());
        if matches!(action, Above | Below | DeleteRow) {
            if self.header && !matches!(action, Below) {
                return None;
            }
            let target = if self.header {
                start + first.len()
            } else {
                self.start
            };
            let row = notes.get(target..)?.split_inclusive('\n').next()?;
            let end = target + row.len();
            if matches!(action, DeleteRow) {
                return Some((target..end, result));
            }
            let at = if matches!(action, Above) { target } else { end };
            if at == end && !row.ends_with('\n') {
                result.push_str(newline);
            }
            result.push('|');
            for _ in 0..n {
                result.push_str("  |");
            }
            if at == target || row.ends_with('\n') {
                result.push_str(newline);
            }
            return Some((at..at, result));
        }
        let mut end = start;
        for (i, line) in table.split_inclusive('\n').enumerate() {
            let trimmed = line.trim();
            if !trimmed.contains('|') || trimmed.starts_with("```") {
                break;
            }
            let outer = trimmed.strip_prefix('|').unwrap_or(trimmed);
            let inner = outer.strip_suffix('|').unwrap_or(outer);
            let mut values = inner.split('|').collect::<Vec<_>>();
            if values.len() != n || trimmed.contains("\\|") {
                break;
            }
            match action {
                Insert(col) if col <= n && n < 12 => {
                    values.insert(col, if i == 1 { "---" } else { "  " })
                }
                DeleteColumn(col) if n > 2 && col < n => {
                    values.remove(col);
                }
                _ => return None,
            }
            result.push_str(&line[..line.len() - line.trim_start().len()]);
            result.push('|');
            for value in values {
                result.push_str(value);
                result.push('|');
            }
            result.push_str(&line[line.trim_end().len()..]);
            end += line.len();
        }
        (end > self.start).then_some((start..end, result))
    }

    fn edit(
        &self,
        ui: &mut egui::Ui,
        notes: &str,
        rect: egui::Rect,
        id: egui::Id,
        palette: &VaultPalette,
        t: &Texts,
    ) -> Option<(Range<usize>, Zeroizing<String>)> {
        let mut change = None;
        let width = rect.width() / self.spans.len() as f32;
        let stroke = egui::Stroke::new(1., mix(palette.bg_canvas, palette.border, 0.65));
        let painter = ui.painter().clone();
        if self.header {
            painter.rect_filled(rect, 6., palette.soft_surface());
        } else {
            painter.hline(rect.x_range(), rect.bottom() - 0.5, stroke);
        }
        for (col, span) in self.spans.iter().enumerate() {
            let cell = egui::Rect::from_min_size(
                rect.min + egui::vec2(col as f32 * width, 0.),
                egui::vec2(width, rect.height()),
            );
            let inner = cell.shrink2(egui::vec2(12_f32.min(width * 0.15), 0.));
            if ui.rect_contains_pointer(cell) {
                painter.rect_filled(
                    cell.shrink(1.),
                    5.,
                    mix(palette.bg_canvas, palette.accent, 0.08),
                );
            }
            let cell_id = id.with(("cell", self.start, col));
            let mut value = Zeroizing::new(notes[span.clone()].to_owned());
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt(cell_id)
                    .max_rect(inner)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
            );
            child.shrink_clip_rect(inner);
            let font = if self.header {
                egui::FontId::new(14., semibold())
            } else {
                egui::FontId::proportional(14.)
            };
            let out = egui::TextEdit::singleline(&mut *value)
                .id(cell_id)
                .frame(egui::Frame::NONE)
                .font(font)
                .text_color(if self.header {
                    palette.accent
                } else {
                    palette.text_primary
                })
                .align(egui::Align2::LEFT_CENTER)
                .margin(0)
                .desired_width(inner.width().max(1.))
                .min_size(egui::vec2(0., cell.height()))
                .show(&mut child);
            if self.header && !out.response.has_focus() {
                egui::Response::clone(&out.response).on_hover_text(t.md_table_actions);
            }
            out.response.context_menu(|ui| {
                if let Some(action) = self.actions(ui, t, col) {
                    change = self.modify(notes, action);
                }
            });
            if out.response.has_focus() {
                painter.rect_stroke(
                    cell.shrink(1.),
                    5.,
                    egui::Stroke::new(1., palette.accent),
                    egui::StrokeKind::Inside,
                );
            } else {
                let mut state = out.state;
                state.clear_undoer();
                state.store(ui.ctx(), cell_id);
            }
            // Reject structural input as a whole, keeping the original value intact.
            if out.response.changed() && !value.contains(['|', '\r', '\n']) {
                change = Some((span.clone(), value));
            }
        }
        change
    }
}

fn styled_notes(
    source: &str,
    palette: &VaultPalette,
    font_id: egui::FontId,
    caret: Option<usize>,
    marks: &mut Vec<(usize, Mark)>,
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
    let mut fenced: Option<(&str, bool)> = None;
    let mut table_start = 0;
    let mut table = 0;
    let mut separator = false;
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
        if let Some(info) = start.strip_prefix("```") {
            table = 0;
            let named =
                fenced.map_or_else(|| !info.trim().is_empty(), |(lang, _)| !lang.is_empty());
            let active = if let Some((_, active)) = fenced.take() {
                active
            } else {
                // Look ahead once per opening fence. Each block is scanned at most twice.
                let mut end = index + count;
                let from = (job.text.len() + line.len() + 1).min(source.len());
                let mut until = from;
                let mut next_start = from;
                for next in lines.clone() {
                    end += 1 + next.chars().count();
                    if next.trim_start().starts_with("```") {
                        if until > from && source.as_bytes()[until - 1] == b'\r' {
                            until -= 1;
                        }
                        break;
                    }
                    // Preserve indentation and internal line endings, but exclude
                    // the newline separating the final line from its fence.
                    until = next_start + next.len();
                    next_start = until + 1;
                }
                let active = caret.is_some_and(|n| (index..=end).contains(&n));
                let lang = language_label(info);
                let label = if active {
                    String::new()
                } else {
                    lang.chars().take(24).collect()
                };
                marks.push((
                    index,
                    Mark::Code {
                        end,
                        label,
                        content: from..until,
                    },
                ));
                fenced = Some((lang, active));
                active
            };
            let mut fence = if active { code.clone() } else { hidden(&body) };
            if active {
                fence.color = palette.text_muted;
                fence.background = egui::Color32::TRANSPARENT;
            }
            // Reserve the same space above and below. Named blocks need
            // a little more room for the language caption on the right.
            fence.line_height = Some(if active {
                23.
            } else if named {
                14.
            } else {
                10.
            });
            job.append(line, 14., fence);
            continue;
        }
        if let Some((lang, _)) = fenced {
            append_code(&mut job, line, lang, palette, 14.);
            continue;
        }
        let start_byte = job.text.len();
        let row = cells(line, start_byte);
        let header = table == 0
            && row
                .as_ref()
                .is_some_and(|parts| lines.peek().is_some_and(|l| divider(l, parts.len())));
        if header {
            table_start = start_byte;
            table = row.as_ref().map_or(0, Vec::len);
        }
        if let Some(spans) = row
            && spans.len() == table
        {
            let mut fmt = hidden(&body);
            if separator {
                fmt.line_height = Some(2.);
                separator = false;
            } else {
                fmt.line_height = Some(37.);
                marks.push((
                    index,
                    Mark::Row(TableRow {
                        table_start,
                        start: start_byte,
                        header,
                        spans,
                    }),
                ));
                separator = header;
            }
            job.append(line, 0., fmt);
            continue;
        }
        table = 0;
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
        egui::__run_test_ui(|_ui| {
            result = styled_notes(
                text,
                &palette,
                egui::FontId::proportional(14.),
                None,
                &mut vec![],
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
        egui::__run_test_ui(|_ui| {
            let source = "Ž **bold** and `code`";
            let job = styled_notes(
                source,
                &palette,
                egui::FontId::proportional(14.),
                Some(5),
                &mut vec![],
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
            );
            assert_eq!(job.text, source);
            assert_eq!(marks.len(), 5);
            let Mark::Task(byte, true) = marks[0].1 else {
                panic!()
            };
            assert_eq!(&source[byte..byte + 1], "x");
            let original = source.clone();
            show(
                ui,
                &mut source,
                &palette,
                340.,
                Uuid::nil(),
                texts(Language::English),
            );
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
            let mut output = ctx.run_ui(input, |ui| {
                show(ui, notes, &palette, 360., entry, texts(Language::English))
            });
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
    #[test]
    fn clicking_and_typing_in_owner_keeps_the_grid_and_neighbours() {
        let ctx = egui::Context::default();
        let palette = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        let entry = Uuid::nil();
        let id = egui::Id::unique(("relay_note", entry));
        let original = "Žinutė\n| Service | Owner | Status |\n|---|:---:|---|\n| Storage | Platform | Ready |\n| Monitoring | Operations | Pending |";
        let mut notes = original.to_owned();
        let start = notes.find("| Storage").unwrap();
        let cell = |col: usize| id.with(("cell", start, col));
        let frame = |notes: &mut String, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                events,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(850., 500.),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                show(ui, notes, &palette, 360., entry, texts(Language::English))
            });
            output.textures_delta.clear();
        };
        frame(&mut notes, vec![]);
        frame(&mut notes, vec![]);
        let rect = |col| ctx.read_response(cell(col)).unwrap().rect;
        let before = rect(2);
        let pos = rect(1).center();
        assert!(rect(0).right() <= rect(1).left() + 1.);
        for pressed in [true, false] {
            frame(
                &mut notes,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert!(ctx.memory(|m| m.has_focus(cell(1))));
        let mut state = egui::TextEdit::load_state(&ctx, cell(1)).unwrap();
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                CCursor::new(0usize),
                CCursor::end_of_str("Platform"),
            )));
        state.store(&ctx, cell(1));
        for text in ["Šiaurės", " ", "komanda"] {
            frame(&mut notes, vec![egui::Event::Text(text.into())]);
        }
        assert_eq!(notes, original.replace("Platform", "Šiaurės komanda"));
        assert_eq!(rect(2), before);
        assert!(rect(1).left() - rect(0).right() >= 22.);
        for pressed in [true, false] {
            frame(
                &mut notes,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Secondary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert!(ctx.read_response(cell(1)).unwrap().context_menu_opened());
    }
    #[test]
    fn table_operations_preserve_alignment_and_surrounding_notes() {
        use TableAction::*;
        let head = "Žinutė\r\n";
        let table =
            "| Service | Owner | Status |\r\n|---|:---:|---:|\r\n| Disk | Ops | Ready |\r\n";
        let tail = "\r\n| a | b | c |\r\n|---|---|---|";
        let original = format!("{head}{table}{tail}");
        let modify = |text: &str, needle: &str, action| {
            let start = text.find(needle).unwrap();
            let row = TableRow {
                table_start: head.len(),
                start,
                header: start == head.len(),
                spans: cells(text[start..].lines().next().unwrap(), start).unwrap(),
            };
            let (range, value) = row.modify(text, action).unwrap();
            let mut next = text.to_owned();
            next.replace_range(range, &value);
            next
        };
        let expanded = modify(&original, "| Disk", Insert(1));
        assert!(expanded.contains("|---|---|:---:|---:|"));
        assert!(expanded.contains("| Disk |  | Ops | Ready |"));
        assert_eq!(modify(&expanded, "| Service", DeleteColumn(1)), original);
        for (needle, action) in [("| Disk", Above), ("| Disk", Below), ("| Service", Below)] {
            let added = modify(&original, needle, action);
            assert_eq!(modify(&added, "|  |", DeleteRow), original);
        }
        let last = "Žinutė\r\nA | B\r\n--- | ---\r\n1 | 2";
        assert_eq!(modify(last, "1 | 2", Below), format!("{last}\r\n|  |  |"));
    }
    #[test]
    fn caret_reveals_both_fences_of_only_its_own_block() {
        let p = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        let source = "Žinutė\n```shell\necho \"Labas\" 42\n\n```\nAfter\n```sh\n# comment\n```";
        let start = source[..source.find("```shell").unwrap()].chars().count();
        let end = source[..source.find("\nAfter").unwrap()].chars().count();
        let second = source[..source.find("# comment").unwrap()].chars().count();
        for caret in [
            None,
            Some(start - 1),
            Some(start),
            Some(start + 11),
            Some(end - 4),
            Some(end),
            Some(end + 1),
            Some(second),
        ] {
            let mut marks = Vec::new();
            let job = styled_notes(
                source,
                &p,
                egui::FontId::proportional(14.),
                caret,
                &mut marks,
            );
            assert_eq!(job.text, source);
            let first_active = caret.is_some_and(|i| (start..=end).contains(&i));
            let second_active = caret == Some(second);
            let labels = marks
                .iter()
                .map(|(_, m)| match m {
                    Mark::Code { label, .. } => label.as_str(),
                    _ => panic!(),
                })
                .collect::<Vec<_>>();
            assert_eq!(
                labels,
                [
                    if first_active { "" } else { "Shell" },
                    if second_active { "" } else { "Shell" }
                ]
            );
            let mut fences = Vec::new();
            let mut colors = Vec::new();
            for section in &job.sections {
                let token = &job.text[section.byte_range.start.0..section.byte_range.end.0];
                if token.starts_with("```") {
                    fences.push(section.format.color != egui::Color32::TRANSPARENT);
                }
                if matches!(token, "echo" | "\"Labas\"" | "42") {
                    colors.push(section.format.color);
                }
            }
            assert_eq!(
                fences,
                [first_active, first_active, second_active, second_active]
            );
            assert_eq!(colors.len(), 3);
            assert_eq!(colors[0], p.warning);
            assert_eq!(colors[1], p.success);
            assert_ne!(colors[1], colors[2]);
        }
    }
    #[test]
    fn unfinished_shell_and_unicode_stay_editable() {
        let source = "```bash\r\necho \"Žalias 🌱\"\r\n\n# komentaras\n\necho 'rašau";
        for (i, _) in source.char_indices().chain([(source.len(), ' ')]) {
            assert_eq!(layout(&source[..i]).text, source[..i]);
        }
    }
    #[test]
    fn short_code_after_a_table_uses_the_editor_width_and_balanced_insets() {
        let ctx = egui::Context::default();
        let p = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        let mut notes =
            String::from("| A | B | C |\n|---|---|---|\n| a | b | c |\n\n```\necho\n```");
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000., 500.),
                )),
                ..Default::default()
            },
            |ui| {
                show(
                    ui,
                    &mut notes,
                    &p,
                    400.,
                    Uuid::nil(),
                    texts(Language::English),
                );
            },
        );
        output.textures_delta.clear();
        fn find(shape: &egui::Shape, fill: egui::Color32) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, fill)),
                egui::Shape::Rect(r) if r.fill == fill => Some(r.rect),
                _ => None,
            }
        }
        let visible = |color| {
            output
                .shapes
                .iter()
                .find_map(|s| find(&s.shape, color).map(|rect| rect.intersect(s.clip_rect)))
                .unwrap()
        };
        let header = visible(p.soft_surface());
        let block = visible(code_surface(&p));
        assert!(header.width() > 850.);
        assert!(
            (block.width() - header.width()).abs() < 1.,
            "{block:?} vs {header:?}"
        );
        let job = layout(&notes);
        let fences: Vec<_> = job
            .sections
            .iter()
            .filter(|s| &job.text[s.byte_range.start.0..s.byte_range.end.0] == "```")
            .map(|s| s.format.line_height)
            .collect();
        assert_eq!(fences, [Some(10.), Some(10.)]);
    }
    #[test]
    fn caption_copies_only_the_clicked_block_without_entering_edit_mode() {
        let ctx = egui::Context::default();
        let p = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        let entry = Uuid::nil();
        let original = "Žinutė\n```sh\nother\n```\n\n```shell\r\n  echo Žodis\r\n\r\n  echo test\r\n```\r\nAfter";
        let mut notes = original.to_owned();
        let offset = original[..original.find("```shell").unwrap()]
            .chars()
            .count();
        let editor = egui::Id::unique(("relay_note", entry));
        let caption = editor.with(("code_caption", offset));
        let mut frame = |events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    events,
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800., 520.),
                    )),
                    ..Default::default()
                },
                |ui| show(ui, &mut notes, &p, 420., entry, texts(Language::English)),
            );
            out.textures_delta.clear();
            out.platform_output
        };
        frame(vec![]);
        frame(vec![]);
        let pos = ctx.read_response(caption).unwrap().rect.center();
        let hover = frame(vec![egui::Event::PointerMoved(pos)]);
        assert_eq!(hover.cursor_icon, egui::CursorIcon::PointingHand);
        let click = |pressed| egui::Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        frame(vec![click(true)]);
        let out = frame(vec![click(false)]);
        let copied = out
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(text) => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(copied, ["  echo Žodis\r\n\r\n  echo test"]);
        assert!(!ctx.memory(|m| m.has_focus(editor)));
        assert_eq!(notes, original);
    }
}

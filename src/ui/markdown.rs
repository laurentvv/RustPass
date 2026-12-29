//! Safe, zero-network Markdown parser and `egui` renderer for KDBX `Notes`.
//!
//! Security invariants:
//! - Raw HTML is disabled and rendered as literal plain text.
//! - Remote images are never fetched (`![alt](url)` renders as inert text).
//! - External links open only on explicit click and only for `http://` / `https://` URLs.
//! - Stateless rendering directly from `&str`, so locking a vault leaves no rendered cache behind.

use crate::ui::themes::{VaultPalette, mix};
use crate::ui::vectors::{Icon, paint_icon};
use crate::ui::widgets::semibold_text;
use eframe::egui::{
    self, Color32, CornerRadius, Rect, RichText, Role, Sense, Shape, Stroke, StrokeKind, UiBuilder,
    WidgetInfo, vec2,
};

/// A block-level Markdown element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph(String),
    BulletItem(String),
    TaskItem {
        checked: bool,
        text: String,
    },
    BlockQuote(String),
    CodeBlock {
        lang: String,
        code: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Rule,
}

/// An inline Markdown span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineSpan {
    Text(String),
    Bold(String),
    Italic(String),
    Code(String),
    /// Only produced for `http://` or `https://` targets.
    SafeLink {
        label: String,
        url: String,
    },
}

/// Returns `true` only for explicit `http://` or `https://` URLs without control chars or spaces.
#[must_use]
pub fn is_safe_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn split_table_row(line: &str) -> Option<Vec<String>> {
    let t = line.trim();
    if !t.contains('|') {
        return None;
    }
    let inner = t.strip_prefix('|').unwrap_or(t);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let cells: Vec<String> = inner.split('|').map(|c| c.trim().to_string()).collect();
    if cells.len() >= 2 { Some(cells) } else { None }
}

fn is_table_separator(line: &str, expected_cols: usize) -> bool {
    let Some(cells) = split_table_row(line) else {
        return false;
    };
    if cells.len() != expected_cols {
        return false;
    }
    cells.iter().all(|c| {
        let s = c.trim_matches(':');
        !s.is_empty() && s.chars().all(|ch| ch == '-')
    })
}

/// Parses Markdown text into safe block elements (HTML disabled, O(N) single pass).
#[must_use]
pub fn parse_markdown(input: &str) -> Vec<Block> {
    let lines: Vec<&str> = input.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block (```lang ... ```)
        if let Some(rest) = trimmed.strip_prefix("```") {
            let lang = rest.trim().to_string();
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1; // closing fence
            }
            blocks.push(Block::CodeBlock {
                lang,
                code: code_lines.join("\n"),
            });
            continue;
        }

        // Horizontal rule
        if trimmed.len() >= 3
            && (trimmed.chars().all(|c| c == '-' || c == ' ')
                && trimmed.chars().filter(|&c| c == '-').count() >= 3
                || trimmed.chars().all(|c| c == '*' || c == ' ')
                    && trimmed.chars().filter(|&c| c == '*').count() >= 3)
            && !trimmed.starts_with("- ")
            && !trimmed.starts_with("* ")
        {
            blocks.push(Block::Rule);
            i += 1;
            continue;
        }

        // ATX Heading (# .. ####)
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=4).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            let text = trimmed[hashes + 1..].trim().to_string();
            blocks.push(Block::Heading {
                level: hashes as u8,
                text,
            });
            i += 1;
            continue;
        }

        // Pipe table (header + separator + 0..N rows)
        if i + 1 < lines.len()
            && let Some(headers) = split_table_row(trimmed)
            && is_table_separator(lines[i + 1], headers.len())
        {
            i += 2;
            let mut rows = Vec::new();
            while i < lines.len() {
                if let Some(mut row) = split_table_row(lines[i]) {
                    row.resize(headers.len(), String::new());
                    rows.push(row);
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(Block::Table { headers, rows });
            continue;
        }

        // Blockquote (> ...)
        if let Some(rest) = trimmed.strip_prefix('>') {
            let mut quote_lines = vec![rest.trim_start().to_string()];
            i += 1;
            while i < lines.len() {
                if let Some(next_rest) = lines[i].trim().strip_prefix('>') {
                    quote_lines.push(next_rest.trim_start().to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(Block::BlockQuote(quote_lines.join("\n")));
            continue;
        }

        // Task list item (- [x] / - [ ] / * [x] / * [ ])
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            if let Some(body) = rest
                .strip_prefix("[x] ")
                .or_else(|| rest.strip_prefix("[X] "))
            {
                blocks.push(Block::TaskItem {
                    checked: true,
                    text: body.trim().to_string(),
                });
            } else if let Some(body) = rest.strip_prefix("[ ] ") {
                blocks.push(Block::TaskItem {
                    checked: false,
                    text: body.trim().to_string(),
                });
            } else {
                blocks.push(Block::BulletItem(rest.trim().to_string()));
            }
            i += 1;
            continue;
        }

        // Paragraph: coalesce consecutive plain lines until a blank line or block starter.
        let mut para = vec![trimmed.to_string()];
        i += 1;
        while i < lines.len() {
            let next = lines[i].trim();
            if next.is_empty()
                || next.starts_with("```")
                || next.starts_with('#')
                || next.starts_with('>')
                || next.starts_with("- ")
                || next.starts_with("* ")
                || (i + 1 < lines.len()
                    && split_table_row(next)
                        .is_some_and(|h| is_table_separator(lines[i + 1], h.len())))
            {
                break;
            }
            para.push(next.to_string());
            i += 1;
        }
        blocks.push(Block::Paragraph(para.join(" ")));
    }

    blocks
}

/// Parses inline emphasis, inline code, and safe `http(s)://` links.
/// Raw HTML and remote images (`![alt](url)`) stay inert plain text.
#[must_use]
pub fn parse_inline(text: &str) -> Vec<InlineSpan> {
    let mut spans = Vec::new();
    let mut buf = String::new();
    let bytes = text.as_bytes();
    let mut i = 0;

    let flush = |buf: &mut String, spans: &mut Vec<InlineSpan>| {
        if !buf.is_empty() {
            spans.push(InlineSpan::Text(std::mem::take(buf)));
        }
    };

    while i < bytes.len() {
        // Inline code: `...`
        if bytes[i] == b'`'
            && let Some(rel_end) = text[i + 1..].find('`')
            && rel_end > 0
        {
            flush(&mut buf, &mut spans);
            spans.push(InlineSpan::Code(text[i + 1..i + 1 + rel_end].to_string()));
            i += rel_end + 2;
            continue;
        }

        // Bold: **...**
        if text[i..].starts_with("**")
            && let Some(rel_end) = text[i + 2..].find("**")
            && rel_end > 0
        {
            flush(&mut buf, &mut spans);
            spans.push(InlineSpan::Bold(text[i + 2..i + 2 + rel_end].to_string()));
            i += rel_end + 4;
            continue;
        }

        // Italic: *...* (not **)
        if bytes[i] == b'*'
            && !text[i..].starts_with("**")
            && let Some(rel_end) = text[i + 1..].find('*')
            && rel_end > 0
        {
            flush(&mut buf, &mut spans);
            spans.push(InlineSpan::Italic(text[i + 1..i + 1 + rel_end].to_string()));
            i += rel_end + 2;
            continue;
        }

        // Remote image ![alt](url): never fetch, render safely as inert text.
        if text[i..].starts_with("![")
            && let Some(mid) = text[i + 2..].find("](")
            && let Some(end) = text[i + 2 + mid + 2..].find(')')
        {
            let alt = &text[i + 2..i + 2 + mid];
            buf.push_str(&format!("[image: {alt}]"));
            i += 2 + mid + 2 + end + 1;
            continue;
        }

        // Link: [label](url) — clickable only for safe http/https URLs.
        if bytes[i] == b'['
            && let Some(mid) = text[i + 1..].find("](")
            && let Some(end) = text[i + 1 + mid + 2..].find(')')
        {
            let label = &text[i + 1..i + 1 + mid];
            let url = text[i + 1 + mid + 2..i + 1 + mid + 2 + end].trim();
            if is_safe_http_url(url) && !label.is_empty() {
                flush(&mut buf, &mut spans);
                spans.push(InlineSpan::SafeLink {
                    label: label.to_string(),
                    url: url.to_string(),
                });
                i += 1 + mid + 2 + end + 1;
                continue;
            }
        }

        // Advance one UTF-8 char
        let ch = text[i..].chars().next().expect("valid utf8 boundary");
        buf.push(ch);
        i += ch.len_utf8();
    }

    flush(&mut buf, &mut spans);
    spans
}

fn render_inline(ui: &mut egui::Ui, text: &str, palette: &VaultPalette) {
    let spans = parse_inline(text);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for span in spans {
            match span {
                InlineSpan::Text(s) => {
                    ui.label(s);
                }
                InlineSpan::Bold(s) => {
                    ui.label(semibold_text(s, 14.0));
                }
                InlineSpan::Italic(s) => {
                    ui.label(RichText::new(s).italics());
                }
                InlineSpan::Code(s) => {
                    ui.label(
                        RichText::new(format!(" {s} "))
                            .monospace()
                            .size(13.0)
                            .color(palette.accent)
                            .background_color(code_fill(palette)),
                    );
                }
                InlineSpan::SafeLink { label, url } => {
                    if ui
                        .link(RichText::new(label).underline())
                        .on_hover_text(&url)
                        .clicked()
                    {
                        let _ = open::that(&url);
                    }
                }
            }
        }
    });
}

/// The same display-only formatter is used by the inspector and the note editor.
pub(crate) fn language_label(info: &str) -> &str {
    let name = info.split_whitespace().next().unwrap_or("");
    match name.to_ascii_lowercase().as_str() {
        "shell" | "sh" => "Shell",
        "bash" => "Bash",
        "zsh" => "Zsh",
        "python" | "py" => "Python",
        "rs" | "rust" => "Rust",
        "json" => "JSON",
        "yaml" | "yml" => "YAML",
        "js" | "javascript" => "JavaScript",
        "ts" | "typescript" => "TypeScript",
        "sql" => "SQL",
        "powershell" | "ps1" => "PowerShell",
        _ => name,
    }
}

/// The app's ClipboardOutput hook routes CopyText through its timed clipboard.
pub(crate) fn code_caption(
    ui: &mut egui::Ui,
    id: egui::Id,
    anchor: egui::Pos2,
    label: &str,
    code: &str,
    p: &VaultPalette,
) -> f32 {
    let text = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(11.5),
        p.text_muted,
    );
    let rect = egui::Align2::RIGHT_TOP.anchor_size(anchor, text.size());
    let hit = rect.expand2(vec2(7., 5.));
    let mut color = p.text_muted;
    if !code.is_empty() {
        let response = ui
            .interact(hit, id, Sense::click_and_drag())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        // Keep the underlying editor from revealing the fence before release.
        if response.is_pointer_button_down_on() {
            response.request_focus();
        }
        if response.hovered() || response.has_focus() || response.is_pointer_button_down_on() {
            ui.painter().rect_filled(
                hit,
                4.,
                mix(
                    code_surface(p),
                    p.accent,
                    if response.is_pointer_button_down_on() {
                        0.25
                    } else {
                        0.13
                    },
                ),
            );
            color = p.accent;
        }
        if response.clicked() {
            ui.ctx().copy_text(code.to_owned());
            if response.hovered() {
                response.surrender_focus();
            }
        }
    }
    ui.painter()
        .galley_with_override_text_color(rect.min, text, color);
    rect.width()
}

pub(crate) fn code_surface(p: &VaultPalette) -> Color32 {
    mix(
        p.bg_canvas,
        p.text_primary,
        if p.dark { 0.065 } else { 0.045 },
    )
}

pub(crate) fn append_code(
    job: &mut egui::text::LayoutJob,
    line: &str,
    lang: &str,
    p: &VaultPalette,
    indent: f32,
) {
    let mut fmt = egui::text::TextFormat {
        font_id: egui::FontId::monospace(14.),
        line_height: Some(21.),
        ..Default::default()
    };
    let mut gap = indent;
    let mut token = |s: &str, color| {
        fmt.color = color;
        job.append(s, gap, fmt.clone());
        gap = 0.;
        if let Some(part) = job.sections.last_mut() {
            part.wrap_indent = indent;
        }
    };
    if !matches!(lang, "Shell" | "Bash" | "Zsh") {
        token(line, p.text_primary);
        return;
    }
    // Lexical colouring only. Always consume complete Unicode characters.
    let mut rest = line;
    let mut command = true;
    while let Some(ch) = rest.chars().next() {
        let split = |c: char| c.is_whitespace() || ";&|<>(){}\"'".contains(c);
        let mut len = ch.len_utf8();
        let mut color = p.text_primary;
        if ch == '#'
            && (rest.len() == line.len()
                || line[..line.len() - rest.len()].ends_with(char::is_whitespace))
        {
            token(rest, p.text_muted);
            break;
        } else if ch == '"' || ch == '\'' {
            let mut escaped = false;
            for c in rest[len..].chars() {
                len += c.len_utf8();
                if !escaped && c == ch {
                    break;
                }
                escaped = !escaped && ch == '"' && c == '\\';
            }
            color = p.success;
            command = false;
        } else if ch.is_whitespace() {
            len = rest.len() - rest.trim_start().len();
        } else if split(ch) {
            command = ";&|({".contains(ch);
        } else {
            len = rest.find(split).unwrap_or(rest.len());
            let word = &rest[..len];
            if word.bytes().all(|b| b.is_ascii_digit()) {
                color = if p.dark {
                    Color32::from_rgb(193, 160, 255)
                } else {
                    Color32::from_rgb(111, 55, 166)
                };
            } else if word.starts_with('$') {
                color = p.accent;
            } else if command
                || word.starts_with('-')
                || matches!(
                    word,
                    "if" | "then" | "fi" | "else" | "for" | "do" | "done" | "in"
                )
            {
                color = p.warning;
            }
            command = matches!(word, "sudo" | "then" | "do" | "else" | "if");
        }
        token(&rest[..len], color);
        rest = &rest[len..];
    }
}

/// Background of inline code and code blocks.
fn code_fill(palette: &VaultPalette) -> Color32 {
    if palette.dark {
        palette.bg_canvas
    } else {
        palette.bg_sidebar
    }
}

/// Read-only task marker: drawn rather than a real checkbox, since previews never edit notes.
fn task_marker(ui: &mut egui::Ui, checked: bool, palette: &VaultPalette) {
    let (rect, response) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
    let square = rect.shrink(1.5);
    if checked {
        ui.painter().rect_filled(square, 4.0, palette.accent);
        paint_icon(
            ui.painter(),
            square.shrink(2.0),
            Icon::Check,
            palette.on_accent,
        );
    } else {
        ui.painter().rect_stroke(
            square,
            4.0,
            Stroke::new(1.3, palette.text_muted),
            StrokeKind::Inside,
        );
    }
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, false, checked, ""));
}

fn render_table(
    ui: &mut egui::Ui,
    headers: &[String],
    rows: &[Vec<String>],
    palette: &VaultPalette,
) {
    let width = ui.available_width();
    let column = width / headers.len().max(1) as f32;
    let row_ui = |ui: &mut egui::Ui, cells: &[String], header: bool| {
        // Reserve the background first so it is painted under the measured cell text.
        let background = ui.painter().add(Shape::Noop);
        let origin = ui.cursor().min;
        let mut height: f32 = 0.0;
        for (i, cell) in cells.iter().take(headers.len()).enumerate() {
            let rect = Rect::from_min_size(
                origin + vec2(column * i as f32 + 12.0, 8.0),
                vec2((column - 18.0).max(20.0), f32::INFINITY),
            );
            let mut cell_ui = ui.new_child(UiBuilder::new().id_salt(i).max_rect(rect));
            if header {
                cell_ui.label(semibold_text(cell, 13.5).color(palette.accent));
            } else {
                render_inline(&mut cell_ui, cell, palette);
            }
            height = height.max(cell_ui.min_rect().height());
        }
        let rect = Rect::from_min_size(origin, vec2(width, height + 16.0));
        if header {
            let radius = CornerRadius {
                nw: 8,
                ne: 8,
                sw: 0,
                se: 0,
            };
            let fill = if palette.dark {
                palette.bg_surface
            } else {
                palette.bg_elevated
            };
            ui.painter()
                .set(background, Shape::rect_filled(rect, radius, fill));
        } else {
            ui.painter().hline(
                rect.x_range(),
                rect.bottom(),
                Stroke::new(1.0, palette.hairline()),
            );
        }
        ui.allocate_rect(rect, Sense::hover());
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.push_id("head", |ui| row_ui(ui, headers, true));
        for (i, row) in rows.iter().enumerate() {
            ui.push_id(i, |ui| row_ui(ui, row, false));
        }
    });
}

/// Renders Markdown notes in read-only mode inside `ui`.
pub fn render_markdown_preview(
    ui: &mut egui::Ui,
    source: &str,
    palette: &VaultPalette,
    id_salt: impl egui::AsIdSalt,
) {
    let blocks = parse_markdown(source);
    ui.push_id(id_salt, |ui| {
        for (idx, block) in blocks.iter().enumerate() {
            match block {
                Block::Heading { level, text } => {
                    let size = match level {
                        1 => 20.0,
                        2 => 17.5,
                        3 => 15.5,
                        _ => 14.0,
                    };
                    if idx > 0 {
                        ui.add_space(8.0);
                    }
                    ui.label(semibold_text(text, size).color(palette.text_primary));
                }
                Block::Paragraph(text) => {
                    render_inline(ui, text, palette);
                }
                Block::BulletItem(text) => {
                    ui.horizontal_top(|ui| {
                        ui.add_space(4.0);
                        ui.label(RichText::new("•").color(palette.accent));
                        render_inline(ui, text, palette);
                    });
                }
                Block::TaskItem { checked, text } => {
                    ui.horizontal_top(|ui| {
                        task_marker(ui, *checked, palette);
                        ui.add_space(2.0);
                        render_inline(ui, text, palette);
                    });
                }
                Block::BlockQuote(text) => {
                    let inner = egui::Frame::NONE
                        .fill(mix(palette.soft_surface(), palette.accent, 0.08))
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin {
                            left: 16,
                            right: 10,
                            top: 8,
                            bottom: 8,
                        })
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.visuals_mut().override_text_color = Some(palette.text_muted);
                            for line in text.lines() {
                                render_inline(ui, line, palette);
                            }
                        });
                    let mut bar = inner.response.rect;
                    bar.set_width(3.0);
                    ui.painter().rect_filled(bar, 1.5, palette.accent);
                }
                Block::CodeBlock { lang, code } => {
                    let label = language_label(lang);
                    let inset = if label.is_empty() { 10 } else { 14 };
                    egui::Frame::NONE
                        .fill(code_surface(palette))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::symmetric(14, inset))
                        .show(ui, |ui| {
                            let width = ui.available_width();
                            ui.set_width(width);
                            // The caption shares the first line without consuming a row.
                            let reserved = if label.is_empty() {
                                0.
                            } else {
                                let anchor =
                                    ui.available_rect_before_wrap().right_top() + vec2(2., -2.);
                                let caption = label.chars().take(24).collect::<String>();
                                code_caption(
                                    ui,
                                    ui.make_persistent_id(("code_caption", idx)),
                                    anchor,
                                    &caption,
                                    code,
                                    palette,
                                ) + 14.
                            };
                            let mut job = egui::text::LayoutJob::default();
                            for (i, line) in code.split('\n').enumerate() {
                                if i > 0 {
                                    job.append("\n", 0., Default::default());
                                }
                                append_code(&mut job, line, label, palette, 0.);
                            }
                            ui.scope(|ui| {
                                ui.set_width((width - reserved).max(1.));
                                ui.add(egui::Label::new(job).wrap());
                            });
                        });
                }
                Block::Table { headers, rows } => {
                    ui.push_id(("md_table", idx), |ui| {
                        render_table(ui, headers, rows, palette);
                    });
                }
                Block::Rule => {
                    ui.separator();
                }
            }
            ui.add_space(4.0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headings_tasks_quotes_tables_and_code_blocks() {
        let src = "\
## Before the change
Confirm the **maintenance window** with `kubectl`.

- [x] Verify backup
- [ ] Move workloads
- Regular bullet

> Keep one host available.

| Service | Status |
| --- | --- |
| Storage | Ready |

```sh
kubectl get nodes
```
";
        let blocks = parse_markdown(src);
        assert!(matches!(blocks[0], Block::Heading { level: 2, .. }));
        assert!(matches!(blocks[1], Block::Paragraph(_)));
        assert_eq!(
            blocks[2],
            Block::TaskItem {
                checked: true,
                text: "Verify backup".to_string()
            }
        );
        assert_eq!(
            blocks[3],
            Block::TaskItem {
                checked: false,
                text: "Move workloads".to_string()
            }
        );
        assert_eq!(blocks[4], Block::BulletItem("Regular bullet".to_string()));
        assert_eq!(
            blocks[5],
            Block::BlockQuote("Keep one host available.".to_string())
        );
        assert_eq!(
            blocks[6],
            Block::Table {
                headers: vec!["Service".to_string(), "Status".to_string()],
                rows: vec![vec!["Storage".to_string(), "Ready".to_string()]],
            }
        );
        assert_eq!(
            blocks[7],
            Block::CodeBlock {
                lang: "sh".to_string(),
                code: "kubectl get nodes".to_string(),
            }
        );
    }

    #[test]
    fn neutralizes_raw_html_remote_images_and_unsafe_links() {
        let spans = parse_inline(
            "<script>alert(1)</script> ![logo](https://evil.example/a.png) [bad](javascript:alert(1)) [ok](https://example.org/docs)",
        );
        // Raw HTML and unsafe links stay plain Text; remote image is inert text; only https link is SafeLink.
        let safe_links: Vec<_> = spans
            .iter()
            .filter(|s| matches!(s, InlineSpan::SafeLink { .. }))
            .collect();
        assert_eq!(
            safe_links,
            vec![&InlineSpan::SafeLink {
                label: "ok".to_string(),
                url: "https://example.org/docs".to_string(),
            }]
        );
        let text_joined: String = spans
            .iter()
            .filter_map(|s| match s {
                InlineSpan::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert!(text_joined.contains("<script>alert(1)</script>"));
        assert!(text_joined.contains("[image: logo]"));
        assert!(text_joined.contains("[bad](javascript:alert(1))"));
    }

    #[test]
    fn safe_url_validation() {
        assert!(is_safe_http_url("https://example.org/runbook"));
        assert!(is_safe_http_url("http://192.168.1.10/"));
        assert!(!is_safe_http_url("javascript:alert(1)"));
        assert!(!is_safe_http_url("file:///C:/Windows/System32/calc.exe"));
        assert!(!is_safe_http_url("https://example.org/a b"));
    }
    #[test]
    fn preview_caption_shares_the_first_line_without_covering_code() {
        let p = crate::ui::themes::resolve_palette(crate::settings::ThemeChoice::RelayDark);
        for line in [
            "echo demo",
            "echo alpha beta gamma delta epsilon zeta eta theta iota kappa lambda",
        ] {
            let ctx = egui::Context::default();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(300., 420.))),
                    ..Default::default()
                },
                |ui| {
                    render_markdown_preview(ui, &format!("```shell\n{line}\n```"), &p, "preview");
                },
            );
            output.textures_delta.clear();
            let bounds = |text: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        Shape::Text(t) if t.galley.text() == text => {
                            Some(t.galley.rect.translate(t.pos.to_vec2()))
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let caption = bounds("Shell");
            let command = bounds(line);
            assert!(
                (command.top() - caption.top()).abs() <= 4.,
                "{command:?} {caption:?}"
            );
            assert!(command.right() + 7. <= caption.left());
        }
    }
}

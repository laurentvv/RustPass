//! Resolution-independent vector icons painted directly with `egui::Painter`.
//!
//! Glyph outlines come from the Lucide icon set (see `assets/licenses/Lucide-LICENSE.txt`).
//! They are stored as SVG path data on a 24×24 grid, flattened once, then scaled and stroked
//! at paint time, so icons stay crisp at any zoom level and never depend on font glyphs.

use eframe::egui::{self, Color32, Pos2, Rect, Sense, Shape, Stroke, Vec2, pos2};
use std::sync::OnceLock;

/// Side of the design grid every glyph is authored on.
const GRID: f32 = 24.0;
/// Stroke width on the design grid.
const STROKE: f32 = 1.85;

/// One drawing primitive on the 24×24 design grid.
enum Prim {
    /// SVG path data (`M L H V C S A Z`, absolute or relative).
    Path(&'static str),
    /// `cx, cy, r`
    Circle(f32, f32, f32),
    /// `x, y, width, height, corner radius`
    Rect(f32, f32, f32, f32, f32),
}

macro_rules! icons {
    ($($(#[$meta:meta])* $name:ident => [$($prim:expr),+ $(,)?]),+ $(,)?) => {
        /// Semantic vector icons used across the desktop interface.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Icon { $($(#[$meta])* $name),+ }

        impl Icon {
            /// Every icon, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            fn prims(self) -> &'static [Prim] {
                use Prim::{Circle, Path, Rect};
                match self { $(Self::$name => {
                    const PRIMS: &[Prim] = &[$($prim),+];
                    PRIMS
                }),+ }
            }
        }
    };
}

icons! {
    Sliders => [
        Path("M3 6h4M11 6h10M3 12h10M17 12h4M3 18h5M12 18h9"),
        Circle(9.0, 6.0, 2.0), Circle(15.0, 12.0, 2.0), Circle(10.0, 18.0, 2.0),
    ],
    Palette => [
        Path("M12 2C6 2 2 6 2 12C2 18 7 22 12 22c2 0 3-2 2-4c-1-2 0-3 2-3h2c6 0 5-13-6-13Z"),
        Circle(7.0, 12.0, 0.8), Circle(10.0, 7.5, 0.8), Circle(16.0, 8.5, 0.8),
    ],
    Menu => [Path("M4 5h16M4 12h16M4 19h16")],
    Sidebar => [Rect(3.0, 3.0, 18.0, 18.0, 2.0), Path("M9 3v18")],
    Search => [Path("m21 21-4.34-4.34"), Circle(11.0, 11.0, 8.0)],
    Sun => [
        Circle(12.0, 12.0, 4.0),
        Path("M12 2v2M12 20v2m-7.07-17.07 1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"),
    ],
    Moon => [Path("M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401")],
    Hello => [
        Path("M3 8V5A2 2 0 0 1 5 3H8M16 3H19A2 2 0 0 1 21 5V8M21 16V19A2 2 0 0 1 19 21H16M8 21H5A2 2 0 0 1 3 19V16"),
        Path("M8 9V10M16 9V10M8 14C10 17.5 14 17.5 16 14"),
    ],
    Fingerprint => [
        Path("M5.7 4.3C9.5 1.1 15.5 1.4 19 5"),
        Path("M2.6 13.3C2.6 8.1 6.6 5.3 12 5.3C17.4 5.3 21.4 9 21.4 13.3"),
        Path("M4.3 17.4C5.7 15.4 5.1 13 6.3 11.1C8.8 7 15.6 7.6 17.6 11.7C18.6 13.8 17.8 16.1 19.7 18.1"),
        Path("M7.1 20C8.9 17.5 8.4 15.6 9 13.5C9.9 10.5 14.7 10.8 15 14.1C15.2 16.5 15.4 18.5 17 20.7"),
        Path("M12 14.8C12.1 17.1 11.5 19.6 10.6 21.8M13.7 19.6L14.4 22"),
    ],
    Unlock => [Rect(3.0, 11.0, 18.0, 11.0, 2.0), Path("M7 11V7a5 5 0 0 1 10 0")],
    Lock => [Rect(3.0, 11.0, 18.0, 11.0, 2.0), Path("M7 11V7a5 5 0 0 1 10 0v4")],
    Folder => [Path("M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z")],
    Tag => [
        Path("M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"),
        Path("M7.5 7.5h.01"),
    ],
    Key => [
        Path("M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"),
        Path("M16.5 7.5h.01"),
    ],
    Shield => [
        Path("M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"),
        Path("m9 12 2 2 4-4"),
    ],
    Layers => [
        Path("M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z"),
        Path("M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12"),
        Path("M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17"),
    ],
    Database => [
        Path("M3 5a9 3 0 1 0 18 0a9 3 0 1 0-18 0Z"),
        Path("M3 5v14a9 3 0 0 0 18 0V5M3 12a9 3 0 0 0 18 0"),
    ],
    Server => [
        Rect(2.0, 2.0, 20.0, 8.0, 2.0),
        Rect(2.0, 14.0, 20.0, 8.0, 2.0),
        Path("M6 6h.01M6 18h.01"),
    ],
    Note => [
        Path("M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z"),
        Path("M14 2v5a1 1 0 0 0 1 1h5M10 9H8M16 13H8M16 17H8"),
    ],
    Copy => [
        Rect(8.0, 8.0, 14.0, 14.0, 2.0),
        Path("M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"),
    ],
    Eye => [
        Path("M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"),
        Circle(12.0, 12.0, 3.0),
    ],
    EyeOff => [
        Path("M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.8 10.8 0 0 1-1.444 2.49"),
        Path("M14.084 14.158a3 3 0 0 1-4.242-4.242"),
        Path("M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"),
        Path("m2 2 20 20"),
    ],
    Expand => [Path("M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7")],
    Shrink => [Path("M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7")],
    Edit => [
        Path("M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"),
        Path("m15 5 4 4"),
    ],
    ArrowLeft => [Path("M19 12H5M12 19l-7-7 7-7")],
    ExternalLink => [Path("M7 7h10v10M7 17 17 7")],
    Calendar => [Rect(3.0, 5.0, 18.0, 16.0, 2.0), Path("M8 3v4M16 3v4M3 10h18")],
    ChevronLeft => [Path("m15 18-6-6 6-6")],
    ChevronRight => [Path("m9 18 6-6-6-6")],
    ChevronUp => [Path("m6 15 6-6 6 6")],
    ChevronDown => [Path("m6 9 6 6 6-6")],
    Minus => [Path("M5 12h14")],
    Plus => [Path("M5 12h14M12 5v14")],
    Close => [Path("M18 6 6 18M6 6l12 12")],
    Check => [Path("M20 6 9 17l-5-5")],
    Filter => [Path("M10 20a1 1 0 0 0 .553.895l2 1A1 1 0 0 0 14 21v-7a2 2 0 0 1 .517-1.341L21.74 4.67A1 1 0 0 0 21 3H3a1 1 0 0 0-.742 1.67l7.225 7.989A2 2 0 0 1 10 14z")],
    Settings => [
        Path("M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915"),
        Circle(12.0, 12.0, 3.0),
    ],
    Trash => [Path("M10 11v6M14 11v6M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2")],
    More => [Path("M5 12h.01M12 12h.01M19 12h.01")],
    Warning => [Path("m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3ZM12 9v4M12 17h.01")],
    Attachment => [Path("m16 6-8.414 8.586a2 2 0 0 0 2.829 2.829l8.414-8.586a4 4 0 1 0-5.657-5.657l-8.379 8.551a6 6 0 1 0 8.485 8.485l8.379-8.551")],
    Download => [Path("M12 15V3M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5")],
    Refresh => [
        Path("M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8M21 3v5h-5"),
        Path("M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16M8 16H3v5"),
    ],
    Monitor => [Rect(2.0, 3.0, 20.0, 14.0, 2.0), Path("M8 21h8M12 17v4")],
    Network => [
        Rect(16.0, 16.0, 6.0, 6.0, 1.0),
        Rect(2.0, 16.0, 6.0, 6.0, 1.0),
        Rect(9.0, 2.0, 6.0, 6.0, 1.0),
        Path("M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8"),
    ],
    Terminal => [Path("M12 19h8M4 17l6-6-6-6")],
    Code => [Path("m18 16 4-4-4-4M6 8l-4 4 4 4M14.5 4l-5 16")],
    Blank => [Rect(3.0, 3.0, 18.0, 18.0, 2.0), Path("M8 12h8M12 8v8")],
    Save => [
        Path("M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"),
        Path("M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7M7 3v4a1 1 0 0 0 1 1h7"),
    ],
    Dice => [
        Rect(2.0, 10.0, 12.0, 12.0, 2.0),
        Path("m17.92 14 3.5-3.5a2.24 2.24 0 0 0 0-3l-5-4.92a2.24 2.24 0 0 0-3 0L10 6M6 18h.01M10 14h.01M15 6h.01M18 9h.01"),
    ],
    QrCode => [
        Rect(3.0, 3.0, 5.0, 5.0, 1.0),
        Rect(16.0, 3.0, 5.0, 5.0, 1.0),
        Rect(3.0, 16.0, 5.0, 5.0, 1.0),
        Path("M21 16h-3a2 2 0 0 0-2 2v3M21 21v.01M12 7v3a2 2 0 0 1-2 2H7M3 12h.01M12 3h.01M12 16v.01M16 12h1M21 12v.01M12 21v-1"),
    ],
    Upload => [Path("M12 15V3M7 8l5-5 5 5M3 15v5h18v-5")],
    User => [Circle(12.0, 7.0, 4.0), Path("M4 21v-2c0-7 16-7 16 0v2")],
    Clock => [Circle(12.0, 12.0, 9.0), Path("M12 6v6l4 2")],
    Keyboard => [
        Rect(2.0, 5.0, 20.0, 14.0, 2.0),
        Path("M6 9h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M8 15h8"),
    ],
    Exit => [Path("M10 3H4v18h6M9 12h12M16 7l5 5-5 5")],
    Help => [
        Circle(12.0, 12.0, 9.5),
        Path("M9 9c0-4 6-4 6 0 0 3-3 2-3 5M12 17h.1"),
    ],
    Merge => [Path("M5 21v-4c0-5 7-4 7-10V3M19 21v-4c0-5-7-4-7-10M8 7l4-4 4 4")],
    Info => [Circle(12.0, 12.0, 10.0), Path("M12 16v-4M12 8h.01")],
}

/// One flattened stroke of a glyph, in design-grid coordinates.
struct Contour {
    points: Vec<Pos2>,
    closed: bool,
}

/// Returns the flattened contours of `icon`, computing the whole set once.
fn contours(icon: Icon) -> &'static [Contour] {
    static CACHE: OnceLock<Vec<Vec<Contour>>> = OnceLock::new();
    let all = CACHE.get_or_init(|| {
        Icon::ALL
            .iter()
            .map(|i| i.prims().iter().flat_map(flatten).collect())
            .collect()
    });
    all.get(icon as usize).map_or(&[], Vec::as_slice)
}

fn flatten(prim: &Prim) -> Vec<Contour> {
    match *prim {
        Prim::Path(data) => flatten_path(data),
        Prim::Circle(cx, cy, r) => {
            let points = (0..32)
                .map(|i| {
                    let a = i as f32 / 32.0 * std::f32::consts::TAU;
                    pos2(cx + a.cos() * r, cy + a.sin() * r)
                })
                .collect();
            vec![Contour {
                points,
                closed: true,
            }]
        }
        Prim::Rect(x, y, w, h, r) => {
            let mut points = Vec::with_capacity(28);
            for (cx, cy, start) in [
                (x + w - r, y + r, -90.0_f32),
                (x + w - r, y + h - r, 0.0),
                (x + r, y + h - r, 90.0),
                (x + r, y + r, 180.0),
            ] {
                for step in 0..=6 {
                    let a = (start + step as f32 * 15.0).to_radians();
                    points.push(pos2(cx + a.cos() * r, cy + a.sin() * r));
                }
            }
            vec![Contour {
                points,
                closed: true,
            }]
        }
    }
}

/// Minimal tokenizer for SVG path data (numbers may be glued: `1-.67-.01`).
struct PathScanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl PathScanner<'_> {
    fn skip_separators(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b',')
        {
            self.at += 1;
        }
    }

    fn command(&mut self) -> Option<u8> {
        self.skip_separators();
        let b = *self.bytes.get(self.at)?;
        if b.is_ascii_alphabetic() {
            self.at += 1;
            Some(b)
        } else {
            None
        }
    }

    fn at_number(&mut self) -> bool {
        self.skip_separators();
        self.bytes
            .get(self.at)
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.'))
    }

    fn number(&mut self) -> f32 {
        self.skip_separators();
        let start = self.at;
        let mut seen_dot = false;
        while let Some(&b) = self.bytes.get(self.at) {
            let accept = match b {
                b'0'..=b'9' => true,
                b'-' | b'+' => self.at == start,
                b'.' if !seen_dot => {
                    seen_dot = true;
                    true
                }
                _ => false,
            };
            if !accept {
                break;
            }
            self.at += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0)
    }

    /// Arc flags are single characters and may be glued to the next number.
    fn flag(&mut self) -> bool {
        self.skip_separators();
        let set = self.bytes.get(self.at) == Some(&b'1');
        self.at += 1;
        set
    }
}

fn flatten_path(data: &str) -> Vec<Contour> {
    let mut scan = PathScanner {
        bytes: data.as_bytes(),
        at: 0,
    };
    let mut out: Vec<Contour> = Vec::new();
    let mut points: Vec<Pos2> = Vec::new();
    let mut cur = Pos2::ZERO;
    let mut start = Pos2::ZERO;

    while let Some(cmd) = scan.command() {
        let relative = cmd.is_ascii_lowercase();
        let mut op = cmd.to_ascii_uppercase();
        if op == b'Z' {
            if !points.is_empty() {
                out.push(Contour {
                    points: std::mem::take(&mut points),
                    closed: true,
                });
            }
            cur = start;
            continue;
        }
        while scan.at_number() {
            let base = if relative { cur.to_vec2() } else { Vec2::ZERO };
            if points.is_empty() && op != b'M' {
                points.push(cur);
            }
            match op {
                b'M' => {
                    let p = pos2(scan.number(), scan.number()) + base;
                    if !points.is_empty() {
                        out.push(Contour {
                            points: std::mem::take(&mut points),
                            closed: false,
                        });
                    }
                    points.push(p);
                    cur = p;
                    start = p;
                    // Extra coordinate pairs after a move are implicit line segments.
                    op = b'L';
                }
                b'L' => {
                    cur = pos2(scan.number(), scan.number()) + base;
                    points.push(cur);
                }
                b'H' => {
                    cur.x = scan.number() + base.x;
                    points.push(cur);
                }
                b'V' => {
                    cur.y = scan.number() + base.y;
                    points.push(cur);
                }
                b'C' => {
                    let c1 = pos2(scan.number(), scan.number()) + base;
                    let c2 = pos2(scan.number(), scan.number()) + base;
                    let end = pos2(scan.number(), scan.number()) + base;
                    for i in 1..=10 {
                        let t = i as f32 / 10.0;
                        let u = 1.0 - t;
                        let v = cur.to_vec2() * (u * u * u)
                            + c1.to_vec2() * (3.0 * u * u * t)
                            + c2.to_vec2() * (3.0 * u * t * t)
                            + end.to_vec2() * (t * t * t);
                        points.push(v.to_pos2());
                    }
                    cur = end;
                }
                b'A' => {
                    let (rx, ry) = (scan.number(), scan.number());
                    let _rotation = scan.number(); // every glyph uses 0
                    let (large, sweep) = (scan.flag(), scan.flag());
                    let end = pos2(scan.number(), scan.number()) + base;
                    flatten_arc(&mut points, cur, end, rx, ry, large, sweep);
                    cur = end;
                }
                _ => return out, // unsupported command: covered by the unit test below
            }
        }
    }
    if !points.is_empty() {
        out.push(Contour {
            points,
            closed: false,
        });
    }
    out
}

/// SVG endpoint-parameterized elliptical arc (no rotation), appended without its start point.
fn flatten_arc(
    points: &mut Vec<Pos2>,
    from: Pos2,
    to: Pos2,
    rx: f32,
    ry: f32,
    large: bool,
    sweep: bool,
) {
    if rx <= 0.0 || ry <= 0.0 || from == to {
        points.push(to);
        return;
    }
    // Work on a unit circle, scaling radii up when the endpoints are too far apart.
    let half = (from - to) * 0.5;
    let lambda = (half.x / rx).powi(2) + (half.y / ry).powi(2);
    let grow = lambda.sqrt().max(1.0);
    let (rx, ry) = (rx * grow, ry * grow);
    let (hx, hy) = (half.x / rx, half.y / ry);
    let dist2 = hx * hx + hy * hy;
    let mut k = ((1.0 - dist2).max(0.0) / dist2).sqrt();
    if large == sweep {
        k = -k;
    }
    let (ccx, ccy) = (k * hy, -k * hx);
    let mid = from + (to - from) * 0.5;
    let center = pos2(mid.x + ccx * rx, mid.y + ccy * ry);
    let a0 = (hy - ccy).atan2(hx - ccx);
    let a1 = (-hy - ccy).atan2(-hx - ccx);
    let mut delta = a1 - a0;
    if sweep && delta < 0.0 {
        delta += std::f32::consts::TAU;
    } else if !sweep && delta > 0.0 {
        delta -= std::f32::consts::TAU;
    }
    let steps = ((delta.abs() / 0.26).ceil() as usize).max(2);
    for i in 1..steps {
        let a = a0 + delta * i as f32 / steps as f32;
        points.push(pos2(center.x + a.cos() * rx, center.y + a.sin() * ry));
    }
    points.push(to);
}

/// Paints `icon` centered in `rect`, using its shorter side as the glyph size.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let size = rect.width().min(rect.height());
    let scale = size / GRID;
    let origin = rect.center() - Vec2::splat(size * 0.5);
    let width = (STROKE * scale).max(1.15);
    let stroke = Stroke::new(width, color);

    for contour in contours(icon) {
        let points: Vec<Pos2> = contour
            .points
            .iter()
            .map(|p| origin + p.to_vec2() * scale)
            .collect();
        let (Some(&first), Some(&last)) = (points.first(), points.last()) else {
            continue;
        };
        if !contour.closed && points.len() == 2 && first.distance(last) < 0.1 * scale {
            // `h.01` segments are how Lucide draws dots.
            painter.circle_filled(first, width * 0.8, color);
        } else if contour.closed {
            painter.add(Shape::closed_line(points, stroke));
        } else {
            painter.add(Shape::line(points, stroke));
            painter.circle_filled(first, width * 0.5, color);
            painter.circle_filled(last, width * 0.5, color);
        }
    }
}

/// Allocates a static, non-interactive icon in `ui`.
pub fn draw_icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
}

/// Paints the `RustPass` keyhole mark, filled with `color` and cut out with `hole`.
pub fn paint_logo(painter: &egui::Painter, rect: Rect, color: Color32, hole: Color32) {
    let s = rect.height();
    let at = |x: f32, y: f32| rect.center() + egui::vec2((x - 0.5) * s, (y - 0.5) * s);
    // Outer keyhole, then the same silhouette smaller as the opening.
    let keyhole = |c: Pos2, r: f32, half_top: f32, half_bottom: f32, bottom: f32, col: Color32| {
        painter.circle_filled(c, r * s, col);
        painter.add(Shape::convex_polygon(
            vec![
                c + egui::vec2(-half_top * s, 0.0),
                c + egui::vec2(half_top * s, 0.0),
                pos2(c.x + half_bottom * s, at(0.0, bottom).y),
                pos2(c.x - half_bottom * s, at(0.0, bottom).y),
            ],
            col,
            Stroke::NONE,
        ));
    };
    keyhole(at(0.5, 0.35), 0.33, 0.22, 0.38, 0.97, color);
    keyhole(at(0.5, 0.37), 0.145, 0.07, 0.115, 0.80, hole);
}

/// Closest icon for a standard `KeePass` icon number (`0..=68`); a key when nothing fits better.
#[must_use]
pub const fn keepass_icon(id: u32) -> Icon {
    match id {
        1 | 16 | 35 => Icon::Network,
        3 | 8 => Icon::Server,
        6 | 27 | 38 => Icon::Database,
        7 | 10 | 22 | 28 | 41 | 44 => Icon::Note,
        18 | 23 => Icon::Monitor,
        20 | 34 => Icon::Settings,
        29 | 30 => Icon::Terminal,
        33 => Icon::Code,
        _ => Icon::Key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_flattens_inside_the_design_grid() {
        for &icon in Icon::ALL {
            let shapes = contours(icon);
            assert!(!shapes.is_empty(), "{icon:?} has no contour");
            for c in shapes {
                assert!(c.points.len() >= 2, "{icon:?} has a degenerate contour");
                for p in &c.points {
                    assert!(
                        (-0.5..=24.5).contains(&p.x) && (-0.5..=24.5).contains(&p.y),
                        "{icon:?} leaves the grid at {p:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn path_scanner_handles_glued_numbers_flags_and_implicit_lines() {
        // Relative move, implicit line, glued negatives.
        let c = flatten_path("m9 12 2 2 4-4");
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[0].points,
            vec![pos2(9.0, 12.0), pos2(11.0, 14.0), pos2(15.0, 10.0)]
        );
        // Half circle: endpoints are exact and the bulge follows the sweep flag.
        let arc = flatten_path("M7 11V7a5 5 0 0 1 10 0v4");
        assert_eq!(arc[0].points.last(), Some(&pos2(17.0, 11.0)));
        let top = arc[0].points.iter().map(|p| p.y).fold(f32::MAX, f32::min);
        assert!((top - 2.0).abs() < 0.1, "arc top was {top}");
        // Closing a contour starts the next one from its origin.
        let two = flatten_path("M0 0h4v4zM10 10h.01");
        assert!(two[0].closed && !two[1].closed);
    }
}

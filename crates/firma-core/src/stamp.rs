//! Option D ("Ultra-Compact") monochrome digital signature stamp renderer.
//!
//! Renders a compact, executive-grade monochrome badge in pure PDF vector operators:
//! - Soft off-white fill (#FAFAFA) + crisp hairline neutral border
//! - Sober monochrome padlock vector icon on the left
//! - Bold signer CN, compact timestamp line, and optional reason line (auto-scaled, zero clipping)

use underskrift::error::VisualError;
use underskrift::visual::layout::{AppearanceContext, AppearanceRenderer, CustomAppearanceResult};

/// Default fallback width (in PDF points) when smart-fit isn't specified.
pub const DEFAULT_STAMP_WIDTH: f32 = 165.0;
/// Default compact height (in PDF points) without a reason line.
pub const DEFAULT_STAMP_HEIGHT: f32 = 28.0;
/// Default compact height (in PDF points) when a reason (`Motivo`) line is included.
pub const DEFAULT_STAMP_HEIGHT_WITH_REASON: f32 = 36.0;

/// Compute a tight, smart-fit `(width_pt, height_pt)` footprint for a signer name + optional reason,
/// avoiding wasted whitespace on short names while giving long names room without cramping.
pub fn smart_stamp_size(signer_name: &str, reason: Option<&str>) -> (f32, f32) {
    let clean_reason = reason.and_then(sanitize_reason);
    let h = if clean_reason.is_some() {
        DEFAULT_STAMP_HEIGHT_WITH_REASON
    } else {
        DEFAULT_STAMP_HEIGHT
    };
    let name_w = (signer_name.chars().count() as f32) * 8.4 * 0.58;
    // "Firmado digitalmente · 2026-12-29 19:32 -06:00" = 46 chars
    let date_w = 46.0 * 6.4 * 0.48;
    let reason_w = clean_reason
        .as_ref()
        .map(|r| ((r.chars().count() + 7) as f32) * 6.2 * 0.48)
        .unwrap_or(0.0);
    let text_w = name_w.max(date_w).max(reason_w);
    // pad_x (6) + icon (12) + gap (5.5) + right pad (7) = 30.5pt
    let w = (30.5 + text_w).clamp(138.0, 260.0);
    (w, h)
}

/// Maximum allowed length for the signing `Razón` field (fits all 6 official GAUDI reasons).
pub const MAX_REASON_LEN: usize = 80;

/// Sanitize a signing `Razón` string:
/// - Strips emojis, control characters, newlines, and raw `< > \ { }` characters
/// - Allows printable Spanish/Latin text and standard punctuation only
/// - Truncates cleanly to `MAX_REASON_LEN` (80 chars)
pub fn sanitize_reason(input: &str) -> Option<String> {
    let cleaned: String = input
        .chars()
        .filter(|&c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | ',' | '.' | ';' | ':' | '-' | '/' | '(' | ')' | '#' | '%' | '°'
                        | 'á' | 'é' | 'í' | 'ó' | 'ú' | 'ü' | 'ñ'
                        | 'Á' | 'É' | 'Í' | 'Ó' | 'Ú' | 'Ü' | 'Ñ'
                )
        })
        .take(MAX_REASON_LEN)
        .collect();
    let trimmed = cleaned.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub struct CostaRicaStampRenderer {
    pub signer_name: String,
    pub date_str: String,
    pub reason: Option<String>,
}

impl AppearanceRenderer for CostaRicaStampRenderer {
    fn render(&self, ctx: &AppearanceContext) -> Result<CustomAppearanceResult, VisualError> {
        let w = ctx.width.max(76.0);
        let h = ctx.height.max(16.0);
        let has_reason = self.reason.as_deref().and_then(sanitize_reason).is_some();
        let base_h = if has_reason {
            DEFAULT_STAMP_HEIGHT_WITH_REASON
        } else {
            DEFAULT_STAMP_HEIGHT
        };
        let scale = (h / base_h).clamp(0.5, 2.5);

        let pad_x = 6.0_f32 * scale;
        let pad_y = 3.2_f32 * scale;

        // Reserve left area for the monochrome padlock icon
        let icon_box = 12.0_f32 * scale;
        let icon_gap = 5.5_f32 * scale;
        let text_x = pad_x + icon_box + icon_gap;
        let avail_w = (w - text_x - pad_x).max(32.0);
        let avail_h = (h - pad_y * 2.0).max(10.0);

        let mut lines: Vec<(&str, f32, (f32, f32, f32), String)> = vec![
            (
                "/F2",
                8.4 * scale,
                (0.05, 0.05, 0.07),
                self.signer_name.clone(),
            ),
            (
                "/F1",
                6.4 * scale,
                (0.32, 0.32, 0.35),
                format!("Firmado digitalmente \u{00B7} {}", self.date_str),
            ),
        ];

        if let Some(ref reason) = self.reason {
            if let Some(clean) = sanitize_reason(reason) {
                lines.push((
                    "/F1",
                    6.2 * scale,
                    (0.45, 0.45, 0.48),
                    format!("Razón: {}", clean),
                ));
            }
        }

        let raw_total_h: f32 = lines.iter().map(|(_, sz, _, _)| sz * 1.28).sum();
        let v_scale = (avail_h / raw_total_h).min(1.0);

        let mut ops = String::new();
        ops.push_str("q\n");

        // Soft neutral-50 background (#FAFAFA)
        ops.push_str("0.98 0.98 0.98 rg\n");
        ops.push_str(&format!("0 0 {:.2} {:.2} re f\n", w, h));

        // Crisp neutral-300 hairline border
        let border_w = (0.65 * scale).clamp(0.4, 1.5);
        ops.push_str(&format!("0.80 0.80 0.82 RG {:.2} w\n", border_w));
        ops.push_str(&format!(
            "{:.2} {:.2} {:.2} {:.2} re S\n",
            border_w * 0.5,
            border_w * 0.5,
            w - border_w,
            h - border_w
        ));

        // Monochrome padlock vector icon centered vertically on the left
        draw_padlock_icon(&mut ops, pad_x, (h - icon_box) * 0.5, icon_box);

        // Text block vertically centered
        let line_heights: Vec<f32> = lines.iter().map(|(_, sz, _, _)| sz * v_scale * 1.28).collect();
        let total_h: f32 = line_heights.iter().sum();
        let mut cursor_y = (h + total_h) * 0.5;

        for ((font, base_sz, (r, g, b), text), lh) in lines.iter().zip(line_heights.iter()) {
            let escaped = pdf_escape(text);
            let char_factor = if *font == "/F2" { 0.59 } else { 0.51 };
            let desired_sz = base_sz * v_scale;
            let est_width = (text.chars().count() as f32) * desired_sz * char_factor;
            let final_sz = if est_width > avail_w && est_width > 0.0 {
                (desired_sz * (avail_w / est_width)).max(4.5)
            } else {
                desired_sz
            };

            cursor_y -= *lh * 0.78;
            ops.push_str(&format!("{:.2} {:.2} {:.2} rg\n", r, g, b));
            ops.push_str("BT\n");
            ops.push_str(&format!("{} {:.2} Tf\n", font, final_sz));
            ops.push_str(&format!(
                "1 0 0 1 {:.2} {:.2} Tm ({}) Tj\n",
                text_x, cursor_y, escaped
            ));
            ops.push_str("ET\n");
            cursor_y -= *lh * 0.22;
        }

        ops.push_str("Q\n");

        Ok(CustomAppearanceResult {
            content: ops.into_bytes(),
            font_resources: vec![
                ("F1".to_string(), "Helvetica".to_string()),
                ("F2".to_string(), "Helvetica-Bold".to_string()),
            ],
        })
    }
}

/// Draw a crisp monochrome padlock vector icon in PDF coordinates (origin bottom-left).
fn draw_padlock_icon(ops: &mut String, x: f32, y: f32, size: f32) {
    let s = size / 24.0;
    ops.push_str("q\n");
    ops.push_str("0.07 0.09 0.15 RG 1 J 1 j\n");
    ops.push_str(&format!("{:.2} w\n", 1.8 * s));

    // Lock body: rectangle from (4, 2) to (20, 12) in bottom-left 24x24 space
    let bx = x + 4.0 * s;
    let by = y + 2.5 * s;
    let bw = 16.0 * s;
    let bh = 10.0 * s;
    ops.push_str(&format!("{:.2} {:.2} {:.2} {:.2} re S\n", bx, by, bw, bh));

    // Shackle arch: starts at (8, 12.5), rises to (8, 16.5), curves over top to (16, 16.5), down to (16, 12.5)
    let sx_l = x + 8.0 * s;
    let sx_r = x + 16.0 * s;
    let sy_base = by + bh;
    let sy_mid = sy_base + 3.2 * s;
    let sy_ctrl = sy_base + 8.5 * s;
    ops.push_str(&format!(
        "{:.2} {:.2} m {:.2} {:.2} l {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c {:.2} {:.2} l S\n",
        sx_l, sy_base,
        sx_l, sy_mid,
        sx_l, sy_ctrl, sx_r, sy_ctrl, sx_r, sy_mid,
        sx_r, sy_base
    ));

    // Subtle keyhole dot in center of lock body
    let kx = x + 12.0 * s;
    let ky = by + bh * 0.5;
    let kr = 1.2 * s;
    ops.push_str("0.07 0.09 0.15 rg\n");
    ops.push_str(&format!(
        "{:.2} {:.2} {:.2} {:.2} re f\n",
        kx - kr * 0.7,
        ky - kr * 1.1,
        kr * 1.4,
        kr * 2.2
    ));
    ops.push_str("Q\n");
}

/// Escape string for PDF WinAnsi literal string (supports Spanish accents & middle dot `·`).
fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\u{00B7}' => out.push_str("\\267"), // WinAnsi middle dot ·
            '°' => out.push_str("\\260"),
            'ü' => out.push_str("\\374"),
            'Ü' => out.push_str("\\334"),
            'á' => out.push_str("\\341"),
            'é' => out.push_str("\\351"),
            'í' => out.push_str("\\355"),
            'ó' => out.push_str("\\363"),
            'ú' => out.push_str("\\372"),
            'ñ' => out.push_str("\\361"),
            'Á' => out.push_str("\\301"),
            'É' => out.push_str("\\311"),
            'Í' => out.push_str("\\315"),
            'Ó' => out.push_str("\\323"),
            'Ú' => out.push_str("\\332"),
            'Ñ' => out.push_str("\\321"),
            c if c.is_ascii() => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

use std::ffi::c_void;
use windows::core::w;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

/// `true` when Windows "app mode" is dark.
pub fn system_is_dark() -> bool {
    let mut v: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut u32 as *mut c_void),
            Some(&mut size),
        )
    };
    r == ERROR_SUCCESS && v == 0
}

#[derive(Clone, Copy)]
pub struct Rgba(pub f32, pub f32, pub f32, pub f32);

pub const fn hex(rgb: u32, a: f32) -> Rgba {
    Rgba(((rgb >> 16) & 0xFF) as f32 / 255.0, ((rgb >> 8) & 0xFF) as f32 / 255.0, (rgb & 0xFF) as f32 / 255.0, a)
}

pub struct Palette {
    /// Solid fill used before the first blurred background arrives.
    pub base: Rgba,
    /// Acrylic-like tint drawn over the blurred background. Its opacity keeps the text
    /// readable over any screen content (see the contrast test).
    pub tint: Rgba,
    pub border: Rgba,
    pub text: Rgba,
    pub text2: Rgba,
    pub card: Rgba,
    pub card_border: Rgba,
    pub hover: Rgba,
    pub press: Rgba,
    pub accent: Rgba,
    pub danger: Rgba,
    pub danger_bg: Rgba,
    pub warn: Rgba,
    pub warn_bg: Rgba,
    pub ok: Rgba,
    pub close_hover: Rgba,
    pub help_bg: Rgba,
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            base: hex(0x202020, 1.0),
            tint: hex(0x202020, 0.85),
            border: hex(0xFFFFFF, 0.10),
            text: hex(0xFFFFFF, 1.0),
            text2: hex(0xFFFFFF, 0.66),
            card: hex(0xFFFFFF, 0.06),
            card_border: hex(0xFFFFFF, 0.09),
            hover: hex(0xFFFFFF, 0.08),
            press: hex(0xFFFFFF, 0.05),
            accent: hex(0x60CDFF, 1.0),
            danger: hex(0xFFA8B1, 1.0),
            danger_bg: hex(0xC42B1C, 0.22),
            warn: hex(0xFCE100, 1.0),
            warn_bg: hex(0x9D5D00, 0.25),
            ok: hex(0x6CCB5F, 1.0),
            close_hover: hex(0xC42B1C, 1.0),
            help_bg: hex(0x2C2C2C, 0.96),
        }
    } else {
        Palette {
            base: hex(0xF3F3F3, 1.0),
            tint: hex(0xF3F3F3, 0.80),
            border: hex(0x000000, 0.10),
            text: hex(0x1A1A1A, 1.0),
            text2: hex(0x000000, 0.60),
            card: hex(0xFFFFFF, 0.60),
            card_border: hex(0x000000, 0.07),
            hover: hex(0x000000, 0.05),
            press: hex(0x000000, 0.03),
            accent: hex(0x005FB8, 1.0),
            danger: hex(0xC42B1C, 1.0),
            danger_bg: hex(0xFDE7E9, 0.85),
            warn: hex(0x965900, 1.0),
            warn_bg: hex(0xFFF4CE, 0.85),
            ok: hex(0x0E700E, 1.0),
            close_hover: hex(0xC42B1C, 1.0),
            help_bg: hex(0xF9F9F9, 0.97),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: f32 = 4.5;
    /// Icons, scrollbars and large text.
    const SHAPE: f32 = 3.0;

    /// `c` drawn over the opaque colour `under`, as Direct2D blends it.
    fn over(under: Rgba, c: Rgba) -> Rgba {
        let mix = |a: f32, b: f32| a + (b - a) * c.3;
        Rgba(mix(under.0, c.0), mix(under.1, c.1), mix(under.2, c.2), 1.0)
    }

    fn luminance(c: Rgba) -> f32 {
        let f = |v: f32| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) };
        0.2126 * f(c.0) + 0.7152 * f(c.1) + 0.0722 * f(c.2)
    }

    /// WCAG contrast of `fg` drawn on the opaque colour `bg`.
    fn contrast(fg: Rgba, bg: Rgba) -> f32 {
        let (a, b) = (luminance(over(bg, fg)), luminance(bg));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn contrast_matches_known_values() {
        assert!((contrast(hex(0x000000, 1.0), hex(0xFFFFFF, 1.0)) - 21.0).abs() < 0.01);
        assert!((contrast(hex(0x777777, 1.0), hex(0xFFFFFF, 1.0)) - 4.48).abs() < 0.01);
        // half-transparent black on white is #808080
        assert!((contrast(hex(0x000000, 0.5), hex(0xFFFFFF, 1.0)) - 3.98).abs() < 0.03);
    }

    /// Every colour pair that is drawn, over the lightest and the darkest screen content.
    /// The disabled copy icon is left out: WCAG sets no contrast for inactive controls.
    #[test]
    fn every_pair_is_readable_over_any_background() {
        let mut bad = Vec::new();
        for dark in [true, false] {
            let p = palette(dark);
            for (behind, screen) in [("white", hex(0xFFFFFF, 1.0)), ("black", hex(0x000000, 1.0)), ("base", p.base)] {
                let window = over(screen, p.tint);
                let hovered = over(window, p.hover);
                let card = over(window, p.card);
                let danger_box = over(card, p.danger_bg);
                let warn_box = over(card, p.warn_bg);
                let help = over(window, p.help_bg);
                let card_track = over(card, p.hover);
                let help_track = over(help, p.hover);
                let pairs = [
                    ("title, status label, notice", p.text, window, TEXT),
                    ("countdown", p.text2, window, TEXT),
                    ("button icon, hovered", p.text, hovered, SHAPE),
                    ("accent icon", p.accent, window, SHAPE),
                    ("accent icon, hovered", p.accent, hovered, SHAPE),
                    ("ok icon", p.ok, window, SHAPE),
                    ("ok icon, hovered", p.ok, hovered, SHAPE),
                    ("warning icon", p.warn, window, SHAPE),
                    ("danger icon", p.danger, window, SHAPE),
                    ("close icon, hovered", hex(0xFFFFFF, 1.0), over(window, p.close_hover), SHAPE),
                    ("scrollbar in the card", p.text2, card, SHAPE),
                    ("scrollbar in the card, hovered", p.text2, card_track, SHAPE),
                    ("scrollbar in the help, hovered", p.text2, help_track, SHAPE),
                    ("result text", p.text, card, TEXT),
                    ("guide, removed characters", p.text2, card, TEXT),
                    ("danger frame", p.danger, card, SHAPE),
                    ("warning frame", p.warn, card, SHAPE),
                    ("danger finding", p.danger, danger_box, TEXT),
                    ("warning in the danger box", p.warn, danger_box, TEXT),
                    ("warning finding", p.warn, warn_box, TEXT),
                    ("help text", p.text, help, TEXT),
                    ("help details", p.text2, help, TEXT),
                    ("help headings", p.accent, help, TEXT),
                ];
                for (name, fg, bg, min) in pairs {
                    let c = contrast(fg, bg);
                    println!("{} {behind:5} {name:32} {c:5.2} (min {min})", if dark { "dark " } else { "light" });
                    if c < min {
                        bad.push(format!("dark={dark} {behind} {name}: {c:.2} < {min}"));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }
}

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
    /// Acrylic-like tint drawn over the blurred background.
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
            tint: hex(0x202020, 0.72),
            border: hex(0xFFFFFF, 0.10),
            text: hex(0xFFFFFF, 1.0),
            text2: hex(0xFFFFFF, 0.66),
            card: hex(0xFFFFFF, 0.06),
            card_border: hex(0xFFFFFF, 0.09),
            hover: hex(0xFFFFFF, 0.08),
            press: hex(0xFFFFFF, 0.05),
            accent: hex(0x60CDFF, 1.0),
            danger: hex(0xFF99A4, 1.0),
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
            tint: hex(0xF3F3F3, 0.74),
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
            warn: hex(0x9D5D00, 1.0),
            warn_bg: hex(0xFFF4CE, 0.85),
            ok: hex(0x0F7B0F, 1.0),
            close_hover: hex(0xC42B1C, 1.0),
            help_bg: hex(0xF9F9F9, 0.97),
        }
    }
}

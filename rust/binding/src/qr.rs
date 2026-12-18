//! QR codes drawn as one SVG path, small enough to put inline in a page.

use std::fmt::Write;

use qrcode::{Color, EcLevel, QrCode};

use crate::support::Error;

/// Modules of light border around the code, as the QR specification asks.
const QUIET_ZONE: usize = 4;

/// `text` as an SVG QR code, `size` pixels square, with error correction
/// level M. The SVG has no XML declaration, so it can go inside HTML.
pub fn svg(text: &str, size: i64) -> Result<String, Error> {
    if size <= 0 {
        return Err(Error::new(format!("qr: size must be positive, got {size}")));
    }
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .map_err(|e| Error::new(format!("qr: {e}")))?;
    let width = code.width();
    let total = width + 2 * QUIET_ZONE;
    let colors = code.to_colors();
    let mut path = String::new();
    // One rectangle per horizontal run of dark modules.
    for (row, line) in colors.chunks(width).enumerate() {
        let mut col = 0;
        while col < width {
            if line[col] == Color::Dark {
                let start = col;
                while col < width && line[col] == Color::Dark {
                    col += 1;
                }
                let run = col - start;
                let x = start + QUIET_ZONE;
                let y = row + QUIET_ZONE;
                // Writing to a String cannot fail.
                let _ = write!(path, "M{x} {y}h{run}v1h-{run}z");
            } else {
                col += 1;
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{size}\" height=\"{size}\" \
         viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\">\
         <rect width=\"{total}\" height=\"{total}\" fill=\"#fff\"/>\
         <path fill=\"#000\" d=\"{path}\"/></svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svg_has_a_view_box_with_the_quiet_zone() {
        let out = svg("otpauth://totp/Site:ada?secret=JBSWY3DPEHPK3PXP", 200).unwrap();
        assert!(out.starts_with("<svg "));
        assert!(out.contains("width=\"200\""));
        // A version 4 code is 33 modules wide; with the quiet zone, 41.
        assert!(out.contains("viewBox=\"0 0 41 41\""), "{out}");
        // The finder pattern's top edge: seven dark modules at the corner.
        assert!(out.contains("d=\"M4 4h7v1h-7z"), "{out}");
    }

    #[test]
    fn a_non_positive_size_is_refused() {
        assert!(svg("x", 0).is_err());
    }
}

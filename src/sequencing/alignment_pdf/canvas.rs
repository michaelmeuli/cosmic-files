//! The A4-landscape drawing surface of the alignment PDFs, shared with
//! [`kansasii_align_pdf`](super::super::kansasii_align_pdf).

use printpdf::path::{PaintMode, WindingOrder};
use printpdf::{
    BuiltinFont, Color, IndirectFontRef, Line, Mm, PdfDocument, PdfDocumentReference,
    PdfLayerReference, Point, Polygon, Rgb,
};

/// Page width in mm: A4 landscape.
pub(crate) const PAGE_W: f32 = 297.0;
/// Page height in mm: A4 landscape.
pub(crate) const PAGE_H: f32 = 210.0;
/// Page margin in mm, all sides.
pub(crate) const MARGIN: f32 = 10.0;
/// Millimetres per typographic point.
pub(crate) const PT_MM: f32 = 0.352_778;
/// Outline of a table field, in pt.
const BORDER_PT: f32 = 0.25;
/// Colour of that outline.
const BORDER_RGB: Colour = (0.45, 0.45, 0.45);

/// Red, green, blue, each 0–1.
pub(crate) type Colour = (f32, f32, f32);

/// The document being drawn, with its fonts and a cursor. Coordinates in the drawing helpers
/// are mm from the page's top left; the helpers convert to PDF's bottom-left origin.
pub(crate) struct Pdf {
    doc: PdfDocumentReference,
    /// The current page's only layer.
    layer: PdfLayerReference,
    /// Courier, for the alignment.
    pub font: IndirectFontRef,
    /// Courier bold.
    pub bold: IndirectFontRef,
    /// Helvetica, for headings and tables.
    pub sans: IndirectFontRef,
    /// Helvetica bold.
    pub sans_bold: IndirectFontRef,
    /// Current y from the top of the page, mm.
    pub y: f32,
    /// Pages so far, for the layer names.
    pages: usize,
}

impl Pdf {
    /// A new document with one empty page.
    pub fn new(title: &str) -> Option<Self> {
        let (doc, page, layer) = PdfDocument::new(title, Mm(PAGE_W), Mm(PAGE_H), "Layer 1");
        Some(Self {
            font: doc.add_builtin_font(BuiltinFont::Courier).ok()?,
            bold: doc.add_builtin_font(BuiltinFont::CourierBold).ok()?,
            sans: doc.add_builtin_font(BuiltinFont::Helvetica).ok()?,
            sans_bold: doc.add_builtin_font(BuiltinFont::HelveticaBold).ok()?,
            layer: doc.get_page(page).get_layer(layer),
            doc,
            y: MARGIN,
            pages: 1,
        })
    }

    /// The finished file.
    pub fn into_bytes(self) -> Option<Vec<u8>> {
        self.doc.save_to_bytes().ok()
    }

    /// Starts a new page and moves the cursor to its top margin.
    pub fn new_page(&mut self) {
        self.pages += 1;
        let (page, layer) =
            self.doc
                .add_page(Mm(PAGE_W), Mm(PAGE_H), format!("Layer {}", self.pages));
        self.layer = self.doc.get_page(page).get_layer(layer);
        self.y = MARGIN;
    }

    /// Starts a new page unless `height` mm still fit below the cursor.
    pub fn need(&mut self, height: f32) {
        if self.y + height > PAGE_H - MARGIN {
            self.new_page();
        }
    }

    /// Sets the fill colour, which is also the text colour.
    fn set_fill(&self, rgb: Colour) {
        self.layer
            .set_fill_color(Color::Rgb(Rgb::new(rgb.0, rgb.1, rgb.2, None)));
    }

    /// Sets colour and width (pt) of lines and outlines.
    fn set_stroke(&self, rgb: Colour, width_pt: f32) {
        self.layer
            .set_outline_color(Color::Rgb(Rgb::new(rgb.0, rgb.1, rgb.2, None)));
        self.layer.set_outline_thickness(width_pt);
    }

    /// Black text with its top at `y_top`.
    pub fn text(&self, s: &str, size: f32, x: f32, y_top: f32, font: &IndirectFontRef) {
        self.set_fill((0.0, 0.0, 0.0));
        self.layer
            .use_text(s, size, Mm(x), Mm(PAGE_H - y_top - size * PT_MM), font);
    }

    /// Filled rectangle without an outline.
    pub fn rect(&self, x: f32, y_top: f32, w: f32, h: f32, rgb: Colour) {
        self.polygon(x, y_top, w, h, rgb, PaintMode::Fill);
    }

    /// Filled rectangle with a fine grey border.
    pub fn cell(&self, x: f32, y_top: f32, w: f32, h: f32, rgb: Colour) {
        self.set_stroke(BORDER_RGB, BORDER_PT);
        self.polygon(x, y_top, w, h, rgb, PaintMode::FillStroke);
    }

    /// Unfilled rectangle outlined in `rgb`.
    pub fn frame(&self, x: f32, y_top: f32, w: f32, h: f32, rgb: Colour, width_pt: f32) {
        self.set_stroke(rgb, width_pt);
        self.polygon(x, y_top, w, h, rgb, PaintMode::Stroke);
    }

    /// Open line through `points` (`(x, y_top)`).
    pub fn polyline(&self, points: &[(f32, f32)], rgb: Colour, width_pt: f32) {
        if points.len() < 2 {
            return;
        }
        self.set_stroke(rgb, width_pt);
        self.layer.add_line(Line {
            points: points
                .iter()
                .map(|&(x, y)| (Point::new(Mm(x), Mm(PAGE_H - y)), false))
                .collect(),
            is_closed: false,
        });
    }

    /// Filled closed shape through `points` (`(x, y_top)`), without an outline.
    pub fn fill_shape(&self, points: &[(f32, f32)], rgb: Colour) {
        if points.len() < 3 {
            return;
        }
        self.set_fill(rgb);
        self.layer.add_polygon(Polygon {
            rings: vec![
                points
                    .iter()
                    .map(|&(x, y)| (Point::new(Mm(x), Mm(PAGE_H - y)), false))
                    .collect(),
            ],
            mode: PaintMode::Fill,
            winding_order: WindingOrder::NonZero,
        });
    }

    /// Rectangle with its top-left corner at `x`, `y_top`, painted with `mode`.
    fn polygon(&self, x: f32, y_top: f32, w: f32, h: f32, rgb: Colour, mode: PaintMode) {
        self.set_fill(rgb);
        let y0 = PAGE_H - y_top - h;
        let pts = vec![
            (Point::new(Mm(x), Mm(y0)), false),
            (Point::new(Mm(x + w), Mm(y0)), false),
            (Point::new(Mm(x + w), Mm(y0 + h)), false),
            (Point::new(Mm(x), Mm(y0 + h)), false),
        ];
        self.layer.add_polygon(Polygon {
            rings: vec![pts],
            mode,
            winding_order: WindingOrder::NonZero,
        });
    }
}

/// `s` cut to `max` characters, with `..` appended when it was longer.
pub(crate) fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((cut, _)) => format!("{}..", &s[..cut]),
        None => s.to_string(),
    }
}

/// `s` with the characters the built-in PDF fonts can't show replaced. The fonts use
/// WinAnsiEncoding, so ASCII and the Latin-1 letters (German umlauts, `ß`, `é`, ...) stay;
/// Unicode isolation marks, which Fluent puts around placeables, are dropped.
pub(crate) fn pdf_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\u{2068}' | '\u{2069}' => None,
            '\u{2013}' | '\u{2014}' | '\u{2212}' => Some('-'),
            '\u{2018}' | '\u{2019}' | '\u{2032}' => Some('\''),
            '\u{201c}' | '\u{201d}' => Some('"'),
            '\u{2192}' => Some('>'),
            c if c.is_ascii() || ('\u{a0}'..='\u{ff}').contains(&c) => Some(c),
            _ => Some('?'),
        })
        .collect()
}

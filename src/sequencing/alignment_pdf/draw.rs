//! The two PDFs of one read: the alignment and the pairwise comparison.

use super::canvas::{Colour, MARGIN, PAGE_W, PT_MM, Pdf, ascii_text, truncate};
use super::model::{Feature, FeatureKind, Model, PrimerSite, Site, Status};
use super::msa::{UNCOVERED, differences};
use super::trace::{BaseTrace, TRACE_BASES};

/// Alignment columns per block, in groups of ten.
const BLOCK: usize = 80;
/// Width of one column, mm.
const CELL_W: f32 = 2.42;
/// Left edge of the first column: row labels are to its left.
const SEQ_X: f32 = MARGIN + 54.0;
/// Characters of a row label.
const LABEL_CHARS: usize = 44;
const ROW_H: f32 = 3.4;
const BASE_PT: f32 = 7.0;
const LABEL_PT: f32 = 5.8;
const FLAG_PT: f32 = 5.5;
const FLAG_H: f32 = 3.0;
const TRACE_H: f32 = 8.0;
/// Height of one annotation row above an alignment block: the bar and an arrowhead.
const FEATURE_ROW_H: f32 = 3.8;
/// Height of an annotation bar (an arrow's shaft).
const FEATURE_BAR_H: f32 = 2.2;
/// Shading of a base that differs from the coordinate reference.
const DIFF_RGB: Colour = (0.98, 0.68, 0.68);
/// The sequencing primer's arrow.
const PRIMER_RGB: Colour = (0.25, 0.70, 0.70);
/// Shading of the reference bases the sequencing primer binds.
const PRIMER_TINT: Colour = (0.80, 0.93, 0.93);

/// The text above the alignment.
pub(crate) struct Heading {
    pub title: String,
    pub lines: Vec<String>,
}

/// Outline and flag colour of a site.
fn status_colour(status: Status) -> (Colour, Colour) {
    // (outline, flag fill)
    match status {
        Status::Resistant => ((0.80, 0.05, 0.05), (1.0, 0.72, 0.72)),
        Status::Variant => ((0.85, 0.50, 0.0), (1.0, 0.87, 0.62)),
        Status::WildType => ((0.45, 0.45, 0.45), (0.90, 0.90, 0.90)),
        Status::NotRead => ((0.70, 0.70, 0.70), (0.96, 0.96, 0.96)),
        Status::Marker => ((0.55, 0.15, 0.45), (0.93, 0.80, 0.89)),
    }
}

fn feature_colour(kind: FeatureKind) -> Colour {
    match kind {
        FeatureKind::Gene => (0.50, 0.55, 0.95),
        FeatureKind::Region => (0.95, 0.75, 0.25),
    }
}

fn status_word(status: Status) -> &'static str {
    match status {
        Status::Resistant => "resistance",
        Status::Variant => "variant / check",
        Status::WildType => "wild type",
        Status::NotRead => "not read",
        Status::Marker => "species marker",
    }
}

/// Approximate width of Helvetica text, mm.
fn sans_width(s: &str, size: f32) -> f32 {
    s.len() as f32 * size * 0.52 * PT_MM
}

/// Left edge of column `k` of a block, with a space after every tenth column.
fn column_x(k: usize) -> f32 {
    SEQ_X + (k + k / 10) as f32 * CELL_W
}

/// The alignment PDF: heading, gene map, alignment blocks and the table of sites.
pub(crate) fn alignment_pdf(
    heading: &Heading,
    model: &Model,
    traces: Option<&[BaseTrace]>,
) -> Option<Vec<u8>> {
    let mut pdf = Pdf::new(&ascii_text(&heading.title))?;
    draw_heading(&mut pdf, heading);
    draw_gene_map(&mut pdf, model);
    draw_region_table(&mut pdf, model);
    draw_blocks(&mut pdf, model, traces);
    draw_site_table(&mut pdf, model);
    draw_catalogue_grid(&mut pdf, model);
    pdf.into_bytes()
}

fn draw_heading(pdf: &mut Pdf, heading: &Heading) {
    pdf.text(
        &ascii_text(&heading.title),
        12.0,
        MARGIN,
        pdf.y,
        &pdf.sans_bold,
    );
    pdf.y += 6.5;
    for line in &heading.lines {
        // Long call lists wrap.
        for part in wrapped(&ascii_text(line), 190) {
            pdf.need(3.8);
            pdf.text(part, 8.0, MARGIN, pdf.y, &pdf.sans);
            pdf.y += 3.8;
        }
    }
    pdf.y += 3.0;
}

/// `text` (ASCII) cut into lines of at most `width` characters, at spaces where possible.
fn wrapped(text: &str, width: usize) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let cut = if rest.len() <= width {
            rest.len()
        } else {
            rest[..width].rfind(' ').map_or(width, |i| i + 1)
        };
        lines.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    lines
}

/// Fill of the read verdict box: green for wild type, otherwise the site colours.
fn verdict_fill(status: Status) -> Colour {
    match status {
        Status::WildType => (0.80, 0.93, 0.80),
        other => status_colour(other).1,
    }
}

/// The bold line on whether the whole read matches its closest reference, on a coloured box.
fn draw_read_verdict(pdf: &mut Pdf, model: &Model) {
    let (text, status) = model.verdict();
    for line in wrapped(&ascii_text(&text), 170) {
        pdf.need(4.2);
        let w = sans_width(line.trim_end(), 8.0) * 1.08 + 2.0;
        pdf.rect(MARGIN - 1.0, pdf.y - 0.6, w, 4.0, verdict_fill(status));
        pdf.text(line, 8.0, MARGIN, pdf.y, &pdf.sans_bold);
        pdf.y += 4.2;
    }
    if let Some(note) = model.outside_note() {
        for line in wrapped(&ascii_text(&note), 170) {
            pdf.need(4.2);
            pdf.text(line, 8.0, MARGIN, pdf.y, &pdf.sans);
            pdf.y += 4.2;
        }
    }
}

/// One row per annotated feature: how much of it the read covers and whether it differs.
fn draw_region_table(pdf: &mut Pdf, model: &Model) {
    if model.regions.is_empty() {
        return;
    }
    const COLUMNS: [f32; 6] = [0.0, 58.0, 88.0, 140.0, 165.0, 185.0];
    let headers = [
        "Feature",
        "Positions",
        "Read covers",
        "Differences",
        "Unread (N)",
        "Result",
    ];
    pdf.need(13.0 + 3.8 * model.regions.len() as f32);
    pdf.text(
        &ascii_text(&format!(
            "Regions read, differences from {}",
            model.labels[model.compare_row]
        )),
        8.0,
        MARGIN,
        pdf.y,
        &pdf.sans_bold,
    );
    pdf.y += 4.2;
    for (x, h) in COLUMNS.iter().zip(headers) {
        pdf.text(h, 7.0, MARGIN + x, pdf.y, &pdf.sans_bold);
    }
    pdf.y += 4.0;
    let range = |from: usize, to: usize| {
        format!(
            "{} to {}",
            model.numbering.number(from),
            model.numbering.number(to - 1)
        )
    };
    for region in &model.regions {
        let covers = match region.read {
            None => "not read".to_string(),
            Some((from, to)) if from == region.start && to == region.end => {
                format!("{} (complete)", range(from, to))
            }
            Some((from, to)) => format!("{} (partly read)", range(from, to)),
        };
        let (_, fill) = status_colour(region.status);
        let fill = if region.status == Status::WildType {
            verdict_fill(region.status)
        } else {
            fill
        };
        pdf.rect(MARGIN + COLUMNS[5] - 0.8, pdf.y - 0.4, 25.0, 3.4, fill);
        let values = [
            truncate(&ascii_text(&region.name), 40),
            range(region.start, region.end),
            covers,
            region.differences.to_string(),
            region.unread.to_string(),
            status_word(region.status).to_string(),
        ];
        for (x, v) in COLUMNS.iter().zip(&values) {
            pdf.text(v, 7.0, MARGIN + x, pdf.y, &pdf.sans);
        }
        pdf.y += 3.8;
    }
    pdf.y += 4.0;
}

/// Every catalogue site of the gene in a compact grid, then those the read doesn't reach.
fn draw_catalogue_grid(pdf: &mut Pdf, model: &Model) {
    const PER_LINE: usize = 5;
    const LINE_H: f32 = 3.6;
    if model.catalogue.is_empty() {
        return;
    }
    let (read, not_read): (Vec<_>, Vec<_>) = model
        .catalogue
        .iter()
        .partition(|s| s.status != Status::NotRead);
    let changed = read.iter().filter(|s| s.status != Status::WildType).count();
    // On a page of its own: the grid is a list to look things up in, apart from the alignment.
    pdf.new_page();
    pdf.text(
        &format!(
            "Catalogue sites graded Assoc w R or Assoc w R - Interim: {} of {} in the stretch \
             read, {}",
            read.len(),
            model.catalogue.len(),
            match changed {
                0 => "all wild type".to_string(),
                n => format!("{n} not wild type"),
            }
        ),
        9.0,
        MARGIN,
        pdf.y,
        &pdf.sans_bold,
    );
    pdf.y += 4.5;
    let source = format!(
        "Sites: WHO catalogue of mutations in the M. tuberculosis complex, 2nd edition (2023), \
         as distributed in tbdb (github.com/jodyphelan/tbdb, mutations.csv at {}) by Jody \
         Phelan, author of TBProfiler (github.com/jodyphelan/TBProfiler), which the institute's \
         immense pipeline (gitlab.uzh.ch/appliedmicrobiologyresearch/immense) uses. Listed: \
         every site with an allele graded 'Assoc w R' or 'Assoc w R - Interim', the grades that \
         give a resistant verdict (all WHO rows). Changes at other sites are in the site table.",
        crate::sequencing::pnca::CATALOGUE_TBDB_COMMIT
    );
    for part in wrapped(&source, 190) {
        pdf.need(3.8);
        pdf.text(part, 7.0, MARGIN, pdf.y, &pdf.sans);
        pdf.y += 3.4;
    }
    pdf.y += 2.5;
    let cell_w = (PAGE_W - 2.0 * MARGIN) / PER_LINE as f32;
    for line in read.chunks(PER_LINE) {
        pdf.need(LINE_H);
        for (k, site) in line.iter().enumerate() {
            let x = MARGIN + k as f32 * cell_w;
            let word = match site.status {
                Status::Resistant => "R",
                Status::Variant => "variant",
                Status::WildType => "wt",
                Status::NotRead => "?",
                Status::Marker => "marker",
            };
            let fill = if site.status == Status::WildType {
                verdict_fill(site.status)
            } else {
                status_colour(site.status).1
            };
            pdf.text(&ascii_text(&site.label), 7.0, x, pdf.y, &pdf.sans);
            pdf.text(
                &truncate(&ascii_text(&site.read), 9),
                7.0,
                x + 19.0,
                pdf.y,
                &pdf.sans,
            );
            pdf.rect(x + 33.0, pdf.y - 0.4, 11.0, 3.2, fill);
            pdf.text(word, 7.0, x + 33.6, pdf.y, &pdf.sans);
        }
        pdf.y += LINE_H;
    }
    if !not_read.is_empty() {
        let labels: Vec<String> = not_read.iter().map(|s| ascii_text(&s.label)).collect();
        let text = format!(
            "Outside the stretch read ({}): {}",
            labels.len(),
            labels.join(", ")
        );
        pdf.y += 2.0;
        for part in wrapped(&text, 190) {
            pdf.need(3.8);
            pdf.text(part, 7.0, MARGIN, pdf.y, &pdf.sans);
            pdf.y += 3.8;
        }
    }
}

/// The whole gene as a bar: annotation, the stretch the read covers, and the relevant sites.
fn draw_gene_map(pdf: &mut Pdf, model: &Model) {
    const LEVELS: usize = 3;
    const LABEL_H: f32 = 2.6;
    pdf.need(34.0);
    let width = PAGE_W - 2.0 * MARGIN;
    let x_of = |pos: usize| MARGIN + width * pos as f32 / model.ref_len.max(1) as f32;
    let (lo, hi) = model.covered;
    let number = |pos: usize| model.numbering.number(pos);
    pdf.text(
        &ascii_text(&format!(
            "Location in the gene: {}, {} bp. Read covers {} to {} ({} bp, {:.1}% identity).",
            model.gene_name,
            model.ref_len,
            number(lo),
            number(hi - 1),
            hi - lo,
            model.identity
        )),
        8.0,
        MARGIN,
        pdf.y,
        &pdf.sans_bold,
    );
    pdf.y += 4.4;
    draw_read_verdict(pdf, model);
    pdf.y += 1.0;

    // Labels of the sites, in as many levels as fit; the rest get a tick only. Sites the
    // read shows a change at are placed first.
    let mut order: Vec<&Site> = model.sites.iter().collect();
    order.sort_by_key(|s| match s.status {
        Status::Resistant => 0,
        Status::Marker => 1,
        Status::Variant => 2,
        Status::WildType => 3,
        Status::NotRead => 4,
    });
    let mut taken: [Vec<(f32, f32)>; LEVELS] = Default::default();
    let bar_y = pdf.y + LEVELS as f32 * LABEL_H + 1.0;
    for site in order {
        let (outline, fill) = status_colour(site.status);
        let x = x_of(site.start);
        let label = ascii_text(&site.label);
        let w = sans_width(&label, FLAG_PT) + 1.2;
        let left = x.min(PAGE_W - MARGIN - w);
        let free = (0..LEVELS).find(|&l| {
            taken[l]
                .iter()
                .all(|&(a, b)| left + w < a - 0.5 || left > b + 0.5)
        });
        let top = free.map_or(bar_y - 1.0, |l| bar_y - 1.0 - (l + 1) as f32 * LABEL_H);
        if let Some(level) = free {
            taken[level].push((left, left + w));
            pdf.rect(left, top, w, LABEL_H - 0.3, fill);
            pdf.text(&label, FLAG_PT, left + 0.6, top + 0.2, &pdf.sans);
        }
        pdf.polyline(&[(x, top + LABEL_H - 0.3), (x, bar_y + 4.0)], outline, 0.7);
    }

    pdf.rect(MARGIN, bar_y + 1.0, width, 2.0, (0.85, 0.85, 0.85));
    for f in &model.features {
        let x = x_of(f.start);
        let w = (x_of(f.end) - x).max(0.6);
        if f.kind == FeatureKind::Gene {
            gene_arrow(
                pdf,
                x,
                x + w,
                bar_y + 1.0,
                2.0,
                feature_colour(f.kind),
                false,
            );
        } else {
            pdf.rect(x, bar_y + 1.0, w, 2.0, feature_colour(f.kind));
        }
    }
    // The covered stretch.
    let x = x_of(lo);
    let w = (x_of(hi) - x).max(0.6);
    pdf.rect(x, bar_y + 4.6, w, 1.4, (0.10, 0.10, 0.10));
    // Right of the bar, or left of it when the read ends near the page edge.
    let label_x = if x + w + 7.0 < PAGE_W - MARGIN {
        x + w + 1.0
    } else {
        x - 6.0
    };
    pdf.text("read", FLAG_PT, label_x, bar_y + 4.3, &pdf.sans);
    pdf.y = bar_y + 7.0;
    if let Some(primer) = &model.primer {
        draw_map_primer(pdf, primer, x_of(primer.start), x_of(primer.end));
    }

    let step = [50, 100, 200, 500, 1000]
        .into_iter()
        .find(|s| model.ref_len / s <= 16)
        .unwrap_or(1000);
    for pos in 0..model.ref_len {
        let n = number(pos);
        if pos == 0 || n % step as isize == 0 {
            let x = x_of(pos);
            pdf.polyline(&[(x, pdf.y - 0.8), (x, pdf.y)], (0.4, 0.4, 0.4), 0.4);
            pdf.text(&n.to_string(), 5.0, x, pdf.y + 0.2, &pdf.sans);
        }
    }
    pdf.y += 3.4;
    // Legend of the annotation colours.
    let mut x = MARGIN;
    for f in &model.features {
        let name = ascii_text(&f.name);
        if f.kind == FeatureKind::Gene {
            gene_arrow(
                pdf,
                x,
                x + 3.0,
                pdf.y + 0.4,
                1.2,
                feature_colour(f.kind),
                false,
            );
        } else {
            pdf.rect(x, pdf.y, 3.0, 2.0, feature_colour(f.kind));
        }
        pdf.text(&name, 6.0, x + 4.0, pdf.y, &pdf.sans);
        x += 8.0 + sans_width(&name, 6.0);
    }
    if let Some(primer) = &model.primer {
        gene_arrow(
            pdf,
            x,
            x + 3.0,
            pdf.y + 0.4,
            1.2,
            PRIMER_RGB,
            primer.reverse,
        );
        let text = "sequencing primer (binding site shaded on the reference)";
        pdf.text(text, 6.0, x + 4.0, pdf.y, &pdf.sans);
        x += 8.0 + sans_width(text, 6.0);
    }
    pdf.text(
        &ascii_text(&format!(
            "Shaded bases differ from {}.",
            model.labels[model.baseline]
        )),
        6.0,
        x + 4.0,
        pdf.y,
        &pdf.sans,
    );
    pdf.y += 6.0;
}

/// The primer's site as an arrow in a row of its own under the read bar, between `x0` and
/// `x1` (at least visible), with its name beside it. Moves the cursor below it.
fn draw_map_primer(pdf: &mut Pdf, primer: &PrimerSite, x0: f32, x1: f32) {
    const H: f32 = 1.4;
    let w = (x1 - x0).max(2.5);
    let x0 = ((x0 + x1 - w) / 2.0).max(MARGIN);
    let top = pdf.y + 0.4;
    gene_arrow(pdf, x0, x0 + w, top, H, PRIMER_RGB, primer.reverse);
    let label = ascii_text(&format!("primer {}", primer.name));
    let label_w = sans_width(&label, FLAG_PT);
    // Right of the arrow, or left of it near the page edge.
    let label_x = if x0 + w + 1.0 + label_w < PAGE_W - MARGIN {
        x0 + w + 1.0
    } else {
        x0 - 1.0 - label_w
    };
    pdf.text(&label, FLAG_PT, label_x, top - 0.3, &pdf.sans);
    pdf.y += 3.6;
}

/// A stretch from `x0` to `x1` as an arrow: a shaft `h` mm high with its top at `y_top`, and
/// a head at the 3' end that stands out 0.35 h above and below it. The head is at `x1`
/// (pointing right), or at `x0` (pointing left) when `reverse`.
fn gene_arrow(pdf: &Pdf, x0: f32, x1: f32, y_top: f32, h: f32, rgb: Colour, reverse: bool) {
    let head = (h * 1.25).min(x1 - x0);
    let (top, bottom, mid) = (y_top - 0.35 * h, y_top + 1.35 * h, y_top + 0.5 * h);
    let (neck, tip) = if reverse {
        (x0 + head, x0)
    } else {
        (x1 - head, x1)
    };
    let (shaft_from, shaft_to) = if reverse { (neck, x1) } else { (x0, neck) };
    if shaft_to > shaft_from {
        pdf.rect(shaft_from, y_top, shaft_to - shaft_from, h, rgb);
    }
    pdf.fill_shape(&[(neck, top), (tip, mid), (neck, bottom)], rgb);
}

/// The columns a site spans within the block starting at `first`, as `(from, to)` inclusive.
fn site_columns(model: &Model, site: &Site, first: usize, end: usize) -> Option<(usize, usize)> {
    let mut columns = (first..end)
        .filter(|&c| model.matrix.ref_pos[c].is_some_and(|p| (site.start..site.end).contains(&p)));
    let from = columns.next()?;
    Some((from, columns.next_back().unwrap_or(from)))
}

fn draw_blocks(pdf: &mut Pdf, model: &Model, traces: Option<&[BaseTrace]>) {
    let len = model.matrix.len();
    let rows = model.labels.len();
    let sample = rows - 1;
    // The sample's trace per column.
    let mut next = 0;
    let trace_of: Vec<Option<&BaseTrace>> = model
        .row(sample)
        .iter()
        .map(|&b| {
            if b == UNCOVERED || b == b'-' {
                return None;
            }
            next += 1;
            traces.and_then(|t| t.get(next - 1))
        })
        .collect();
    let trace_h = if traces.is_some() { TRACE_H } else { 0.0 };

    for first in (0..len).step_by(BLOCK) {
        let end = (first + BLOCK).min(len);
        // Flags of this block, stacked where they would overlap.
        let mut levels: Vec<f32> = Vec::new();
        let flags: Vec<(&Site, (usize, usize), usize, f32)> = model
            .sites
            .iter()
            .filter_map(|s| {
                let columns = site_columns(model, s, first, end)?;
                let w = sans_width(&ascii_text(&s.label), FLAG_PT) + 1.2;
                let left = column_x(columns.0 - first).min(PAGE_W - MARGIN - w);
                let level = match levels.iter().position(|&right| left > right + 0.6) {
                    Some(l) => {
                        levels[l] = left + w;
                        l
                    }
                    None => {
                        levels.push(left + w);
                        levels.len() - 1
                    }
                };
                Some((s, columns, level, left))
            })
            .collect();
        let flags_h = levels.len() as f32 * FLAG_H;
        let features: Vec<&Feature> = model
            .features
            .iter()
            .filter(|f| {
                (first..end)
                    .any(|c| model.matrix.ref_pos[c].is_some_and(|p| (f.start..f.end).contains(&p)))
            })
            .collect();
        // The sequencing primer's columns in this block.
        let primer = model
            .primer
            .as_ref()
            .filter(|p| p.in_alignment)
            .and_then(|p| {
                let mut columns = (first..end).filter(|&c| {
                    model.matrix.ref_pos[c].is_some_and(|pos| (p.start..p.end).contains(&pos))
                });
                let from = columns.next()?;
                Some((p, from, columns.next_back().unwrap_or(from)))
            });
        let features_h = (features.len() + usize::from(primer.is_some())) as f32 * FEATURE_ROW_H;
        pdf.need(3.0 + flags_h + features_h + rows as f32 * ROW_H + trace_h + 2.0);

        // Ruler in gene coordinates.
        for c in first..end {
            let Some(pos) = model.matrix.ref_pos[c] else {
                continue;
            };
            let n = model.numbering.number(pos);
            if n % 10 == 0 {
                let x = column_x(c - first);
                pdf.text(&n.to_string(), 5.0, x - 0.8, pdf.y, &pdf.sans);
                pdf.polyline(
                    &[
                        (x + CELL_W / 2.0, pdf.y + 2.0),
                        (x + CELL_W / 2.0, pdf.y + 2.8),
                    ],
                    (0.0, 0.0, 0.0),
                    0.4,
                );
            }
        }
        pdf.y += 3.0;

        let flags_top = pdf.y;
        pdf.y += flags_h;
        // Annotation bars.
        for f in features {
            let columns: Vec<usize> = (first..end)
                .filter(|&c| model.matrix.ref_pos[c].is_some_and(|p| (f.start..f.end).contains(&p)))
                .collect();
            let (Some(&from), Some(&to)) = (columns.first(), columns.last()) else {
                continue;
            };
            let x = column_x(from - first);
            let w = column_x(to - first) + CELL_W - x;
            let shaft_top = pdf.y + (FEATURE_ROW_H - FEATURE_BAR_H) / 2.0;
            // A gene ends in an arrowhead in the block holding its 3' end; elsewhere it is the
            // shaft only, so the arrow runs on from block to block.
            if f.kind == FeatureKind::Gene && model.matrix.ref_pos[to] == Some(f.end - 1) {
                gene_arrow(
                    pdf,
                    x,
                    x + w,
                    shaft_top,
                    FEATURE_BAR_H,
                    feature_colour(f.kind),
                    false,
                );
            } else {
                pdf.rect(x, shaft_top, w, FEATURE_BAR_H, feature_colour(f.kind));
            }
            pdf.text(
                &ascii_text(&f.name),
                5.5,
                x + 0.8,
                shaft_top + 0.15,
                &pdf.sans_bold,
            );
            pdf.y += FEATURE_ROW_H;
        }
        if let Some((p, from, to)) = primer {
            draw_block_primer(pdf, model, p, (first, from, to));
        }

        let rows_top = pdf.y;
        let baseline = model.row(model.baseline);
        for r in 0..rows {
            let y = rows_top + r as f32 * ROW_H;
            let row = model.row(r);
            let font = if r == sample {
                &pdf.sans_bold
            } else {
                &pdf.sans
            };
            pdf.text(
                &truncate(&ascii_text(&model.labels[r]), LABEL_CHARS),
                LABEL_PT,
                MARGIN,
                y + 0.5,
                font,
            );
            for c in first..end {
                let b = row[c];
                if b == UNCOVERED {
                    continue;
                }
                let x = column_x(c - first);
                if r == 0
                    && let Some((p, ..)) = primer
                    && model.matrix.ref_pos[c].is_some_and(|pos| (p.start..p.end).contains(&pos))
                {
                    pdf.rect(x, y, CELL_W, ROW_H - 0.3, PRIMER_TINT);
                }
                if r != model.baseline && baseline[c] != UNCOVERED && baseline[c] != b {
                    pdf.rect(x, y, CELL_W, ROW_H - 0.3, DIFF_RGB);
                }
                pdf.text(
                    &(b as char).to_string(),
                    BASE_PT,
                    x + (CELL_W - BASE_PT * 0.6 * PT_MM) / 2.0,
                    y + 0.3,
                    if r == sample { &pdf.bold } else { &pdf.font },
                );
            }
        }
        // Gene position of the block's last base.
        if let Some(last) = (first..end).rev().find_map(|c| model.matrix.ref_pos[c]) {
            pdf.text(
                &model.numbering.number(last).to_string(),
                LABEL_PT,
                column_x(end - 1 - first) + CELL_W + 1.0,
                rows_top + 0.5,
                &pdf.sans,
            );
        }
        pdf.y += rows as f32 * ROW_H;

        if traces.is_some() {
            pdf.text("Trace data", LABEL_PT, MARGIN, pdf.y + 3.0, &pdf.sans);
            for (c, trace) in trace_of.iter().enumerate().take(end).skip(first) {
                if let Some(trace) = trace {
                    draw_trace(pdf, trace, column_x(c - first), pdf.y + 0.4);
                }
            }
            pdf.y += trace_h;
        }
        let rows_bottom = pdf.y;

        // Site frames over rows and trace, flags above them.
        for (site, (from, to), level, left) in flags {
            let (outline, fill) = status_colour(site.status);
            let x = column_x(from - first);
            let w = column_x(to - first) + CELL_W - x;
            let top = flags_top + level as f32 * FLAG_H;
            let label = ascii_text(&site.label);
            let label_w = sans_width(&label, FLAG_PT) + 1.2;
            pdf.rect(left, top, label_w, FLAG_H - 0.4, fill);
            pdf.text(&label, FLAG_PT, left + 0.6, top + 0.35, &pdf.sans_bold);
            pdf.polyline(
                &[(x + w / 2.0, top + FLAG_H - 0.4), (x + w / 2.0, rows_top)],
                outline,
                0.5,
            );
            pdf.frame(x, rows_top, w, rows_bottom - rows_top, outline, 0.9);
        }
        pdf.y += 4.0;
    }
}

/// The primer's annotation row over its columns `from..=to` of the block starting at `first`:
/// an arrow whose head is drawn in the block holding the primer's 3' end.
fn draw_block_primer(
    pdf: &mut Pdf,
    model: &Model,
    primer: &PrimerSite,
    (first, from, to): (usize, usize, usize),
) {
    let x = column_x(from - first);
    let w = column_x(to - first) + CELL_W - x;
    let shaft_top = pdf.y + (FEATURE_ROW_H - FEATURE_BAR_H) / 2.0;
    let three_prime = if primer.reverse {
        model.matrix.ref_pos[from] == Some(primer.start)
    } else {
        model.matrix.ref_pos[to] == Some(primer.end - 1)
    };
    if three_prime {
        gene_arrow(
            pdf,
            x,
            x + w,
            shaft_top,
            FEATURE_BAR_H,
            PRIMER_RGB,
            primer.reverse,
        );
    } else {
        pdf.rect(x, shaft_top, w, FEATURE_BAR_H, PRIMER_RGB);
    }
    let head = if three_prime && primer.reverse {
        FEATURE_BAR_H * 1.25
    } else {
        0.0
    };
    pdf.text(
        &ascii_text(&format!("primer {}", primer.name)),
        5.5,
        x + head + 0.8,
        shaft_top + 0.15,
        &pdf.sans_bold,
    );
    pdf.y += FEATURE_ROW_H;
}

/// One base's chromatogram in a column, top at `y`.
fn draw_trace(pdf: &Pdf, trace: &BaseTrace, x: f32, y: f32) {
    let height = TRACE_H - 0.8;
    for (base, samples) in TRACE_BASES.iter().zip(trace) {
        if samples.len() < 2 {
            continue;
        }
        let colour = match base {
            b'A' => (0.15, 0.65, 0.15),
            b'C' => (0.10, 0.30, 0.85),
            b'G' => (0.05, 0.05, 0.05),
            _ => (0.85, 0.10, 0.10),
        };
        let step = CELL_W / (samples.len() - 1) as f32;
        let points: Vec<(f32, f32)> = samples
            .iter()
            .enumerate()
            .map(|(i, &v)| (x + i as f32 * step, y + height * (1.0 - v)))
            .collect();
        pdf.polyline(&points, colour, 0.35);
    }
}

fn draw_site_table(pdf: &mut Pdf, model: &Model) {
    if model.sites.is_empty() {
        pdf.need(5.0);
        pdf.text(model.no_sites_note, 7.5, MARGIN, pdf.y, &pdf.sans);
        return;
    }
    const COLUMNS: [f32; 6] = [0.0, 58.0, 78.0, 96.0, 114.0, 140.0];
    const HEADERS: [&str; 6] = ["Site", "Position", "Reference", "Read", "Result", "Detail"];
    pdf.need(14.0);
    pdf.text("Relevant positions", 9.0, MARGIN, pdf.y, &pdf.sans_bold);
    pdf.y += 5.0;
    let header = |pdf: &mut Pdf| {
        for (x, h) in COLUMNS.iter().zip(HEADERS) {
            pdf.text(h, 7.0, MARGIN + x, pdf.y, &pdf.sans_bold);
        }
        pdf.y += 4.0;
    };
    header(pdf);
    for site in &model.sites {
        if pdf.y + 3.8 > super::canvas::PAGE_H - MARGIN {
            pdf.new_page();
            header(pdf);
        }
        let numbering = model.numbering;
        let position = if site.end > site.start + 1 {
            format!(
                "{}..{}",
                numbering.number(site.start),
                numbering.number(site.end - 1)
            )
        } else {
            numbering.number(site.start).to_string()
        };
        let reference: String = (site.start..site.end)
            .filter_map(|p| model.matrix.column_of(p))
            .map(|c| model.matrix.reference[c] as char)
            .collect();
        let read = model.sample_at(site);
        let read = if read.is_empty() { "-".into() } else { read };
        let reference = if reference.is_empty() {
            "(outside read)".into()
        } else {
            reference
        };
        let (_, fill) = status_colour(site.status);
        pdf.rect(MARGIN + COLUMNS[4] - 0.8, pdf.y - 0.4, 25.0, 3.4, fill);
        let values = [
            truncate(&ascii_text(&site.label), 40),
            position,
            truncate(&reference, 14),
            truncate(&read, 12),
            status_word(site.status).to_string(),
            truncate(&ascii_text(&site.note), 100),
        ];
        for (x, v) in COLUMNS.iter().zip(&values) {
            pdf.text(v, 7.0, MARGIN + x, pdf.y, &pdf.sans);
        }
        pdf.y += 3.8;
    }
}

/// Matrix of all rows against each other: upper triangle differences, lower % identity.
pub(crate) fn comparison_pdf(heading: &Heading, model: &Model) -> Option<Vec<u8>> {
    let mut pdf = Pdf::new(&ascii_text(&heading.title))?;
    draw_heading(&mut pdf, heading);
    let n = model.labels.len();
    // Over the read's stretch, also when the alignment was widened to the primer.
    let columns = model.read_columns();
    let matrix: Vec<Vec<(usize, usize)>> = (0..n)
        .map(|i| {
            (0..n)
                .map(|j| {
                    differences(
                        &model.row(i)[columns.clone()],
                        &model.row(j)[columns.clone()],
                    )
                })
                .collect()
        })
        .collect();
    let identity = |(d, m): (usize, usize)| 100.0 * (m - d) as f32 / m.max(1) as f32;
    let pairs = || (0..n).flat_map(|i| (0..n).filter(move |&j| j != i).map(move |j| (i, j)));
    let most = pairs()
        .map(|(i, j)| matrix[i][j].0)
        .max()
        .unwrap_or(0)
        .max(1);
    let lowest = pairs()
        .filter(|&(i, j)| matrix[i][j].1 > 0)
        .map(|(i, j)| identity(matrix[i][j]))
        .fold(100.0, f32::min);

    let label_w = 78.0;
    let cell_w = ((PAGE_W - 2.0 * MARGIN - label_w - 8.0) / n as f32).min(20.0);
    let cell_h = 5.0;
    let x0 = MARGIN + label_w + 8.0;
    let grey = (0.82, 0.84, 0.87);
    for j in 0..n {
        let x = x0 + j as f32 * cell_w;
        pdf.cell(x, pdf.y, cell_w - 0.5, cell_h - 0.5, grey);
        pdf.text(
            &(j + 1).to_string(),
            7.0,
            x + cell_w / 2.0 - 1.0,
            pdf.y + 1.0,
            &pdf.sans,
        );
    }
    pdf.y += cell_h;
    for (i, row) in matrix.iter().enumerate() {
        let font = if i == n - 1 {
            &pdf.sans_bold
        } else {
            &pdf.sans
        };
        pdf.text(
            &truncate(&ascii_text(&model.labels[i]), 56),
            7.0,
            MARGIN,
            pdf.y + 1.0,
            font,
        );
        pdf.cell(MARGIN + label_w, pdf.y, 7.0, cell_h - 0.5, grey);
        pdf.text(
            &(i + 1).to_string(),
            7.0,
            MARGIN + label_w + 2.0,
            pdf.y + 1.0,
            &pdf.sans,
        );
        for (j, &(d, m)) in row.iter().enumerate() {
            let (rgb, text) = if i == j || m == 0 {
                ((1.0, 1.0, 1.0), String::new())
            } else if j > i {
                let a = d as f32 / most as f32;
                ((1.0, 1.0 - 0.5 * a, 1.0 - 0.5 * a), d.to_string())
            } else {
                let id = identity((d, m));
                let a = (100.0 - id) / (100.0 - lowest).max(1e-3);
                ((1.0 - 0.5 * a, 1.0 - 0.5 * a, 1.0), format!("{id:.2}"))
            };
            let x = x0 + j as f32 * cell_w;
            pdf.cell(x, pdf.y, cell_w - 0.5, cell_h - 0.5, rgb);
            pdf.text(&text, 7.0, x + 1.5, pdf.y + 1.0, &pdf.sans);
        }
        pdf.y += cell_h;
    }
    pdf.y += 3.0;
    pdf.text(
        "Upper right: number of differences. Lower left: % identity. Compared over the stretch \
         both sequences cover; a gap counts as a difference.",
        7.0,
        MARGIN,
        pdf.y,
        &pdf.sans,
    );
    pdf.into_bytes()
}

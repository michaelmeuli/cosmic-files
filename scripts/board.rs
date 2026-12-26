//! Writes `tickets/BOARD.md` from the ticket files and reports mistakes in them (`just board`).
//!
//! Standalone, no dependencies: `just board` compiles it with plain `rustc`, so it neither
//! builds the app nor waits for a running `cargo`. Rules: `docs/agents/issue-tracker.md`.
//!
//! Exit code 1 when a ticket has a problem; the board is written either way.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::{fs, io, process};

const STATUSES: [&str; 7] = [
    "needs-triage",
    "needs-info",
    "ready-for-agent",
    "ready-for-human",
    "in-progress",
    "done",
    "wontfix",
];
/// Most urgent first: the order on the board.
const PRIORITIES: [&str; 3] = ["high", "normal", "low"];
const MAX_IN_PROGRESS: usize = 2;

struct Ticket {
    /// `<epic>/<NN>`, how commits and `Blocked by:` name it.
    id: String,
    /// Path below `tickets/`.
    link: String,
    title: String,
    status: String,
    priority: String,
    blocked_by: Vec<String>,
}

impl Ticket {
    fn closed(&self) -> bool {
        matches!(self.status.as_str(), "done" | "wontfix")
    }
}

/// The title, and the `Key: value` lines between it and the first `##` heading.
fn parse(text: &str) -> (String, BTreeMap<String, String>) {
    let mut title = String::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("## ") {
            break;
        } else if let Some(t) = line.strip_prefix("# ") {
            title = t.trim().to_string();
        } else if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim().to_lowercase(), value.trim().to_string());
        }
    }
    (title, fields)
}

/// Whether `text` holds a lab number in one of the forms of `docs/FILENAME_PARSING.md`: ten digits
/// starting with a year 20xx (`2014900010`), such a year and six digits apart (`2010_900008`,
/// `2010 900008`), or six digits in a word with a run date after `_` (`900002-08rpob_2008-08-11`).
/// A digit run counts only on its own, not as part of a longer one.
fn has_lab_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut runs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i > start {
            runs.push((start, i));
        } else {
            i += 1;
        }
    }
    let is_year = |(s, e): (usize, usize)| e - s == 4 && text[s..e].starts_with("20");
    runs.iter().enumerate().any(|(k, &(s, e))| match e - s {
        10 => text[s..e].starts_with("20"),
        6 => {
            let after_year = k > 0
                && is_year(runs[k - 1])
                && runs[k - 1].1 + 1 == s
                && matches!(bytes[s - 1], b'_' | b' ');
            after_year || has_run_date(&text[e..])
        }
        _ => false,
    })
}

/// Whether the word `rest` starts carries a run date, `_YYYY-MM-DD` with a year 20xx.
fn has_run_date(rest: &str) -> bool {
    let word = rest.split(char::is_whitespace).next().unwrap_or_default().as_bytes();
    let digits = |w: &[u8]| w.iter().all(u8::is_ascii_digit);
    word.windows(11).any(|w| {
        w[0] == b'_'
            && w[1..3] == *b"20"
            && digits(&w[3..5])
            && w[5] == b'-'
            && digits(&w[6..8])
            && w[8] == b'-'
            && digits(&w[9..11])
    })
}

/// `Blocked by: 01, other-epic/02` as full ids; a bare number is in the ticket's own epic.
fn blockers(value: &str, epic: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(|b| if b.contains('/') { b.to_string() } else { format!("{epic}/{b}") })
        .collect()
}

fn read_ticket(epic: &str, file: &str, text: &str, problems: &mut Vec<String>) -> Ticket {
    let (title, mut fields) = parse(text);
    let link = format!("{epic}/issues/{file}");
    let number = file.split('-').next().unwrap_or_default();
    if number.len() != 2 || !number.bytes().all(|b| b.is_ascii_digit()) {
        problems.push(format!("{link}: file name must start with a two-digit number and `-`"));
    }
    if title.is_empty() {
        problems.push(format!("{link}: no `# Title`"));
    }
    let status = fields.remove("status").unwrap_or_default();
    if !STATUSES.contains(&status.as_str()) {
        problems.push(format!("{link}: status `{status}` is not one of {}", STATUSES.join(", ")));
    }
    let priority = fields.remove("priority").unwrap_or_default();
    if !PRIORITIES.contains(&priority.as_str()) {
        problems.push(format!("{link}: priority `{priority}` is not one of {}", PRIORITIES.join(", ")));
    }
    Ticket {
        id: format!("{epic}/{number}"),
        link,
        title,
        status,
        priority,
        blocked_by: blockers(&fields.remove("blocked by").unwrap_or_default(), epic),
    }
}

/// Problems that need all tickets: duplicate numbers, unknown blockers, too much in progress.
fn cross_check(tickets: &[Ticket], problems: &mut Vec<String>) {
    for (i, t) in tickets.iter().enumerate() {
        if tickets[..i].iter().any(|other| other.id == t.id) {
            problems.push(format!("{}: number {} is used twice", t.link, t.id));
        }
        for b in &t.blocked_by {
            if !tickets.iter().any(|other| other.id == *b) {
                problems.push(format!("{}: blocked by {b}, which does not exist", t.link));
            }
        }
    }
    let active = tickets.iter().filter(|t| t.status == "in-progress").count();
    if active > MAX_IN_PROGRESS {
        problems.push(format!("{active} tickets in progress, the limit is {MAX_IN_PROGRESS}"));
    }
}

fn open_blockers<'a>(t: &'a Ticket, all: &[Ticket]) -> Vec<&'a str> {
    t.blocked_by
        .iter()
        .filter(|b| !all.iter().any(|o| o.id == **b && o.closed()))
        .map(String::as_str)
        .collect()
}

fn section(out: &mut String, heading: &str, all: &[Ticket], keep: impl Fn(&Ticket) -> bool) {
    let mut rows: Vec<&Ticket> = all.iter().filter(|t| keep(t)).collect();
    // Stable: tickets of one priority stay in epic and number order.
    rows.sort_by_key(|t| PRIORITIES.iter().position(|p| *p == t.priority));
    let _ = writeln!(out, "\n## {heading} ({})\n", rows.len());
    if rows.is_empty() {
        out.push_str("None.\n");
        return;
    }
    out.push_str("| Priority | Ticket | Title | Status |\n|---|---|---|---|\n");
    for t in rows {
        let open = open_blockers(t, all);
        let blocked = if open.is_empty() || t.closed() {
            String::new()
        } else {
            format!(", blocked by {}", open.join(", "))
        };
        let title = t.title.replace('|', "\\|");
        let _ = writeln!(out, "| {} | [{}]({}) | {title} | {}{blocked} |", t.priority, t.id, t.link, t.status);
    }
}

fn board(epics: &[(String, String)], tickets: &[Ticket]) -> String {
    let mut out = String::from(
        "# Board\n\nGenerated by `just board` from the ticket files; do not edit. \
         Rules: [issue-tracker.md](../docs/agents/issue-tracker.md).\n\n\
         ## Epics\n\n| Epic | Closed | Open |\n|---|---|---|\n",
    );
    for (dir, title) in epics {
        let of_epic = || tickets.iter().filter(|t| t.link.starts_with(&format!("{dir}/")));
        let closed = of_epic().filter(|t| t.closed()).count();
        let _ = writeln!(out, "| {title} | {closed} | {} |", of_epic().count() - closed);
    }
    let ready = |t: &Ticket| t.status.starts_with("ready-for-") && open_blockers(t, tickets).is_empty();
    section(&mut out, "In progress", tickets, |t| t.status == "in-progress");
    section(&mut out, "Ready", tickets, ready);
    section(&mut out, "Waiting: to triage, needs information or blocked", tickets, |t| {
        !t.closed() && t.status != "in-progress" && !ready(t)
    });
    section(&mut out, "Closed", tickets, Ticket::closed);
    out
}

/// Names in `dir`, sorted; empty when it does not exist.
fn names(dir: &Path) -> io::Result<Vec<String>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = fs::read_dir(dir)?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

fn main() -> io::Result<()> {
    let root = Path::new("tickets");
    let (mut epics, mut tickets, mut problems) = (Vec::new(), Vec::new(), Vec::new());
    for dir in names(root)? {
        let path = root.join(&dir);
        if !path.is_dir() {
            continue;
        }
        let mut title = dir.clone();
        // `map.md` is the /wayfinder counterpart of `epic.md`.
        for file in names(&path)?.iter().filter(|f| f.ends_with(".md")) {
            let text = fs::read_to_string(path.join(file))?;
            if has_lab_number(&text) {
                problems.push(format!("{dir}/{file}: contains a lab number"));
            }
            if file == "epic.md" || file == "map.md" {
                title = format!("[{}]({dir}/{file})", parse(&text).0);
            }
        }
        for file in names(&path.join("issues"))?.iter().filter(|f| f.ends_with(".md")) {
            let text = fs::read_to_string(path.join("issues").join(file))?;
            if has_lab_number(&text) || has_lab_number(file) {
                problems.push(format!("{dir}/issues/{file}: contains a lab number"));
            }
            tickets.push(read_ticket(&dir, file, &text, &mut problems));
        }
        epics.push((dir, title));
    }
    cross_check(&tickets, &mut problems);
    fs::write(root.join("BOARD.md"), board(&epics, &tickets))?;
    println!("tickets/BOARD.md: {} tickets, {} problems", tickets.len(), problems.len());
    for p in &problems {
        eprintln!("  {p}");
    }
    process::exit(i32::from(!problems.is_empty()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(epic: &str, file: &str, header: &str) -> (Ticket, Vec<String>) {
        let mut problems = Vec::new();
        let t = read_ticket(epic, file, &format!("# T\n\n{header}\n\n## Problem\n"), &mut problems);
        (t, problems)
    }

    #[test]
    fn reads_header_and_resolves_blockers() {
        let (t, problems) = ticket("a", "02-x.md", "Status: ready-for-agent\nPriority: high\nBlocked by: 01, b/03");
        assert!(problems.is_empty());
        assert_eq!(t.id, "a/02");
        assert_eq!(t.blocked_by, ["a/01", "b/03"]);
    }

    #[test]
    fn reports_bad_status_priority_and_name() {
        assert_eq!(ticket("a", "x.md", "Status: redy").1.len(), 3);
    }

    #[test]
    fn header_ends_at_the_first_section() {
        assert!(!parse("# T\n\n## Problem\n\nStatus: done\n").1.contains_key("status"));
    }

    #[test]
    fn a_ticket_is_ready_only_once_its_blocker_is_closed() {
        let header = "Status: ready-for-agent\nPriority: low";
        let blocked = ticket("a", "02-y.md", &format!("{header}\nBlocked by: 01")).0;
        let mut all = vec![ticket("a", "01-x.md", header).0, blocked];
        assert!(board(&[], &all).contains("## Ready (1)"));
        all[0].status = "done".into();
        assert!(board(&[], &all).contains("## Ready (1)"));
        assert!(!board(&[], &all).contains("blocked by a/01"));
    }

    #[test]
    fn cross_check_finds_duplicates_unknown_blockers_and_the_limit() {
        let header = "Status: in-progress\nPriority: low\nBlocked by: 09";
        let all: Vec<_> = ["01-x.md", "01-y.md", "02-z.md"].iter().map(|f| ticket("a", f, header).0).collect();
        let mut problems = Vec::new();
        cross_check(&all, &mut problems);
        assert_eq!(problems.len(), 1 + 3 + 1);
    }

    #[test]
    fn finds_lab_numbers_only() {
        // Split, so this file holds no number of the forms itself.
        assert!(has_lab_number(concat!("sample 2099", "123456 LC1")));
        assert!(has_lab_number(concat!("2099", "_123456_rpoB.ab1")));
        assert!(has_lab_number(concat!("see 2099", " 123456 hsp65")));
        assert!(has_lab_number(concat!("123", "456-08rpob_2008-08-11_42_B06.ab1")));
        assert!(has_lab_number(concat!("123", "456k_2008-08-11_42_H04.ab1")));
        assert!(!has_lab_number("2026-12-26, protocol 32.43603, NR_178462.1, 20991234567"));
        assert!(!has_lab_number("QC_2099_1_123456_rpoB.ab1, 123456 on 2026-12-26, 2099_1234567"));
    }
}

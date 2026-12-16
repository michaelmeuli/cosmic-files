// SPDX-License-Identifier: GPL-3.0-only

//! The crate's texts (`call-*`, `alnpdf-*`, `report-*`, `summary-*` in
//! `i18n/<lang>/tb_sequencing.ftl`), with a Fluent loader of their own. The app selects its
//! language with [`localizer`] next to its own loader; until then the texts are English.

use i18n_embed::fluent::{FluentLanguageLoader, fluent_language_loader};
use i18n_embed::{DefaultLocalizer, LanguageLoader, Localizer};
use rust_embed::RustEmbed;
use std::sync::LazyLock;

#[derive(RustEmbed)]
#[folder = "i18n/"]
pub(crate) struct Localizations;

/// Loader in the app's language, selected through [`localizer`].
pub static LANGUAGE_LOADER: LazyLock<FluentLanguageLoader> = LazyLock::new(english_loader);

/// English texts only, whatever the app language: for output that must not depend on it, such
/// as the CSV report.
static EN_LOADER: LazyLock<FluentLanguageLoader> = LazyLock::new(english_loader);

fn english_loader() -> FluentLanguageLoader {
    let loader: FluentLanguageLoader = fluent_language_loader!();
    loader
        .load_fallback_language(&Localizations)
        .expect("Error while loading fallback language");
    loader
}

/// The `Localizer` of the crate's texts: the app calls `select` on it with the languages it
/// selects for its own texts.
#[must_use]
pub fn localizer() -> Box<dyn Localizer> {
    Box::from(DefaultLocalizer::new(&*LANGUAGE_LOADER, &Localizations))
}

/// The language a text is built in: the app's ([`Lang::app`]) for the preview and the PDFs, or
/// English ([`Lang::english`]) for the CSV report. Texts in it come from `fl_in!`.
#[derive(Clone, Copy)]
pub struct Lang(pub &'static FluentLanguageLoader);

impl Lang {
    /// The app's language ([`LANGUAGE_LOADER`]).
    #[must_use]
    pub fn app() -> Self {
        Self(&LANGUAGE_LOADER)
    }

    /// English, whatever the app's language.
    #[must_use]
    pub fn english() -> Self {
        Self(&EN_LOADER)
    }

    /// A language of its own, for tests: `tag` (e.g. `"de"`) over English.
    #[cfg(test)]
    pub fn for_test(tag: &str) -> Self {
        let loader: FluentLanguageLoader = fluent_language_loader!();
        let id: i18n_embed::unic_langid::LanguageIdentifier = tag.parse().unwrap();
        loader
            .load_languages(&Localizations, &[id, "en".parse().unwrap()])
            .unwrap();
        Self(Box::leak(Box::new(loader)))
    }
}

/// `s` without U+2068 (first strong isolate) and U+2069 (pop directional isolate), which Fluent
/// puts around every argument.
#[must_use]
pub fn without_isolation(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{2068}' | '\u{2069}'))
        .collect()
}

/// A text of this crate in the app's language ([`LANGUAGE_LOADER`]).
macro_rules! fl {
    ($message_id:literal) => {{
        i18n_embed_fl::fl!($crate::localize::LANGUAGE_LOADER, $message_id)
    }};

    ($message_id:literal, $($args:tt)*) => {{
        i18n_embed_fl::fl!($crate::localize::LANGUAGE_LOADER, $message_id, $($args)*)
    }};
}
pub(crate) use fl;

/// Like `fl!`, in the language `lang` ([`Lang`]) and without Fluent's isolation marks, so the
/// text can go into a CSV or PDF as is.
macro_rules! fl_in {
    ($lang:expr, $message_id:literal) => {{
        $crate::localize::without_isolation(&i18n_embed_fl::fl!(($lang).0, $message_id))
    }};

    ($lang:expr, $message_id:literal, $($args:tt)*) => {{
        $crate::localize::without_isolation(&i18n_embed_fl::fl!(($lang).0, $message_id, $($args)*))
    }};
}
pub(crate) use fl_in;

#[cfg(test)]
mod tests {
    use i18n_embed::LanguageLoader as _;
    use i18n_embed::unic_langid::LanguageIdentifier;

    const EN: &str = include_str!("../i18n/en/tb_sequencing.ftl");
    const DE: &str = include_str!("../i18n/de/tb_sequencing.ftl");
    const DE_CH: &str = include_str!("../i18n/de-CH/tb_sequencing.ftl");

    /// `id = value` lines of a Fluent file (no multi-line entries, which the checked
    /// entries don't use; a `ß` on any other line fails the test).
    fn entries(ftl: &str) -> Vec<(&str, &str)> {
        ftl.lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let entry = line.split_once(" = ");
                assert!(
                    entry.is_some() || !line.contains('ß'),
                    "ß outside a one-line entry: {line}"
                );
                entry.map(|(id, value)| (id.trim(), value))
            })
            .collect()
    }

    /// de-CH holds exactly the de entries with a `ß`, each the de text with `ß` → `ss`, so a
    /// new or changed German text with `ß` fails here until de-CH follows it.
    #[test]
    fn de_ch_overrides_every_sharp_s() {
        let de = entries(DE);
        let de_ch = entries(DE_CH);
        let expected: Vec<(&str, String)> = de
            .iter()
            .filter(|(_, value)| value.contains('ß'))
            .map(|(id, value)| (*id, value.replace('ß', "ss")))
            .collect();
        let actual: Vec<(&str, String)> = de_ch
            .iter()
            .map(|(id, value)| (*id, (*value).to_string()))
            .collect();
        assert_eq!(actual, expected);
    }

    /// Every text has a German entry: `fl!` checks the English file only.
    #[test]
    fn every_text_has_a_german_translation() {
        let ids = |ftl| -> Vec<&str> { entries(ftl).into_iter().map(|(id, _)| id).collect() };
        let en = ids(EN);
        let de = ids(DE);
        assert!(en.len() > 50, "{en:?}");
        let missing: Vec<&str> = en.iter().copied().filter(|id| !de.contains(id)).collect();
        assert_eq!(missing, Vec::<&str>::new());
    }

    /// The de-CH file parses and is layered over de: its entries win, the rest falls back.
    #[test]
    fn de_ch_falls_back_to_de() {
        let de_ch: LanguageIdentifier = "de-CH".parse().unwrap();
        let de: LanguageIdentifier = "de".parse().unwrap();
        let loader =
            i18n_embed::fluent::FluentLanguageLoader::new("tb_sequencing", "en".parse().unwrap());
        loader
            .load_languages(&super::Localizations, &[de_ch, de])
            .unwrap();
        assert_eq!(loader.get("alnpdf-and"), "und");
        assert!(loader.get("alnpdf-outside-read").contains("ausserhalb"));
    }
}

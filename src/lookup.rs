//! Language catalog for the PDF reader's translate UI and prefs sync.

/// A MyMemory language that can be a translation source or target.
#[derive(Debug, PartialEq)]
pub struct Language {
    pub code: &'static str,
    pub name: &'static str,
    /// Written right to left.
    pub rtl: bool,
}

const fn lang(code: &'static str, name: &'static str, rtl: bool) -> Language {
    Language { code, name, rtl }
}

/// Translation languages in display order (source and target).
pub const LANGUAGES: &[Language] = &[
    lang("af", "Afrikaans", false),
    lang("sq", "Albanian", false),
    lang("am", "Amharic", false),
    lang("ar", "Arabic", true),
    lang("hy", "Armenian", false),
    lang("az", "Azerbaijani", false),
    lang("bjs", "Bajan", false),
    lang("rm", "Balkan Romani", false),
    lang("eu", "Basque", false),
    lang("be", "Belarusian", false),
    lang("bem", "Bemba", false),
    lang("bn", "Bengali", false),
    lang("bi", "Bislama", false),
    lang("bs", "Bosnian", false),
    lang("br", "Breton", false),
    lang("bg", "Bulgarian", false),
    lang("my", "Burmese", false),
    lang("ca", "Catalan", false),
    lang("cb", "Cebuano", false),
    lang("ch", "Chamorro", false),
    lang("ny", "Chichewa", false),
    lang("zh-CN", "Chinese (Simplified)", false),
    lang("zh-TW", "Chinese (Traditional)", false),
    lang("zdj", "Comorian", false),
    lang("cop", "Coptic", false),
    lang("co", "Corsican", false),
    lang("aig", "Creole English (Antigua and Barbuda)", false),
    lang("bah", "Creole English (Bahamas)", false),
    lang("gcl", "Creole English (Grenadian)", false),
    lang("gyn", "Creole English (Guyanese)", false),
    lang("jam", "Creole English (Jamaican)", false),
    lang("svc", "Creole English (Vincentian)", false),
    lang("vic", "Creole English (Virgin Islands)", false),
    lang("ht", "Creole French (Haitian)", false),
    lang("acf", "Creole French (Saint Lucian)", false),
    lang("crs", "Creole French (Seselwa)", false),
    lang("pov", "Creole Portuguese (Upper Guinea)", false),
    lang("hr", "Croatian", false),
    lang("cs", "Czech", false),
    lang("da", "Danish", false),
    lang("dv", "Dhivehi", true),
    lang("nl", "Dutch", false),
    lang("dz", "Dzongkha", false),
    lang("en", "English", false),
    lang("eo", "Esperanto", false),
    lang("et-EE", "Estonian", false),
    lang("fn", "Fanagalo", false),
    lang("fo", "Faroese", false),
    lang("fi", "Finnish", false),
    lang("fr", "French", false),
    lang("fy", "Frisian", false),
    lang("gl", "Galician", false),
    lang("ka", "Georgian", false),
    lang("de", "German", false),
    lang("el", "Greek", false),
    lang("gu", "Gujarati", false),
    lang("ha", "Hausa", false),
    lang("haw", "Hawaiian", false),
    lang("he", "Hebrew", true),
    lang("hi", "Hindi", false),
    lang("hmn", "Hmong", false),
    lang("hu", "Hungarian", false),
    lang("is", "Icelandic", false),
    lang("ig", "Igbo", false),
    lang("id", "Indonesian", false),
    lang("kl", "Inuktitut", false),
    lang("ga", "Irish", false),
    lang("it", "Italian", false),
    lang("ja", "Japanese", false),
    lang("jv", "Javanese", false),
    lang("kea", "Kabuverdianu", false),
    lang("kab", "Kabyle", false),
    lang("kn", "Kannada", false),
    lang("kk", "Kazakh", false),
    lang("km", "Khmer", false),
    lang("rw", "Kinyarwanda", false),
    lang("rn", "Kirundi", false),
    lang("ko", "Korean", false),
    lang("ku", "Kurdish", false),
    lang("ckb", "Kurdish (Sorani)", true),
    lang("ky", "Kyrgyz", false),
    lang("lo", "Lao", false),
    lang("la", "Latin", false),
    lang("lv", "Latvian", false),
    lang("lt", "Lithuanian", false),
    lang("lb", "Luxembourgish", false),
    lang("mk", "Macedonian", false),
    lang("mg", "Malagasy", false),
    lang("ms", "Malay", false),
    lang("ml", "Malayalam", false),
    lang("mt", "Maltese", false),
    lang("gv", "Manx", false),
    lang("mi", "Maori", false),
    lang("mr", "Marathi", false),
    lang("mh", "Marshallese", false),
    lang("men", "Mende", false),
    lang("mn", "Mongolian", false),
    lang("ne", "Nepali", false),
    lang("niu", "Niuean", false),
    lang("no", "Norwegian", false),
    lang("or", "Odia", false),
    lang("pau", "Palauan", false),
    lang("pap", "Papiamentu", false),
    lang("ps", "Pashto", true),
    lang("fa", "Persian", true),
    lang("pis", "Pijin", false),
    lang("pl", "Polish", false),
    lang("pt", "Portuguese", false),
    lang("pa", "Punjabi", false),
    lang("qu", "Quechua", false),
    lang("ro", "Romanian", false),
    lang("ru", "Russian", false),
    lang("sm", "Samoan", false),
    lang("gd", "Scottish Gaelic", false),
    lang("sr", "Serbian", false),
    lang("st", "Sesotho", false),
    lang("sn", "Shona", false),
    lang("sd", "Sindhi", true),
    lang("si", "Sinhala", false),
    lang("sk", "Slovak", false),
    lang("sl", "Slovenian", false),
    lang("so", "Somali", false),
    lang("es", "Spanish", false),
    lang("su", "Sundanese", false),
    lang("sw", "Swahili", false),
    lang("sv", "Swedish", false),
    lang("de-ch", "Swiss German", false),
    lang("tl", "Tagalog", false),
    lang("tg", "Tajik", false),
    lang("tmh", "Tamashek", false),
    lang("ta", "Tamil", false),
    lang("tt", "Tatar", false),
    lang("te", "Telugu", false),
    lang("tet", "Tetum", false),
    lang("th", "Thai", false),
    lang("bo", "Tibetan", false),
    lang("ti", "Tigrinya", false),
    lang("tpi", "Tok Pisin", false),
    lang("tkl", "Tokelauan", false),
    lang("to", "Tongan", false),
    lang("tn", "Tswana", false),
    lang("tr", "Turkish", false),
    lang("tk", "Turkmen", false),
    lang("tvl", "Tuvaluan", false),
    lang("uk", "Ukrainian", false),
    lang("ppk", "Uma", false),
    lang("ur", "Urdu", true),
    lang("ug", "Uyghur", true),
    lang("uz", "Uzbek", false),
    lang("vi", "Vietnamese", false),
    lang("wls", "Wallisian", false),
    lang("cy", "Welsh", false),
    lang("wo", "Wolof", false),
    lang("xh", "Xhosa", false),
    lang("yi", "Yiddish", true),
    lang("yo", "Yoruba", false),
    lang("zu", "Zulu", false),
];

/// The translation target for `code`, ignoring ASCII case.
///
/// ```
/// use glossa::lookup::language;
///
/// assert_eq!(language("DA").map(|l| l.name), Some("Danish"));
/// assert_eq!(language("he").map(|l| l.rtl), Some(true));
/// assert!(language("xx").is_none());
/// ```
pub fn language(code: &str) -> Option<&'static Language> {
    LANGUAGES
        .iter()
        .find(|language| language.code.eq_ignore_ascii_case(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_lookup_is_case_insensitive() {
        assert_eq!(language("DA").map(|l| l.name), Some("Danish"));
        assert_eq!(language("he").map(|l| l.rtl), Some(true));
        assert!(language("xx").is_none());
    }
}

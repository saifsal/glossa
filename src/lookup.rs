//! Definition and translation proxy for the PDF reader.
//!
//! Only the selected text reaches these endpoints; PDF bytes stay in the
//! browser. Responses are reshaped into small JSON documents with a `status`
//! of `ok`, `missing`, or `error`, which `static/app.js` renders.

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const DICTIONARY: &str = "https://api.dictionaryapi.dev/api/v2/entries/en/";
const TRANSLATE: &str = "https://api.mymemory.translated.net/get";

/// Upstream URLs for the lookup proxy. [`Default`] is production; tests point
/// these at a local fake.
#[derive(Clone, Debug)]
pub struct LookupEndpoints {
    /// The word is appended as a path segment.
    pub dictionary: String,
    /// Receives `q` and `langpair` query parameters.
    pub translate: String,
}

impl Default for LookupEndpoints {
    fn default() -> Self {
        Self {
            dictionary: DICTIONARY.into(),
            translate: TRANSLATE.into(),
        }
    }
}

#[derive(Clone)]
struct LookupState {
    http: Client,
    endpoints: Arc<LookupEndpoints>,
}
/// Only pronunciation audio from this origin is passed to the browser.
pub const AUDIO_ORIGIN: &str = "https://api.dictionaryapi.dev/";
const MAX_WORD_LENGTH: usize = 100;
const MAX_TRANSLATION_LENGTH: usize = 1_000;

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

/// `/define` and `/translate`, proxied to `endpoints`.
pub fn router<S: Clone + Send + Sync + 'static>(
    http: Client,
    endpoints: LookupEndpoints,
) -> Router<S> {
    Router::new()
        .route("/define", get(define))
        .route("/translate", get(translate))
        .with_state(LookupState {
            http,
            endpoints: Arc::new(endpoints),
        })
}

#[derive(Deserialize)]
struct DefineQuery {
    q: String,
}

#[derive(Deserialize)]
struct TranslateQuery {
    q: String,
    lang: String,
    /// Source language; defaults to English when omitted.
    #[serde(default = "default_source_lang")]
    from: String,
}

fn default_source_lang() -> String {
    "en".into()
}

fn error() -> Value {
    json!({ "status": "error" })
}

/// `ok` and `missing` answers may be reused by the browser for a day, which
/// saves the shared upstream quota on repeat lookups. They are `private`
/// because the API requires a signed-in session: a shared cache must never
/// answer an unauthenticated request. Errors must never be cached.
const CACHE_SUCCESS: &str = "private, max-age=86400";
const CACHE_ERROR: &str = "no-store";

/// JSON with a `Cache-Control` matching whether `failed` is set.
fn lookup_response(status: StatusCode, body: Value, failed: bool) -> Response {
    let cache = if failed { CACHE_ERROR } else { CACHE_SUCCESS };
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static(cache))],
        Json(body),
    )
        .into_response()
}

fn bad_request() -> Response {
    lookup_response(StatusCode::BAD_REQUEST, error(), true)
}

fn valid_input(value: &str, max_length: usize) -> bool {
    !value.is_empty() && value.chars().count() <= max_length
}

async fn define(State(state): State<LookupState>, Query(q): Query<DefineQuery>) -> Response {
    let word = q.q.trim();
    if !valid_input(word, MAX_WORD_LENGTH) {
        return bad_request();
    }
    match fetch_define(&state.http, &state.endpoints.dictionary, word).await {
        Ok(body) => lookup_response(StatusCode::OK, body, false),
        Err(()) => lookup_response(StatusCode::OK, error(), true),
    }
}

async fn translate(State(state): State<LookupState>, Query(q): Query<TranslateQuery>) -> Response {
    let text = q.q.trim();
    let Some(source) = language(q.from.trim()) else {
        return bad_request();
    };
    let Some(target) = language(q.lang.trim()) else {
        return bad_request();
    };
    if !valid_input(text, MAX_TRANSLATION_LENGTH) {
        return bad_request();
    }
    requires!(valid_input(text, MAX_TRANSLATION_LENGTH));
    let result = if source.code.eq_ignore_ascii_case(target.code) {
        Ok(json!({"status":"ok","translations":[text]}))
    } else {
        fetch_translate(
            &state.http,
            &state.endpoints.translate,
            text,
            source.code,
            target.code,
        )
        .await
    };
    let failed = result.is_err();
    let body = json!({
        "code": target.code,
        "title": target.name,
        "rtl": target.rtl,
        "from": source.code,
        "result": result.unwrap_or_else(|()| error()),
    });
    lookup_response(StatusCode::OK, body, failed)
}

async fn fetch_define(http: &Client, endpoint: &str, word: &str) -> Result<Value, ()> {
    requires!(valid_input(word, MAX_WORD_LENGTH));
    let mut url = Url::parse(endpoint).map_err(|_| ())?;
    url.path_segments_mut()
        .map_err(|_| ())?
        .pop_if_empty()
        .push(word);
    let response = http.get(url).send().await.map_err(|_| ())?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(json!({"status":"missing"}));
    }
    if !response.status().is_success() {
        return Err(());
    }
    let data: Value = response.json().await.map_err(|_| ())?;
    Ok(shape_english(&data))
}

/// Keep the first entry's phonetic, audio, and up to two meanings with two definitions each.
fn shape_english(data: &Value) -> Value {
    let Some(entry) = data.as_array().and_then(|a| a.first()) else {
        return json!({"status":"missing"});
    };
    let phonetics = entry.get("phonetics").and_then(|v| v.as_array());
    let phonetic = entry
        .get("phonetic")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            phonetics.and_then(|items| {
                items
                    .iter()
                    .find_map(|p| p.get("text").and_then(|t| t.as_str()).map(str::to_string))
            })
        });
    let audio = phonetics.and_then(|items| {
        items
            .iter()
            .find_map(|p| {
                p.get("audio")
                    .and_then(|a| a.as_str())
                    .filter(|s| s.starts_with(AUDIO_ORIGIN))
            })
            .map(str::to_string)
    });
    let meanings: Vec<Value> = entry
        .get("meanings")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .take(2)
        .filter_map(|meaning| {
            let definitions: Vec<Value> = meaning
                .get("definitions")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .take(2)
                .filter_map(|d| {
                    let definition = d.get("definition")?.as_str()?;
                    Some(json!({
                        "definition": definition,
                        "example": d.get("example").and_then(|e| e.as_str()),
                    }))
                })
                .collect();
            if definitions.is_empty() {
                return None;
            }
            Some(json!({
                "partOfSpeech": meaning.get("partOfSpeech").and_then(|p| p.as_str()).unwrap_or(""),
                "definitions": definitions,
            }))
        })
        .collect();
    if meanings.is_empty() {
        return json!({"status":"missing"});
    }
    ensures!(audio.as_deref().is_none_or(|a| a.starts_with(AUDIO_ORIGIN)));
    ensures!(meanings.len() <= 2);
    json!({"status":"ok","phonetic":phonetic,"audio":audio,"meanings":meanings})
}

async fn fetch_translate(
    http: &Client,
    endpoint: &str,
    text: &str,
    source: &str,
    target: &str,
) -> Result<Value, ()> {
    requires!(language(source).is_some(), "unlisted source {source}");
    requires!(language(target).is_some(), "unlisted target {target}");
    requires!(
        !source.eq_ignore_ascii_case(target),
        "identical langpair {source}|{target}"
    );
    let response = http
        .get(endpoint)
        .query(&[("q", text), ("langpair", &format!("{source}|{target}"))])
        .send()
        .await
        .map_err(|_| ())?;
    if !response.status().is_success() {
        return Err(());
    }
    let data: Value = response.json().await.map_err(|_| ())?;
    if data.get("responseStatus").and_then(|v| v.as_u64()) != Some(200)
        && data.get("responseStatus").and_then(|v| v.as_str()) != Some("200")
    {
        return Err(());
    }
    let translated = sanitize(
        data.pointer("/responseData/translatedText")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    if !usable(&translated) {
        return Ok(json!({"status":"missing","translations":[]}));
    }
    Ok(json!({"status":"ok","translations":[translated]}))
}

/// Decode HTML entities, drop tags, and collapse whitespace.
///
/// Entities are decoded *before* tags are stripped and never after, so
/// encoded markup cannot turn back into a tag.
fn sanitize(value: &str) -> String {
    let out = strip_all_tags(&decode_entities(value))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    ensures!(is_sanitized(&out), "{value:?} -> {out:?}");
    out
}

// The text parsers below scan bytes, not chars. Every delimiter they look
// for is ASCII and UTF-8 continuation bytes are never ASCII, so each cut
// lands on a char boundary and the output is valid UTF-8. Plain index loops
// (no `str::find`) also keep the Kani proofs in `mod proofs` tractable.

/// Index of the first `target` byte at or after `from`.
fn position(bytes: &[u8], from: usize, target: u8) -> Option<usize> {
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether the byte after a `<` starts a tag: a letter, `/`, or `!`.
fn opens_tag(next: Option<&u8>) -> bool {
    matches!(next, Some(c) if c.is_ascii_alphabetic() || *c == b'/' || *c == b'!')
}

/// Whether the `<` at `i` begins markup that [`strip_tags`] removes.
fn tag_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes[i] == b'<' && opens_tag(bytes.get(i + 1)) {
        position(bytes, i + 1, b'>')
    } else {
        None
    }
}

/// No `<tag…>`, `</tag>`, or `<!…>` markup remains: `s` is a fixpoint of
/// [`strip_tags`]. Bare `<` (as in "x < y") is allowed.
pub(crate) fn is_sanitized(s: &str) -> bool {
    is_sanitized_bytes(s.as_bytes())
}

fn is_sanitized_bytes(bytes: &[u8]) -> bool {
    (0..bytes.len()).all(|i| tag_at(bytes, i).is_none())
}

/// Strip until nothing changes: removing `<x>` from `<<x>b>` exposes `<b>`.
/// Each pass that changes anything removes at least two bytes, so this ends.
fn strip_all_tags(s: &str) -> String {
    let mut current = strip_tags(s);
    loop {
        let next = strip_tags(&current);
        if next.len() == current.len() {
            ensures!(is_sanitized(&next));
            return next;
        }
        current = next;
    }
}

/// Remove `<tag …>`, `</tag>`, and `<!…>` markup, keeping a bare `<` such as
/// in "x < y" or an unclosed `<` as text.
fn strip_tags(s: &str) -> String {
    let out = strip_tag_bytes(s.as_bytes());
    String::from_utf8(out).expect("only whole ASCII-delimited runs are removed")
}

/// One stripping pass over bytes: the core [`strip_tags`] wraps.
fn strip_tag_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match tag_at(bytes, i) {
            Some(end) => i = end + 1,
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    ensures!(out.len() <= bytes.len());
    out
}

fn decode_entities(value: &str) -> String {
    let mut text = value.to_string();
    for _ in 0..2 {
        let next = replace_entities(&text);
        if next == text {
            break;
        }
        text = next;
    }
    text
}

/// The text an entity body (between `&` and `;`) stands for, if known.
fn entity(body: &str) -> Option<char> {
    match body {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        b if b.starts_with("#x") || b.starts_with("#X") => u32::from_str_radix(&b[2..], 16)
            .ok()
            .and_then(char::from_u32),
        b if b.starts_with('#') => b[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

/// Replace each `&body;` with its character; unknown entities and a trailing
/// `&` without `;` stay as written.
fn replace_entities(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while let Some(start) = position(bytes, i, b'&') {
        let Some(end) = position(bytes, start, b';') else {
            break;
        };
        if let Some(c) = entity(&text[start + 1..end]) {
            out.push_str(&text[copied..start]);
            out.push(c);
            copied = end + 1;
        }
        i = end + 1;
    }
    out.push_str(&text[copied..]);
    ensures!(out.len() <= text.len());
    out
}

/// False for empty results and MyMemory's in-band warning messages.
fn usable(value: &str) -> bool {
    let upper = value.trim().to_ascii_uppercase();
    !upper.is_empty()
        && ![
            "MYMEMORY WARNING",
            "QUERY LENGTH LIMIT",
            "INVALID LANGUAGE PAIR",
        ]
        .iter()
        .any(|warning| upper.contains(warning))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// A router whose upstreams refuse connections, so no test reaches the network.
    fn offline_router() -> Router {
        router(
            Client::new(),
            LookupEndpoints {
                dictionary: "http://127.0.0.1:9/".into(),
                translate: "http://127.0.0.1:9/get".into(),
            },
        )
    }

    async fn get(uri: &str) -> (StatusCode, String, Value) {
        let response = offline_router()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let cache = response.headers()[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, cache, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn successful_lookups_are_cacheable() {
        let (status, cache, body) = get("/translate?q=hello&from=en&lang=en").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cache, CACHE_SUCCESS);
        assert_eq!(body["result"]["status"], "ok");
    }

    #[tokio::test]
    async fn failed_lookups_are_never_cached() {
        let (_, cache, body) = get("/define?q=hello").await;
        assert_eq!(
            (cache.as_str(), body["status"].as_str()),
            (CACHE_ERROR, Some("error"))
        );
        let (_, cache, body) = get("/translate?q=hello&from=en&lang=fr").await;
        assert_eq!(cache, CACHE_ERROR);
        assert_eq!(body["result"]["status"], "error");
        let (status, cache, _) = get("/define?q=").await;
        assert_eq!(
            (status, cache.as_str()),
            (StatusCode::BAD_REQUEST, CACHE_ERROR)
        );
    }

    #[test]
    fn production_endpoints_are_https() {
        let e = LookupEndpoints::default();
        assert!(e.dictionary.starts_with("https://api.dictionaryapi.dev/"));
        assert!(e
            .translate
            .starts_with("https://api.mymemory.translated.net/"));
        assert!(e.dictionary.starts_with(AUDIO_ORIGIN));
    }

    #[test]
    fn languages_are_unique_and_well_formed() {
        for (i, l) in LANGUAGES.iter().enumerate() {
            assert!(!l.code.is_empty() && !l.name.is_empty());
            assert!(l
                .code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-'));
            assert!(
                LANGUAGES[..i]
                    .iter()
                    .all(|o| !o.code.eq_ignore_ascii_case(l.code)),
                "duplicate {}",
                l.code
            );
        }
    }

    #[test]
    fn language_lookup_is_case_insensitive() {
        assert_eq!(language("DA").map(|l| l.code), Some("da"));
        assert_eq!(language("HE").map(|l| l.rtl), Some(true));
        assert!(language("nope").is_none());
    }

    #[test]
    fn sanitize_strips_tags_and_entities() {
        assert_eq!(sanitize("foo &amp; <b>bar</b>"), "foo & bar");
        assert_eq!(sanitize("&lt;i&gt;caf&#233;&lt;/i&gt;  &#x21;"), "café !");
    }

    #[test]
    fn sanitize_decodes_nested_entities_and_preserves_plain_text() {
        assert_eq!(sanitize("&amp;lt;word&amp;gt;"), "");
        assert_eq!(sanitize("plain text"), "plain text");
        assert_eq!(sanitize("one<br>two"), "onetwo");
    }

    #[test]
    fn sanitize_keeps_comparison_signs() {
        assert_eq!(sanitize("x < y and z"), "x < y and z");
        assert_eq!(sanitize("x &lt; 3 &gt; 1"), "x < 3 > 1");
        assert_eq!(sanitize("a <b"), "a <b");
        assert_eq!(sanitize("1 <2> 3"), "1 <2> 3");
    }

    #[test]
    fn sanitize_keeps_malformed_entities() {
        assert_eq!(
            sanitize("a &unknown; b &unfinished"),
            "a &unknown; b &unfinished"
        );
    }

    #[test]
    fn usable_rejects_provider_warnings() {
        assert!(usable("hej"));
        assert!(!usable("  "));
        assert!(!usable(
            "MYMEMORY WARNING: YOU USED ALL AVAILABLE FREE TRANSLATIONS"
        ));
    }

    #[test]
    fn input_limits_reject_empty_and_oversized_values() {
        assert!(!valid_input("", MAX_WORD_LENGTH));
        assert!(valid_input("word", MAX_WORD_LENGTH));
        assert!(!valid_input(
            &"a".repeat(MAX_WORD_LENGTH + 1),
            MAX_WORD_LENGTH
        ));
        assert!(valid_input(
            &"é".repeat(MAX_TRANSLATION_LENGTH),
            MAX_TRANSLATION_LENGTH
        ));
        assert!(!valid_input(
            &"é".repeat(MAX_TRANSLATION_LENGTH + 1),
            MAX_TRANSLATION_LENGTH
        ));
    }

    #[test]
    fn shape_english_keeps_two_meanings() {
        let data = json!([{
            "phonetics": [{ "text": "/wɜːd/", "audio": "" }, { "audio": "https://api.dictionaryapi.dev/media/word.mp3" }],
            "meanings": [
                { "partOfSpeech": "noun", "definitions": [
                    { "definition": "a unit", "example": "a word" },
                    { "definition": "b" }, { "definition": "c" }
                ]},
                { "partOfSpeech": "verb", "definitions": [{ "definition": "say" }] },
                { "partOfSpeech": "x", "definitions": [{ "definition": "dropped" }] }
            ]
        }]);
        let shaped = shape_english(&data);
        assert_eq!(shaped["status"], "ok");
        assert_eq!(shaped["phonetic"], "/wɜːd/");
        assert_eq!(
            shaped["audio"],
            "https://api.dictionaryapi.dev/media/word.mp3"
        );
        assert_eq!(shaped["meanings"].as_array().unwrap().len(), 2);
        assert_eq!(
            shaped["meanings"][0]["definitions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn shape_english_drops_foreign_audio() {
        let data = json!([{
            "phonetics": [
                { "audio": "javascript:alert(1)" },
                { "audio": "https://evil.example/a.mp3" },
                { "audio": "https://api.dictionaryapi.dev.evil.example/a.mp3" }
            ],
            "meanings": [{ "partOfSpeech": "noun", "definitions": [{ "definition": "x" }] }]
        }]);
        assert_eq!(shape_english(&data)["audio"], Value::Null);
    }

    #[test]
    fn shape_english_missing_on_empty() {
        assert_eq!(shape_english(&json!([])), json!({"status":"missing"}));
    }

    #[test]
    fn shape_english_missing_without_meanings() {
        assert_eq!(
            shape_english(&json!([{"phonetic": "/x/", "meanings": []}])),
            json!({"status":"missing"})
        );
    }

    #[test]
    fn input_limits_count_characters_not_bytes() {
        assert!(valid_input(&"é".repeat(MAX_WORD_LENGTH), MAX_WORD_LENGTH));
        assert!(!valid_input(
            &"é".repeat(MAX_WORD_LENGTH + 1),
            MAX_WORD_LENGTH
        ));
    }

    #[test]
    fn sanitize_decodes_every_named_and_numeric_entity() {
        assert_eq!(sanitize("&quot;a&apos;&nbsp;b&quot;"), "\"a' b\"");
        assert_eq!(sanitize("&#65;&#x42;&#X43;"), "ABC");
        // Invalid code points and digits stay as written.
        assert_eq!(
            sanitize("&#xD800; &#99999999; &#xZZ;"),
            "&#xD800; &#99999999; &#xZZ;"
        );
    }

    #[test]
    fn shape_english_skips_meanings_without_definitions() {
        let data = json!([{
            "meanings": [
                { "partOfSpeech": "noun", "definitions": [] },
                { "partOfSpeech": "verb", "definitions": [{ "definition": "act" }] }
            ]
        }]);
        let shaped = shape_english(&data);
        assert_eq!(shaped["status"], "ok");
        assert_eq!(shaped["meanings"].as_array().unwrap().len(), 1);
        assert_eq!(shaped["meanings"][0]["partOfSpeech"], "verb");
        assert_eq!(shaped["phonetic"], Value::Null);
        assert_eq!(shaped["audio"], Value::Null);
    }

    #[test]
    fn sanitize_never_reassembles_tags() {
        // Found while formalising `is_sanitized`: a second decode after
        // stripping, and a single stripping pass, both rebuilt `<b>`.
        for input in [
            "&amp;amp;lt;b&amp;amp;gt;",
            "<<x>b>",
            "<<<x>y>b>",
            "&lt;<x>b>",
        ] {
            let out = sanitize(input);
            assert!(is_sanitized(&out), "{input:?} -> {out:?}");
        }
        assert_eq!(sanitize("<<x>b>"), "");
    }

    #[test]
    fn is_sanitized_matches_strip_tags_fixpoint() {
        for (text, clean) in [
            ("plain", true),
            ("x < y", true),
            ("a <b", true),
            ("1 <2> 3", true),
            ("<b>", false),
            ("a </i> b", false),
            ("<!-- c -->", false),
        ] {
            assert_eq!(is_sanitized(text), clean, "{text:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::contract::any;

    /// Lemma behind `strip_all_tags`: for every input up to 4 bytes, a pass
    /// never grows the text, shrinks it by at least two bytes whenever it
    /// removes anything, and a pass that removes nothing returns its input
    /// unchanged — which is then already sanitized. So the loop terminates
    /// and its result is sanitized, for inputs of any length.
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(6)]
    fn strip_pass_shrinks_or_proves_sanitized() {
        let text = any::text::<4>();
        let bytes = text.as_str().as_bytes();
        let out = strip_tag_bytes(bytes);
        assert!(out.len() <= bytes.len());
        if out.len() == bytes.len() {
            assert!(out.as_slice() == bytes);
            assert!(is_sanitized_bytes(bytes));
        } else {
            assert!(out.len() + 2 <= bytes.len());
        }
    }

    /// For every entity body up to 4 bytes, decoding never panics.
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(6)]
    fn entity_is_total() {
        let text = any::text::<4>();
        let _ = entity(text.as_str());
    }

    /// For every input up to 4 bytes, entity replacement never grows the text.
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(6)]
    fn replace_entities_never_grows() {
        let text = any::text::<4>();
        let s = text.as_str();
        assert!(replace_entities(s).len() <= s.len());
    }

    /// `valid_input` is exactly "non-empty and at most `max` characters".
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(6)]
    fn valid_input_matches_spec() {
        let text = any::text::<4>();
        let s = text.as_str();
        let max: usize = kani::any_where(|&m| m <= 5);
        assert_eq!(valid_input(s, max), !s.is_empty() && s.len() <= max);
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    /// The previous `str`-based implementations, kept as oracles: the
    /// byte-level rewrite must agree with them on every input.
    mod reference {
        fn opens_tag(tail: &str) -> bool {
            tail.starts_with(|c: char| c.is_ascii_alphabetic() || c == '/' || c == '!')
        }

        pub fn strip_tags(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            let mut rest = s;
            while let Some(start) = rest.find('<') {
                out.push_str(&rest[..start]);
                let tail = &rest[start + 1..];
                match tail.find('>') {
                    Some(end) if opens_tag(tail) => rest = &tail[end + 1..],
                    _ => {
                        out.push('<');
                        rest = tail;
                    }
                }
            }
            out.push_str(rest);
            out
        }

        pub fn replace_entities(text: &str) -> String {
            let mut out = String::with_capacity(text.len());
            let mut rest = text;
            while let Some(start) = rest.find('&') {
                out.push_str(&rest[..start]);
                rest = &rest[start..];
                let Some(end) = rest.find(';') else {
                    out.push_str(rest);
                    return out;
                };
                let body = &rest[1..end];
                let repl = match body {
                    "amp" => "&".into(),
                    "lt" => "<".into(),
                    "gt" => ">".into(),
                    "quot" => "\"".into(),
                    "apos" => "'".into(),
                    "nbsp" => " ".into(),
                    b if b.starts_with("#x") || b.starts_with("#X") => {
                        u32::from_str_radix(&b[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(String::from)
                            .unwrap_or_else(|| rest[..=end].to_string())
                    }
                    b if b.starts_with('#') => b[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(String::from)
                        .unwrap_or_else(|| rest[..=end].to_string()),
                    _ => rest[..=end].to_string(),
                };
                out.push_str(&repl);
                rest = &rest[end + 1..];
            }
            out.push_str(rest);
            out
        }
    }

    /// Markup-heavy text, so tags and entities appear often.
    fn markup() -> impl Strategy<Value = String> {
        "([<>&;#/!xltamp0-9 é]|&lt;|&gt;|&amp;|&#60;|&#x3C;|<b>|</i>){0,24}"
    }

    /// Markup plus arbitrary Unicode, to compare the implementations.
    fn mixed() -> impl Strategy<Value = String> {
        prop_oneof![
            "([<>&;#/!xXltamp0-9a-f+ é€😀]|&lt;|&#x3C;|&#60;|<b>|</i>|&amp;|&#xD800;){0,24}",
            any::<String>(),
        ]
    }

    proptest! {
        #[test]
        fn byte_level_parsers_match_reference(s in mixed()) {
            prop_assert_eq!(strip_tags(&s), reference::strip_tags(&s));
            prop_assert_eq!(replace_entities(&s), reference::replace_entities(&s));
        }

        #[test]
        fn sanitize_output_never_contains_tags(s in markup()) {
            let out = sanitize(&s);
            prop_assert!(is_sanitized(&out), "{:?} -> {:?}", s, out);
        }

        #[test]
        fn sanitize_never_panics_on_any_unicode(s in any::<String>()) {
            prop_assert!(is_sanitized(&sanitize(&s)));
        }

        #[test]
        fn stripping_never_grows_and_is_idempotent(s in markup()) {
            let once = strip_all_tags(&s);
            prop_assert!(once.len() <= s.len());
            prop_assert_eq!(strip_all_tags(&once), once);
        }

        #[test]
        fn text_without_markup_only_has_whitespace_collapsed(s in "[a-zA-Z0-9 .,é]{0,40}") {
            let expected = s.split_whitespace().collect::<Vec<_>>().join(" ");
            prop_assert_eq!(sanitize(&s), expected);
        }
    }
}

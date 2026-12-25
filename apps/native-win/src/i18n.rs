use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    ZhCn,
    EnUs,
}

impl Lang {
    pub fn key(self) -> &'static str {
        match self {
            Lang::ZhCn => "zh-CN",
            Lang::EnUs => "en-US",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s {
            "en-US" | "en" => Lang::EnUs,
            _ => Lang::ZhCn,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Lang::ZhCn => Lang::EnUs,
            Lang::EnUs => Lang::ZhCn,
        }
    }
}

static ZH_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
static EN_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

fn map_for(lang: Lang) -> &'static HashMap<String, String> {
    match lang {
        Lang::ZhCn => ZH_MAP.get_or_init(|| {
            serde_json::from_str(include_str!("../locales/zh-CN.json")).expect("valid zh-CN.json")
        }),
        Lang::EnUs => EN_MAP.get_or_init(|| {
            serde_json::from_str(include_str!("../locales/en-US.json")).expect("valid en-US.json")
        }),
    }
}

/// Looks up a localized string by key from embedded JSON locale tables.
pub fn t(lang: Lang, key: &str) -> &str {
    map_for(lang).get(key).map(|s| s.as_str()).unwrap_or(key)
}

/// Formats a localized template string replacing `{0}`, `{1}`, `{2}` placeholders.
pub fn tf(lang: Lang, key: &str, args: &[&str]) -> String {
    let mut out = t(lang, key).to_string();
    for (idx, val) in args.iter().enumerate() {
        out = out.replace(&format!("{{{}}}", idx), val);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_tables_load_and_have_matching_keys() {
        let zh = map_for(Lang::ZhCn);
        let en = map_for(Lang::EnUs);
        assert!(zh.len() > 100);
        for key in zh.keys() {
            assert!(en.contains_key(key), "Missing key in en-US.json: {}", key);
        }
        for key in en.keys() {
            assert!(zh.contains_key(key), "Missing key in zh-CN.json: {}", key);
        }
        assert_eq!(tf(Lang::EnUs, "vault.count_items", &["5"]), "5 items");
        assert_eq!(tf(Lang::ZhCn, "vault.count_items", &["5"]), "5 项");
    }
}

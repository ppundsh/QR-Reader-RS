//! Two UI languages: Traditional Chinese for Chinese Windows, English otherwise.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Lang {
    #[default]
    En,
    Zh,
}

impl Lang {
    /// Pick the string for this language.
    pub fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::Zh => zh,
            Lang::En => en,
        }
    }

    /// From a Windows LANGID: any Chinese locale → `Zh`, everything else → `En`.
    pub fn from_langid(id: u16) -> Lang {
        if id & 0x3FF == 0x04 {
            Lang::Zh
        } else {
            Lang::En
        }
    }
}

/// `tr!(lang, zh_expr, en_expr)` – evaluate only the branch for `lang`.
#[macro_export]
macro_rules! tr {
    ($lang:expr, $zh:expr, $en:expr $(,)?) => {
        match $lang {
            $crate::i18n::Lang::Zh => $zh,
            $crate::i18n::Lang::En => $en,
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn langid() {
        assert_eq!(Lang::from_langid(0x0404), Lang::Zh); // zh-TW
        assert_eq!(Lang::from_langid(0x0804), Lang::Zh); // zh-CN
        assert_eq!(Lang::from_langid(0x0409), Lang::En); // en-US
        assert_eq!(Lang::from_langid(0x0411), Lang::En); // ja-JP
    }
}

//! Regex URI template rewriting used by redirect and proxy-rewrite plugins.

use std::borrow::Cow;

use regex::Regex;

/// Applies regex-based URI rewriting using precompiled patterns.
///
/// Patterns are applied in order until first match. This enables implementing
/// complex routing rules, redirects, and URL transformations efficiently.
///
/// # Arguments
/// - `uri`: The input URI to be rewritten.
/// - `regex_patterns`: Precompiled regex patterns with replacement templates.
///
/// # Returns
/// The rewritten URI if a pattern matches, otherwise the original URI.
///
/// # Performance Notes
/// Regex patterns are precompiled during plugin initialization to avoid
/// per-request compilation overhead in high-traffic scenarios.
pub fn apply_regex_uri_template<'a>(
    uri: &'a str,
    regex_patterns: &[(Regex, String)],
) -> Cow<'a, str> {
    for (re, redirect_template) in regex_patterns {
        if let Some(captures) = re.captures(uri) {
            // Substitute `$n` placeholders by scanning the template bytes
            // directly: the placeholder grammar (`$` + digits) is trivial,
            // and this avoids running a second regex (plus a `String` per
            // capture) over the template on every matched request. `$10`
            // still parses as group 10 because the full digit run is read.
            let bytes = redirect_template.as_bytes();
            let mut out = String::with_capacity(redirect_template.len());
            let mut lit_start = 0usize;
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] != b'$' {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j == i + 1 {
                    // Lone `$`: literal, keep scanning after it.
                    i += 1;
                    continue;
                }
                out.push_str(&redirect_template[lit_start..i]);
                let placeholder = &redirect_template[i..j];
                let idx: usize = redirect_template[i + 1..j].parse().unwrap_or(0);
                if idx == 0 {
                    // Preserve "$0" verbatim (historical behavior).
                    out.push_str(placeholder);
                } else if let Some(m) = captures.get(idx) {
                    out.push_str(m.as_str());
                }
                i = j;
                lit_start = j;
            }
            out.push_str(&redirect_template[lit_start..]);
            return Cow::Owned(out);
        }
    }

    Cow::Borrowed(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redirect_with_valid_match() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "/iresty/a/b/c";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/a-b-c");
    }

    #[test]
    fn test_second_match_in_multi_patterns() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "/theothers/x/y";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/theothers/x-y");
    }

    #[test]
    fn test_no_match_should_return_original_uri() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "/api/test";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/api/test");
    }

    #[test]
    fn test_empty_uri() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "");
    }

    #[test]
    fn test_uri_with_multiple_parts() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "/iresty/a/b/c/d/e/f";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/a/b/c/d-e-f");
    }

    #[test]
    fn test_uri_with_special_characters() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "/$1-$2-$3".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "/theothers/$1-$2".to_string(),
            ),
        ];
        let uri = "/iresty/a/!/@";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/a-!-@");
    }

    #[test]
    fn test_empty_template_should_return_empty_string() {
        let regex_patterns = [
            (
                Regex::new(r"^/iresty/(.*)/(.*)/(.*)").unwrap(),
                "".to_string(),
            ),
            (
                Regex::new(r"^/theothers/(.*)/(.*)").unwrap(),
                "".to_string(),
            ),
        ];
        let uri = "/iresty/a/b/c";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "");
    }

    #[test]
    fn test_template_with_double_digit_group() {
        let regex_patterns = [(
            Regex::new(r"^/a/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)/(\d+)$")
                .unwrap(),
            "/$10-$1".to_string(),
        )];
        let uri = "/a/9/2/3/4/5/6/7/8/9/123";

        let result = apply_regex_uri_template(uri, &regex_patterns);

        assert_eq!(result, "/123-9");
    }
}

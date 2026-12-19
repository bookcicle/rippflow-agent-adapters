use crate::types::CompatibilityState;
use semver::{Version, VersionReq};

/// Strips ANSI CSI/OSC escape sequences and Braille spinner characters (`U+2800..=U+28FF`)
/// so unexpected terminal styling never corrupts structured output parsing or diagnostics.
pub fn strip_ansi_and_spinners(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ('\u{2800}'..='\u{28ff}').contains(&ch) || ch == '\r' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Redacts common credential / bearer / API key tokens from adapter diagnostics while preserving
/// line breaks (critical for NDJSON streams and structured stdout).
pub fn scrub_secrets(input: &str) -> String {
    let mut lines_out = Vec::new();
    for line in input.split('\n') {
        lines_out.push(scrub_secrets_line(line));
    }
    lines_out.join("\n")
}

fn scrub_secrets_line(line: &str) -> String {
    if line.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(line.len());
    let mut tokens = line.split(' ').peekable();
    let mut first = true;
    while let Some(tok) = tokens.next() {
        if !first {
            out.push(' ');
        }
        first = false;
        let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'));
        if trimmed.eq_ignore_ascii_case("bearer") {
            out.push_str("Bearer [REDACTED]");
            let _ = tokens.next();
            continue;
        }
        if looks_like_secret_token(trimmed) {
            out.push_str("[REDACTED]");
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            let k_lower = k.to_ascii_lowercase();
            if k_lower.contains("token")
                || k_lower.contains("secret")
                || k_lower.contains("password")
                || k_lower.contains("api_key")
                || k_lower.contains("apikey")
                || looks_like_secret_token(v.trim_matches(|c| c == '"' || c == '\''))
            {
                out.push_str(k);
                out.push_str("=[REDACTED]");
                continue;
            }
        }
        out.push_str(tok);
    }
    out
}

fn looks_like_secret_token(tok: &str) -> bool {
    let prefixes = [
        "sk-",
        "sk_live_",
        "sk_test_",
        "AIza",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "ASIA",
        "ya29.",
    ];
    prefixes
        .iter()
        .any(|p| tok.starts_with(p) && tok.len() >= p.len() + 6)
}

/// Extracts the first SemVer-compatible version token (`MAJOR.MINOR.PATCH[-pre]`) from CLI output.
pub fn extract_semver_token(raw: &str) -> Option<String> {
    let clean = strip_ansi_and_spinners(raw);
    for token in clean.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';')) {
        let candidate = token.trim().trim_start_matches('v').trim_start_matches('V');
        if candidate.is_empty() {
            continue;
        }
        if Version::parse(candidate).is_ok() {
            return Some(candidate.to_string());
        }
        // Handle 2-part versions like "1.6" by normalizing to "1.6.0".
        let parts: Vec<&str> = candidate.split('.').collect();
        if parts.len() == 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            let normalized = format!("{}.{}.0", parts[0], parts[1]);
            if Version::parse(&normalized).is_ok() {
                return Some(normalized);
            }
        }
    }
    None
}

/// Evaluates upstream version compatibility against a SemVer requirement and tested versions list.
pub fn evaluate_version_compatibility(
    detected: Option<&str>,
    supported_range: &str,
    tested_versions: &[&str],
) -> (CompatibilityState, Vec<String>) {
    let Some(raw) = detected.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            CompatibilityState::Unavailable,
            vec!["Upstream CLI version could not be detected.".to_string()],
        );
    };
    let Some(norm_str) = extract_semver_token(raw) else {
        return (
            CompatibilityState::CompatibleUnverified,
            vec![format!(
                "Upstream reported non-semver version '{raw}'; running with probe-based verification."
            )],
        );
    };
    let Ok(ver) = Version::parse(&norm_str) else {
        return (
            CompatibilityState::CompatibleUnverified,
            vec![format!("Unable to parse version '{norm_str}'")],
        );
    };

    let exact_tested = tested_versions.iter().any(|t| {
        Version::parse(t.trim_start_matches('v'))
            .map(|tv| tv.major == ver.major && tv.minor == ver.minor && tv.patch == ver.patch)
            .unwrap_or(false)
    });

    match VersionReq::parse(supported_range) {
        Ok(req) => {
            if !req.matches(&ver) {
                (
                    CompatibilityState::Incompatible,
                    vec![format!(
                        "Detected upstream version {ver} is outside supported range '{supported_range}'."
                    )],
                )
            } else if exact_tested {
                (
                    CompatibilityState::Verified,
                    vec![format!(
                        "Upstream version {ver} is in the verified tested matrix."
                    )],
                )
            } else {
                (
                    CompatibilityState::CompatibleUnverified,
                    vec![format!(
                        "Upstream version {ver} matches supported range '{supported_range}' but is not in the tested set {tested_versions:?}."
                    )],
                )
            }
        }
        Err(_) => (
            CompatibilityState::CompatibleUnverified,
            vec![format!("Detected upstream version {ver}.")],
        ),
    }
}

/// Parses a top-level `key = "value"` string from a TOML file while ignoring comments and
/// keys nested inside `[table]` sections.
pub fn parse_top_level_toml_string(raw: &str, target_key: &str) -> Option<String> {
    let mut in_table = false;
    for line in raw.lines() {
        let no_comment = strip_toml_comment(line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_table = true;
            continue;
        }
        if in_table {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(target_key) {
            if !rest.starts_with(|c: char| c.is_whitespace() || c == '=') {
                continue;
            }
            if let Some(rhs) = rest.trim().strip_prefix('=') {
                let val = rhs.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Validates a vendor session identifier to prevent flag injection or traversal.
pub fn is_safe_session_id(sid: &str) -> bool {
    let trimmed = sid.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 160
        && !trimmed.starts_with('-')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Truncates text safely on UTF-8 char boundaries for bounded summaries/diagnostics.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

/// Filters out placeholder model names like `"auto"` or `"default"` so adapters never pass them
/// as literal `--model` CLI flags.
pub fn normalize_explicit_model(model: Option<&str>) -> Option<String> {
    model
        .map(str::trim)
        .filter(|m| {
            !m.is_empty() && !m.eq_ignore_ascii_case("auto") && !m.eq_ignore_ascii_case("default")
        })
        .map(ToString::to_string)
}

/// Returns true when `stdout`/`stderr` contains a host output-truncation sentinel marker
/// (such as `[truncated 4096 bytes]`), providing defense-in-depth alongside explicit WIT
/// `stdout_truncated` / `stderr_truncated` booleans.
pub fn has_truncation_marker(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        t.starts_with("[truncated ") && t.ends_with(" bytes]")
    })
}

/// Compares a requested model against an upstream-confirmed model using conservative case-insensitive
/// exact matching (after trimming whitespace).
pub fn models_match(requested: &str, confirmed: &str) -> bool {
    requested.trim().eq_ignore_ascii_case(confirmed.trim())
}

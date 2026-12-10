//! Shared strict normalization for inspected MySQL CHECK clauses.

pub(crate) fn normalize_check(value: &str) -> Option<String> {
    // MySQL 8 CHECK_CLAUSE may escape every outer quote as `\'`. Accept that
    // representation only when it is uniform: mixed raw/escaped quotes or
    // any other backslash sequence could change a literal boundary. Expected
    // clauses contain no literal backslashes or embedded single quotes.
    let decoded;
    let value = if value.contains('\\') {
        let mut chars = value.chars();
        let mut result = String::with_capacity(value.len());
        while let Some(character) = chars.next() {
            match character {
                '\\' => match chars.next() {
                    Some('\'') => result.push('\''),
                    _ => return None,
                },
                '\'' => return None,
                other => result.push(other),
            }
        }
        decoded = result;
        decoded.as_str()
    } else {
        value
    };
    let mut chars = value.chars().peekable();
    let mut result = String::new();
    let mut outside = String::new();
    let mut quoted = false;
    let mut identifier = false;
    while let Some(character) = chars.next() {
        if quoted {
            result.push(character);
            if character == '\'' {
                if chars.peek() == Some(&'\'') {
                    result.push(chars.next()?);
                } else {
                    quoted = false;
                }
            }
        } else if identifier {
            if character == '`' {
                // No checked schema uses identifiers containing backticks.
                if chars.peek() == Some(&'`') {
                    return None;
                }
                identifier = false;
            } else {
                outside.push(character.to_ascii_lowercase());
            }
        } else if character == '`' {
            identifier = true;
        } else if character == '\'' {
            remove_charset_introducer(&mut outside);
            append_outside(&mut result, &outside);
            outside.clear();
            result.push(character);
            quoted = true;
        } else if !character.is_ascii_whitespace() {
            outside.push(character.to_ascii_lowercase());
        }
    }
    if quoted || identifier {
        return None;
    }
    append_outside(&mut result, &outside);
    Some(result)
}

fn remove_charset_introducer(outside: &mut String) {
    for introducer in ["_utf8mb4", "_latin1", "_ascii"] {
        if let Some(prefix) = outside.strip_suffix(introducer) {
            if prefix
                .chars()
                .last()
                .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_')
            {
                let prefix_len = prefix.len();
                outside.truncate(prefix_len);
                break;
            }
        }
    }
}

fn append_outside(result: &mut String, outside: &str) {
    let mut offset = 0;
    while offset < outside.len() {
        let remaining = &outside[offset..];
        let boundary = result
            .chars()
            .last()
            .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_');
        if boundary && remaining.starts_with("octet_length(") {
            result.push_str("length(");
            offset += "octet_length(".len();
        } else {
            let character = remaining.chars().next().expect("offset is in bounds");
            result.push(character);
            offset += character.len_utf8();
        }
    }
}

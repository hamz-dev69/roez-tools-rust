//! Minimal JSON reader for a single flat object (string/number/bool/null
//! values only, no nesting) - exactly what ip-api.com's response is. Not a
//! general-purpose JSON library; no crate is available offline for this.

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum Value {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> bool {
        matches!(self, Value::Bool(true))
    }
}

pub fn parse_flat_object(input: &str) -> Option<HashMap<String, Value>> {
    let mut map = HashMap::new();
    let chars: Vec<char> = input.trim().chars().collect();
    let mut i = 0usize;
    let n = chars.len();

    fn skip_ws(chars: &[char], i: &mut usize) {
        while *i < chars.len() && chars[*i].is_whitespace() {
            *i += 1;
        }
    }

    fn parse_string(chars: &[char], i: &mut usize) -> Option<String> {
        if chars.get(*i) != Some(&'"') {
            return None;
        }
        *i += 1;
        let mut s = String::new();
        while let Some(&c) = chars.get(*i) {
            if c == '"' {
                *i += 1;
                return Some(s);
            }
            if c == '\\' {
                *i += 1;
                match chars.get(*i) {
                    Some('"') => s.push('"'),
                    Some('\\') => s.push('\\'),
                    Some('/') => s.push('/'),
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some('r') => s.push('\r'),
                    Some('u') => {
                        let hex: String = chars[*i + 1..*i + 5].iter().collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                s.push(ch);
                            }
                        }
                        *i += 4;
                    }
                    Some(&other) => s.push(other),
                    None => break,
                }
                *i += 1;
            } else {
                s.push(c);
                *i += 1;
            }
        }
        None
    }

    skip_ws(&chars, &mut i);
    if chars.get(i) != Some(&'{') {
        return None;
    }
    i += 1;
    skip_ws(&chars, &mut i);
    if chars.get(i) == Some(&'}') {
        return Some(map);
    }
    loop {
        skip_ws(&chars, &mut i);
        let key = parse_string(&chars, &mut i)?;
        skip_ws(&chars, &mut i);
        if chars.get(i) != Some(&':') {
            return None;
        }
        i += 1;
        skip_ws(&chars, &mut i);
        let value = match chars.get(i) {
            Some('"') => Value::Str(parse_string(&chars, &mut i)?),
            Some('t') => {
                i += 4; // "true"
                Value::Bool(true)
            }
            Some('f') => {
                i += 5; // "false"
                Value::Bool(false)
            }
            Some('n') => {
                i += 4; // "null"
                Value::Null
            }
            Some(c) if c.is_ascii_digit() || *c == '-' => {
                let start = i;
                while i < n && (chars[i].is_ascii_digit() || matches!(chars[i], '-' | '+' | '.' | 'e' | 'E')) {
                    i += 1;
                }
                let s: String = chars[start..i].iter().collect();
                Value::Num(s.parse().ok()?)
            }
            _ => return None,
        };
        map.insert(key, value);
        skip_ws(&chars, &mut i);
        match chars.get(i) {
            Some(',') => {
                i += 1;
                continue;
            }
            Some('}') => return Some(map),
            _ => return None,
        }
    }
}

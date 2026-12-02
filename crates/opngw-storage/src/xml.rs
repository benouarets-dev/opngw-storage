//! A small, strict XML reader for S3 request bodies (multipart completion, batch delete). It keeps
//! element names without prefixes, text and children, ignores attributes and the XML declaration,
//! and rejects document types, comments, CDATA and processing instructions.

use std::fmt::Write as _;

/// Deepest nesting.
const MAX_DEPTH: usize = 16;
/// Most elements (completing 10 000 parts needs about 30 000).
const MAX_NODES: usize = 50_000;

/// An element.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Element {
    /// Local name (prefix removed).
    pub name: String,
    /// Child elements.
    pub children: Vec<Element>,
    /// Text directly inside the element.
    pub text: String,
}

impl Element {
    /// Child elements with this name.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// The first child element with this name.
    #[must_use]
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Trimmed text of the first child element with this name.
    #[must_use]
    pub fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.trim())
    }
}

/// Why a body is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed XML")]
pub struct XmlError;

/// Parses a document.
///
/// # Errors
///
/// Returns [`XmlError`] for anything outside the accepted subset.
pub fn parse(input: &[u8]) -> Result<Element, XmlError> {
    let text = std::str::from_utf8(input).map_err(|_| XmlError)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = Parser {
        s: text.as_bytes(),
        text,
        pos: 0,
        nodes: 0,
    };
    parser.space();
    if parser.rest().starts_with(b"<?xml") {
        let end = parser.find(b"?>").ok_or(XmlError)?;
        parser.pos = end + 2;
        parser.space();
    }
    let root = parser.element(0)?;
    parser.space();
    if parser.pos == parser.s.len() {
        Ok(root)
    } else {
        Err(XmlError)
    }
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    pos: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn rest(&self) -> &[u8] {
        &self.s[self.pos..]
    }

    fn find(&self, needle: &[u8]) -> Option<usize> {
        self.rest()
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| self.pos + i)
    }

    fn space(&mut self) {
        while self
            .s
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), XmlError> {
        if self.s.get(self.pos) == Some(&byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(XmlError)
        }
    }

    fn name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        while self.s.get(self.pos).is_some_and(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') || *b >= 0x80
        }) {
            self.pos += 1;
        }
        let name = self.text.get(start..self.pos).ok_or(XmlError)?;
        if name.is_empty() {
            return Err(XmlError);
        }
        Ok(name.rsplit(':').next().unwrap_or(name).to_owned())
    }

    fn element(&mut self, depth: usize) -> Result<Element, XmlError> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(XmlError);
        }
        self.expect(b'<')?;
        let name = self.name()?;
        // Attributes (namespace declarations) are skipped.
        loop {
            self.space();
            if self.rest().starts_with(b"/>") {
                self.pos += 2;
                return Ok(Element {
                    name,
                    ..Element::default()
                });
            }
            if self.rest().starts_with(b">") {
                self.pos += 1;
                break;
            }
            self.name()?;
            self.space();
            self.expect(b'=')?;
            self.space();
            let quote = *self.s.get(self.pos).ok_or(XmlError)?;
            if quote != b'"' && quote != b'\'' {
                return Err(XmlError);
            }
            self.pos += 1;
            let end = self
                .rest()
                .iter()
                .position(|b| *b == quote)
                .ok_or(XmlError)?;
            self.pos += end + 1;
        }
        let mut element = Element {
            name,
            ..Element::default()
        };
        loop {
            let rest = self.rest();
            if rest.starts_with(b"</") {
                self.pos += 2;
                let close = self.name()?;
                self.space();
                self.expect(b'>')?;
                if close != element.name {
                    return Err(XmlError);
                }
                return Ok(element);
            }
            if rest.starts_with(b"<!") || rest.starts_with(b"<?") {
                return Err(XmlError);
            }
            if rest.starts_with(b"<") {
                element.children.push(self.element(depth + 1)?);
                continue;
            }
            let end = rest.iter().position(|b| *b == b'<').ok_or(XmlError)?;
            let raw = self.text.get(self.pos..self.pos + end).ok_or(XmlError)?;
            decode(raw, &mut element.text)?;
            self.pos += end;
        }
    }
}

/// Appends text with entity and character references resolved.
fn decode(raw: &str, out: &mut String) -> Result<(), XmlError> {
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let end = rest[i..].find(';').ok_or(XmlError)? + i;
        let entity = &rest[i + 1..end];
        let c = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse()
                } else {
                    return Err(XmlError);
                };
                code.ok().and_then(char::from_u32).ok_or(XmlError)?
            }
        };
        out.push(c);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(())
}

/// Escapes text for an XML response.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Characters XML 1.0 cannot carry are written as references (S3 does the same).
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {
                let _ = write!(out, "&#x{:x};", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_completion_body() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Part><ETag>&quot;a54357aff0632cce46d942af68356b38&quot;</ETag><PartNumber>1</PartNumber></Part>
  <Part><ETag>"0c78aef83f66abc1fa1e8477f296d394"</ETag><PartNumber>2</PartNumber></Part>
</CompleteMultipartUpload>"#;
        let root = parse(body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(root.name, "CompleteMultipartUpload");
        let parts: Vec<_> = root.all("Part").collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(
            parts[0].text_of("ETag"),
            Some("\"a54357aff0632cce46d942af68356b38\"")
        );
        assert_eq!(parts[1].text_of("PartNumber"), Some("2"));
    }

    #[test]
    fn rejects_what_is_not_needed() {
        for body in [
            &b"<!DOCTYPE x [<!ENTITY a \"b\">]><x>&a;</x>"[..],
            b"<x><!-- c --></x>",
            b"<x><![CDATA[a]]></x>",
            b"<x></y>",
            b"<x>a</x><y/>",
            b"<x>&unknown;</x>",
        ] {
            assert!(parse(body).is_err(), "{}", String::from_utf8_lossy(body));
        }
        let deep = "<a>".repeat(40) + &"</a>".repeat(40);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn escapes_text() {
        assert_eq!(
            escape("a<b>&\"c'\u{1}"),
            "a&lt;b&gt;&amp;&quot;c&apos;&#x1;"
        );
        let root = parse(b"<Key>a&#x1;b&#65;</Key>").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(root.text, "a\u{1}bA");
    }
}

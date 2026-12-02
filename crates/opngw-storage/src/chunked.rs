//! The `aws-chunked` body encoding: `<hex size>[;chunk-signature=<sig>]\r\n<data>\r\n` per chunk,
//! a last chunk of size 0, then optional trailing headers (checksums, and with signed payloads the
//! trailer signature) and an empty line. Signed chunks are checked as they arrive.

use ring::digest;

use crate::sigv4::Signer;

/// Longest chunk header or trailer line.
const MAX_LINE: usize = 4096;
/// Most trailer lines.
const MAX_TRAILERS: usize = 8;

/// Why a chunked body is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// The framing is broken.
    #[error("malformed chunked body")]
    Malformed,
    /// A chunk or trailer signature does not match.
    #[error("chunk signature does not match")]
    Signature,
    /// The body ended early.
    #[error("the body ended before its last chunk")]
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Data,
    DataEnd,
    Trailer,
    Done,
}

/// Decodes an `aws-chunked` body fed in arbitrary pieces.
pub struct Decoder {
    signer: Option<Signer>,
    previous: String,
    trailer: bool,
    state: State,
    line: Vec<u8>,
    remaining: u64,
    signature: String,
    hash: Option<digest::Context>,
    trailers: Vec<(String, String)>,
    trailer_signature: Option<String>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// A decoder. With `signer`, every chunk must carry a signature chained from `seed`; with
    /// `trailer`, trailing headers follow the last chunk.
    #[must_use]
    pub fn new(signer: Option<Signer>, seed: &str, trailer: bool) -> Self {
        Self {
            signer,
            previous: seed.to_owned(),
            trailer,
            state: State::Header,
            line: Vec::new(),
            remaining: 0,
            signature: String::new(),
            hash: None,
            trailers: Vec::new(),
            trailer_signature: None,
        }
    }

    /// Decodes `input`, appending chunk data to `out`.
    ///
    /// # Errors
    ///
    /// Returns a [`ChunkError`] when the framing or a signature is wrong.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), ChunkError> {
        while !input.is_empty() {
            match self.state {
                State::Header | State::DataEnd | State::Trailer => {
                    let Some(line) = self.take_line(&mut input)? else {
                        return Ok(());
                    };
                    self.line_done(&line)?;
                }
                State::Data => {
                    let n = usize::try_from(self.remaining)
                        .unwrap_or(usize::MAX)
                        .min(input.len());
                    let (data, rest) = input.split_at(n);
                    out.extend_from_slice(data);
                    if let Some(hash) = &mut self.hash {
                        hash.update(data);
                    }
                    self.remaining -= n as u64;
                    input = rest;
                    if self.remaining == 0 {
                        let hash = self.hash.take().map(digest::Context::finish);
                        self.check_chunk(hash.as_ref().map_or(&[][..], AsRef::as_ref))?;
                        self.state = State::DataEnd;
                    }
                }
                State::Done => return Err(ChunkError::Malformed),
            }
        }
        Ok(())
    }

    /// Ends the body; returns the trailing headers (lowercase names).
    ///
    /// # Errors
    ///
    /// Returns [`ChunkError::Incomplete`] when the last chunk has not arrived.
    pub fn finish(self) -> Result<Vec<(String, String)>, ChunkError> {
        if self.state == State::Done {
            Ok(self.trailers)
        } else {
            Err(ChunkError::Incomplete)
        }
    }

    /// Collects one CRLF-terminated line; `None` while it is incomplete.
    fn take_line(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, ChunkError> {
        let Some(i) = input.iter().position(|b| *b == b'\n') else {
            self.line.extend_from_slice(input);
            *input = &[];
            if self.line.len() > MAX_LINE {
                return Err(ChunkError::Malformed);
            }
            return Ok(None);
        };
        self.line.extend_from_slice(&input[..i]);
        *input = &input[i + 1..];
        if self.line.len() > MAX_LINE || self.line.pop() != Some(b'\r') {
            return Err(ChunkError::Malformed);
        }
        Ok(Some(std::mem::take(&mut self.line)))
    }

    fn line_done(&mut self, line: &[u8]) -> Result<(), ChunkError> {
        let line = std::str::from_utf8(line).map_err(|_| ChunkError::Malformed)?;
        match self.state {
            State::DataEnd => {
                if !line.is_empty() {
                    return Err(ChunkError::Malformed);
                }
                self.state = State::Header;
            }
            State::Header => {
                let (size, extension) = line.split_once(';').unwrap_or((line, ""));
                let size =
                    u64::from_str_radix(size.trim(), 16).map_err(|_| ChunkError::Malformed)?;
                if self.signer.is_some() {
                    let signature = extension
                        .trim()
                        .strip_prefix("chunk-signature=")
                        .ok_or(ChunkError::Malformed)?;
                    signature.clone_into(&mut self.signature);
                }
                if size == 0 {
                    self.check_chunk(digest::digest(&digest::SHA256, b"").as_ref())?;
                    self.state = State::Trailer;
                } else {
                    self.remaining = size;
                    self.hash = self
                        .signer
                        .as_ref()
                        .map(|_| digest::Context::new(&digest::SHA256));
                    self.state = State::Data;
                }
            }
            State::Trailer if line.is_empty() => self.trailer_done()?,
            State::Trailer => {
                if !self.trailer || self.trailers.len() >= MAX_TRAILERS {
                    return Err(ChunkError::Malformed);
                }
                let (name, value) = line.split_once(':').ok_or(ChunkError::Malformed)?;
                let name = name.trim().to_ascii_lowercase();
                let value = value.trim().to_owned();
                if name == "x-amz-trailer-signature" {
                    self.trailer_signature = Some(value);
                } else {
                    self.trailers.push((name, value));
                }
            }
            State::Data | State::Done => return Err(ChunkError::Malformed),
        }
        Ok(())
    }

    fn check_chunk(&mut self, sha256: &[u8]) -> Result<(), ChunkError> {
        if let Some(signer) = &self.signer {
            if !signer.check_chunk(&self.previous, sha256, &self.signature) {
                return Err(ChunkError::Signature);
            }
            self.previous = std::mem::take(&mut self.signature);
        }
        Ok(())
    }

    fn trailer_done(&mut self) -> Result<(), ChunkError> {
        if let Some(signer) = self.signer.as_ref().filter(|_| self.trailer) {
            let text = self
                .trailers
                .iter()
                .fold(String::new(), |mut s, (name, value)| {
                    s.push_str(name);
                    s.push(':');
                    s.push_str(value);
                    s.push('\n');
                    s
                });
            let signature = self
                .trailer_signature
                .as_deref()
                .ok_or(ChunkError::Signature)?;
            if !signer.check_trailer(&self.previous, text.as_bytes(), signature) {
                return Err(ChunkError::Signature);
            }
        }
        self.state = State::Done;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const SEED: &str = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";

    fn signer() -> Signer {
        Signer::new(SECRET, "20130524T000000Z", "us-east-1")
    }

    /// The body of the S3 documentation's chunked upload example.
    fn example() -> Vec<u8> {
        let mut body = b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n".to_vec();
        body.extend_from_slice(&vec![b'a'; 65_536]);
        body.extend_from_slice(b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n");
        body.extend_from_slice(&[b'a'; 1024]);
        body.extend_from_slice(b"\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n");
        body
    }

    #[test]
    fn decodes_the_signed_example_in_any_pieces() {
        let body = example();
        assert_eq!(body.len(), 66_824);
        for piece in [1, 7, 100, 4096, body.len()] {
            let mut decoder = Decoder::new(Some(signer()), SEED, false);
            let mut out = Vec::new();
            for part in body.chunks(piece) {
                decoder
                    .feed(part, &mut out)
                    .unwrap_or_else(|e| panic!("{piece}: {e}"));
            }
            assert_eq!(decoder.finish(), Ok(vec![]));
            assert_eq!(out.len(), 66_560);
            assert!(out.iter().all(|b| *b == b'a'));
        }
    }

    #[test]
    fn rejects_altered_or_cut_bodies() {
        let mut body = example();
        body[200] = b'b';
        let mut decoder = Decoder::new(Some(signer()), SEED, false);
        assert_eq!(
            decoder.feed(&body, &mut Vec::new()),
            Err(ChunkError::Signature)
        );

        let body = example();
        let mut decoder = Decoder::new(Some(signer()), SEED, false);
        decoder
            .feed(&body[..70_000.min(body.len() - 10)], &mut Vec::new())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoder.finish(), Err(ChunkError::Incomplete));

        let mut decoder = Decoder::new(Some(signer()), "0".repeat(64).as_str(), false);
        assert_eq!(
            decoder.feed(&example(), &mut Vec::new()),
            Err(ChunkError::Signature)
        );
    }

    #[test]
    fn unsigned_chunks_with_a_trailer() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n";
        let mut decoder = Decoder::new(None, "", true);
        let mut out = Vec::new();
        decoder
            .feed(body, &mut out)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out, b"hello world");
        assert_eq!(
            decoder.finish(),
            Ok(vec![(
                "x-amz-checksum-crc32".to_owned(),
                "DUoRhQ==".to_owned()
            )])
        );
        // A trailer where none is expected.
        let mut decoder = Decoder::new(None, "", false);
        assert_eq!(
            decoder.feed(body, &mut Vec::new()),
            Err(ChunkError::Malformed)
        );
    }

    #[test]
    fn signed_chunks_with_a_signed_trailer() {
        let signer = signer();
        let sha = |d: &[u8]| digest::digest(&digest::SHA256, d).as_ref().to_vec();
        let first = signer.chunk(SEED, &sha(b"hello"));
        let last = signer.chunk(&first, &sha(b""));
        let trailer = signer.trailer(&last, b"x-amz-checksum-crc32:NhCmhg==\n");
        let body = format!(
            "5;chunk-signature={first}\r\nhello\r\n0;chunk-signature={last}\r\nx-amz-checksum-crc32:NhCmhg==\r\nx-amz-trailer-signature:{trailer}\r\n\r\n"
        );
        let mut decoder = Decoder::new(Some(signer.clone()), SEED, true);
        let mut out = Vec::new();
        decoder
            .feed(body.as_bytes(), &mut out)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoder.finish().map(|t| t.len()), Ok(1));
        let forged = body.replace("NhCmhg==", "AAAAAA==");
        let mut decoder = Decoder::new(Some(signer), SEED, true);
        assert_eq!(
            decoder.feed(forged.as_bytes(), &mut out),
            Err(ChunkError::Signature)
        );
    }
}

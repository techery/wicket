//! A strict streaming framer for the client-to-server half of a connection.
//!
//! It frames requests (arrays of bulk strings) without holding large
//! arguments, asks a [`Policy`] about each command once enough of it is
//! known, and emits the command verbatim, a replacement, or a substitute that
//! makes the server answer with one error. Every client command becomes
//! exactly one upstream command in the same position, so the replies keep
//! their order without being parsed.
//!
//! Everything emitted is encoded here: the server reads a canonical request
//! whatever the client wrote. The grammar accepted is still narrower than the
//! server's, which skips the two bytes after a bulk without looking at them
//! and accepts any byte after the CR of a length line. Any deviation ends
//! the connection.

/// An optional sign and up to 19 digits.
const MAX_LINE: usize = 20;
const MAX_NAME: u64 = 64;
const MAX_CAPTURED_ARG: u64 = 16 * 1024;
const MAX_CAPTURED_ARGS: usize = 16;
/// The server enforces its own `proto-max-bulk-len`, 512 MiB by default.
const MAX_BULK: u64 = 1 << 32;
/// `PROTO_INLINE_MAX_SIZE` in the server.
const MAX_INLINE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolError(pub &'static str);

/// How much of a command the policy needs before it decides.
pub(crate) enum Capture {
    /// The name alone.
    Name,
    /// This many arguments after the name, or all of a shorter command.
    First(usize),
    /// Every argument, within the capture limits.
    All,
}

pub(crate) enum Decision {
    /// Pass the command on as the client wrote it.
    Forward,
    /// Send this command in its place. Honoured only when the whole command
    /// was captured; otherwise the command is refused.
    Replace(Vec<Vec<u8>>),
    /// Send the substitute, so the server answers with an error.
    Refuse(&'static str),
    // A gated endpoint adds `Reply(Vec<u8>)` here: an answer produced
    // locally, legal only while nothing has been sent upstream.
}

pub(crate) trait Policy {
    /// `name` is the command name in upper case.
    fn capture(&mut self, name: &[u8]) -> Capture;

    /// `argv` is what was captured, the name first and as the client wrote
    /// it. `complete` is false when the command has arguments beyond those.
    fn decide(&mut self, name: &[u8], argv: &[Vec<u8>], complete: bool) -> Decision;
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Collecting arguments for the policy.
    Capture,
    /// Passing bytes on as they arrive.
    Stream,
    /// Discarding the rest of the command.
    Drop,
}

#[derive(Clone, Copy)]
enum State {
    Start,
    Count,
    CountLf(i64),
    Header,
    HeaderDigits,
    HeaderLf(u64),
    Data(u64),
    Cr,
    Lf,
    Inline { len: usize, blank: bool },
}

pub(crate) struct Requests<P> {
    policy: P,
    state: State,
    line: Vec<u8>,
    mode: Mode,
    total: u64,
    seen: u64,
    want: Capture,
    name: Vec<u8>,
    argv: Vec<Vec<u8>>,
    failed: Option<ProtocolError>,
}

// What the server's string2ll() accepts: "0", or an optional '-' and digits
// without a leading zero.
fn number(line: &[u8]) -> Option<i64> {
    let digits = line.strip_prefix(b"-").unwrap_or(line);
    let valid = match digits {
        [b'0'] => line.len() == 1,
        [b'1'..=b'9', rest @ ..] => rest.len() < 18 && rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !valid {
        return None;
    }
    std::str::from_utf8(line).ok()?.parse().ok()
}

fn bulk(arg: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
    out.extend_from_slice(arg);
    out.extend_from_slice(b"\r\n");
}

pub(crate) fn encode(argv: &[impl AsRef<[u8]>], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("*{}\r\n", argv.len()).as_bytes());
    for arg in argv {
        bulk(arg.as_ref(), out);
    }
}

/// A one-word command no server implements. The server answers it with a
/// single `-ERR unknown command '<name>'` in the position of the refused
/// command. Inside MULTI it makes EXEC fail, and under CLIENT REPLY OFF it
/// yields nothing, like the command it stands for. The server quotes at most
/// 128 bytes of the name.
pub(crate) fn substitute(reason: &str, out: &mut Vec<u8>) {
    encode(&[format!("(refused by wicket: {reason})")], out);
}

// What C's isspace() accepts: the server skips these in an inline request.
fn blank(byte: u8) -> bool {
    byte == b' ' || (0x09..=0x0d).contains(&byte)
}

impl<P: Policy> Requests<P> {
    pub(crate) fn new(policy: P) -> Self {
        Self {
            policy,
            state: State::Start,
            line: Vec::new(),
            mode: Mode::Capture,
            total: 0,
            seen: 0,
            want: Capture::Name,
            name: Vec::new(),
            argv: Vec::new(),
            failed: None,
        }
    }

    /// True between commands: nothing of a command is held or half-sent. A
    /// command of the service's own may be injected only at such a point.
    #[cfg(test)]
    pub(crate) fn idle(&self) -> bool {
        matches!(self.state, State::Start)
    }

    /// Bytes of the client's commands held in memory.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.line.len() + self.argv.iter().map(Vec::len).sum::<usize>()
    }

    fn refuse(&mut self, reason: &'static str, out: &mut Vec<u8>) {
        substitute(reason, out);
        self.mode = Mode::Drop;
        self.argv.clear();
    }

    fn apply(&mut self, decision: Decision, complete: bool, out: &mut Vec<u8>) {
        match decision {
            Decision::Forward => {
                out.extend_from_slice(format!("*{}\r\n", self.total).as_bytes());
                for arg in &self.argv {
                    bulk(arg, out);
                }
                self.argv.clear();
                self.mode = Mode::Stream;
            }
            Decision::Replace(argv) if complete => {
                encode(&argv, out);
                self.argv.clear();
                self.mode = Mode::Drop;
            }
            Decision::Replace(_) => self.refuse("the command is too long to inspect", out),
            Decision::Refuse(reason) => self.refuse(reason, out),
        }
    }

    fn decide(&mut self, complete: bool, out: &mut Vec<u8>) {
        let decision = self.policy.decide(&self.name, &self.argv, complete);
        self.apply(decision, complete, out);
    }

    fn begin_argument(&mut self, len: u64, out: &mut Vec<u8>) {
        if self.mode == Mode::Capture {
            let index = self.argv.len();
            if index == 0 && len > MAX_NAME {
                // No command worth inspecting has a long name.
                self.refuse("the command name is too long", out);
            } else if index > 0 && (len > MAX_CAPTURED_ARG || index >= MAX_CAPTURED_ARGS) {
                self.decide(false, out);
            } else {
                self.argv.push(Vec::with_capacity(len as usize));
            }
        }
        if self.mode == Mode::Stream {
            out.extend_from_slice(format!("${len}\r\n").as_bytes());
        }
    }

    fn finish_argument(&mut self, out: &mut Vec<u8>) {
        self.seen += 1;
        let complete = self.seen == self.total;
        match self.mode {
            Mode::Capture => {
                if self.seen == 1 {
                    self.name = self.argv[0].to_ascii_uppercase();
                    self.want = self.policy.capture(&self.name);
                }
                let enough = match self.want {
                    Capture::Name => true,
                    Capture::First(n) => self.argv.len() > n,
                    Capture::All => false,
                };
                if complete || enough {
                    self.decide(complete, out);
                }
            }
            Mode::Stream => out.extend_from_slice(b"\r\n"),
            Mode::Drop => {}
        }
        self.state = if complete {
            State::Start
        } else {
            State::Header
        };
    }

    // Collect a length line up to its CR. Returns the bytes consumed, and
    // the number once the CR has been seen.
    fn length_line(&mut self, input: &[u8]) -> Result<(usize, Option<i64>), ProtocolError> {
        let cr = input.iter().position(|&b| b == b'\r');
        let take = cr.unwrap_or(input.len());
        if self.line.len() + take > MAX_LINE {
            return Err(ProtocolError("length line too long"));
        }
        if !input[..take]
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b'-')
        {
            return Err(ProtocolError("invalid length"));
        }
        self.line.extend_from_slice(&input[..take]);
        let Some(cr) = cr else {
            return Ok((take, None));
        };
        let n = number(&self.line).ok_or(ProtocolError("invalid length"))?;
        self.line.clear();
        Ok((cr + 1, Some(n)))
    }

    /// Consume client bytes and append what goes upstream to `out`. After an
    /// error `out` holds what was decided before it; nothing more may be
    /// sent on the upstream connection, which may be in the middle of a
    /// command.
    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.advance(input, out);
        self.failed = result.err();
        result
    }

    fn advance(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        while let Some(&byte) = input.first() {
            match self.state {
                State::Start => {
                    (self.seen, self.mode, self.want) = (0, Mode::Capture, Capture::Name);
                    self.line.clear();
                    self.argv.clear();
                    if byte == b'*' {
                        self.state = State::Count;
                        input = &input[1..];
                    } else {
                        self.state = State::Inline {
                            len: 0,
                            blank: true,
                        };
                    }
                }
                State::Inline { len, blank: so_far } => {
                    let end = input.iter().position(|&b| b == b'\n');
                    let take = end.map_or(input.len(), |i| i + 1);
                    let line = &input[..take];
                    // A TLS handshake or another binary protocol, not a line
                    // someone typed.
                    if line.iter().any(|&b| b.is_ascii_control() && !blank(b)) {
                        return Err(ProtocolError("binary data in place of a command"));
                    }
                    if len + take > MAX_INLINE {
                        return Err(ProtocolError("inline request too long"));
                    }
                    let so_far = so_far && line.iter().copied().all(blank);
                    input = &input[take..];
                    self.state = State::Inline {
                        len: len + take,
                        blank: so_far,
                    };
                    if end.is_some() {
                        // The server ignores a blank line. It would split
                        // anything else into arguments with quoting rules of
                        // its own; the line is refused in its position
                        // instead, and none of it is passed on.
                        if !so_far {
                            substitute("inline commands are not relayed", out);
                        }
                        self.state = State::Start;
                    }
                }
                State::Count => {
                    let (used, n) = self.length_line(input)?;
                    input = &input[used..];
                    if let Some(n) = n {
                        self.state = State::CountLf(n);
                    }
                }
                State::CountLf(n) => {
                    if byte != b'\n' {
                        return Err(ProtocolError("expected LF"));
                    }
                    input = &input[1..];
                    self.state = match n {
                        // The server ignores empty commands and answers
                        // nothing.
                        0 | -1 => State::Start,
                        n if n > 0 && n <= i64::from(i32::MAX) => {
                            self.total = n as u64;
                            State::Header
                        }
                        _ => return Err(ProtocolError("invalid multibulk length")),
                    };
                }
                State::Header => {
                    if byte != b'$' {
                        return Err(ProtocolError("expected '$'"));
                    }
                    self.state = State::HeaderDigits;
                    input = &input[1..];
                }
                State::HeaderDigits => {
                    let (used, n) = self.length_line(input)?;
                    input = &input[used..];
                    if let Some(n) = n {
                        let n =
                            u64::try_from(n).map_err(|_| ProtocolError("negative bulk length"))?;
                        if n > MAX_BULK {
                            return Err(ProtocolError("bulk too long"));
                        }
                        self.state = State::HeaderLf(n);
                    }
                }
                State::HeaderLf(n) => {
                    if byte != b'\n' {
                        return Err(ProtocolError("expected LF"));
                    }
                    input = &input[1..];
                    self.begin_argument(n, out);
                    self.state = if n == 0 { State::Cr } else { State::Data(n) };
                }
                State::Data(left) => {
                    let n = left.min(input.len() as u64) as usize;
                    match self.mode {
                        Mode::Capture => {
                            if let Some(arg) = self.argv.last_mut() {
                                arg.extend_from_slice(&input[..n]);
                            }
                        }
                        Mode::Stream => out.extend_from_slice(&input[..n]),
                        Mode::Drop => {}
                    }
                    input = &input[n..];
                    let left = left - n as u64;
                    self.state = if left == 0 {
                        State::Cr
                    } else {
                        State::Data(left)
                    };
                }
                State::Cr => {
                    // The server skips these two bytes without looking at
                    // them.
                    if byte != b'\r' {
                        return Err(ProtocolError("expected CR after bulk"));
                    }
                    input = &input[1..];
                    self.state = State::Lf;
                }
                State::Lf => {
                    if byte != b'\n' {
                        return Err(ProtocolError("expected LF after bulk"));
                    }
                    input = &input[1..];
                    self.finish_argument(out);
                }
            }
        }
        Ok(())
    }
}

//! Inspection of pushes: the ref-update commands a client sends to `git-receive-pack`.
//!
//! After the server's ref advertisement, the client sends pkt-lines of the form
//! `<old-oid> <new-oid> <refname>`, the first followed by `\0` and capabilities, optionally after
//! `shallow <oid>` lines, and ends the list with a flush packet (`0000`). What follows, push
//! options and the pack, passes through untouched.

/// The most command-list bytes held back before the push is refused.
const MAX_COMMAND_BYTES: usize = 4 << 20;

/// Holds back what a client sends to `git-receive-pack` until its whole command list is in,
/// and lets it through only if the rules allow every ref update in it.
///
/// A push that changes one allowed and one refused ref is refused whole: nothing of it reaches
/// the upstream.
#[derive(Debug, Default)]
pub struct Inspector {
    /// Where the inspection stands.
    state: State,

    /// The refs the push updates, as far as the commands are read.
    refs: Vec<String>,
}

/// Where an inspection stands.
#[derive(Debug)]
enum State {
    /// The command list isn't complete yet.
    Reading {
        /// Bytes held back: the command list so far.
        held: Vec<u8>,

        /// How far into `held` the commands are read.
        read: usize,
    },

    /// The command list is complete and allowed, so everything passes from now on.
    Passing,
}

impl Default for State {
    fn default() -> Self {
        Self::Reading {
            held: Vec::new(),
            read: 0,
        }
    }
}

/// Why a push is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InspectError {
    /// The command list is longer than any sane push needs.
    #[error("protocol error: ref-update command list too large")]
    TooLarge,

    /// A pkt-line length isn't four hex digits.
    #[error("protocol error: bad pkt-line header")]
    Header,

    /// A delimiter or response-end packet appears in the command list.
    #[error("protocol error: unexpected special packet")]
    SpecialPacket,

    /// A command isn't `<old-oid> <new-oid> <refname>`.
    #[error("protocol error: bad ref-update command")]
    Command,

    /// The push is signed. Its certificate covers the refs, and inspecting them separately
    /// isn't supported.
    #[error("signed pushes are not supported")]
    Signed,

    /// The rules refuse a ref update.
    #[error(transparent)]
    Refused(#[from] git_reflector_policy::RefUpdateError),
}

impl Inspector {
    /// Takes the next bytes from the client, and returns those that may go upstream now:
    /// nothing while the command list is incomplete, then everything held back.
    pub fn feed(
        &mut self,
        data: &[u8],
        rules: &git_reflector_policy::PushRules,
    ) -> Result<Vec<u8>, InspectError> {
        let State::Reading { held, read } = &mut self.state else {
            return Ok(data.to_vec());
        };
        held.extend_from_slice(data);
        if held.len() > MAX_COMMAND_BYTES {
            return Err(InspectError::TooLarge);
        }
        loop {
            let rest = &held[*read..];
            let Some(header) = rest.get(..4) else {
                return Ok(Vec::new());
            };
            let len = std::str::from_utf8(header)
                .ok()
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|h| usize::from_str_radix(h, 16).ok())
                .ok_or(InspectError::Header)?;
            match len {
                0 => {
                    let held = std::mem::take(held);
                    self.state = State::Passing;
                    return Ok(held);
                }
                1..=3 => return Err(InspectError::SpecialPacket),
                _ => {}
            }
            let Some(payload) = rest.get(4..len) else {
                return Ok(Vec::new());
            };
            let line = payload.split(|&b| b == 0).next().unwrap_or_default();
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = std::str::from_utf8(line).map_err(|_| InspectError::Command)?;
            *read += len;
            if line.starts_with("shallow ") {
                continue;
            }
            if line.starts_with("push-cert") {
                return Err(InspectError::Signed);
            }
            let (refname, change) = parse_command(line).ok_or(InspectError::Command)?;
            rules.check(refname, change)?;
            self.refs.push(refname.to_owned());
        }
    }

    /// The bytes still held back when the client stops sending: a command list it never
    /// finished, which the upstream may as well see and reject.
    pub fn finish(self) -> Vec<u8> {
        match self.state {
            State::Reading { held, .. } => held,
            State::Passing => Vec::new(),
        }
    }

    /// The refs the push updates, as far as its commands are read.
    pub fn refs(&self) -> &[String] {
        &self.refs
    }
}

/// Parses `<old-oid> <new-oid> <refname>`, if `line` is one.
fn parse_command(line: &str) -> Option<(&str, git_reflector_policy::RefChange)> {
    let mut parts = line.splitn(3, ' ');
    let (old, new, refname) = (parts.next()?, parts.next()?, parts.next()?);
    // SHA-1 or SHA-256 object names, both of the same kind.
    let oid = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !oid(old) || !oid(new) || old.len() != new.len() || !valid_refname(refname) {
        return None;
    }
    let change = if new.bytes().all(|b| b == b'0') {
        git_reflector_policy::RefChange::Delete
    } else {
        git_reflector_policy::RefChange::Set
    };
    Some((refname, change))
}

/// Whether `name` could be a ref git accepts. Not every rule of `git check-ref-format`, only
/// enough that a glob can't be fooled by a name the upstream would read differently.
fn valid_refname(name: &str) -> bool {
    name.starts_with("refs/")
        && !name.ends_with('/')
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("@{")
        && !name.chars().any(|c| {
            c.is_ascii_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
}

#[cfg(test)]
mod tests {
    /// A pkt-line with `payload`.
    fn pkt(payload: &str) -> Vec<u8> {
        format!("{:04x}{payload}", payload.len() + 4).into_bytes()
    }

    /// Push rules with these ref globs and delete setting.
    fn rules(globs: Option<&[&str]>, allow_delete: bool) -> git_reflector_policy::PushRules {
        git_reflector_policy::PushRules {
            refs: match globs {
                None => git_reflector_policy::RefFilter::Any,
                Some(globs) => git_reflector_policy::RefFilter::Matching(
                    globs
                        .iter()
                        .map(|g| (*g).to_owned())
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap(),
                ),
            },
            allow_delete,
        }
    }

    /// The null object name.
    const Z: &str = "0000000000000000000000000000000000000000";

    /// Some object name.
    const A: &str = "1111111111111111111111111111111111111111";

    /// A command line updating `refname` from `old` to `new`.
    fn command(old: &str, new: &str, refname: &str) -> String {
        format!("{old} {new} {refname}")
    }

    #[test]
    fn allows_matching_refs_across_chunks() {
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let mut data = pkt(&format!(
            "{}\0report-status side-band-64k\n",
            command(Z, A, "refs/heads/agent/x")
        ));
        data.extend(pkt(&format!("{}\n", command(Z, A, "refs/heads/agent/y"))));
        data.extend(b"0000PACKdata");
        let mut inspector = super::Inspector::default();
        let mut out = Vec::new();
        for chunk in data.chunks(7) {
            out.extend(inspector.feed(chunk, &r).unwrap());
        }
        assert_eq!(out, data);
        assert_eq!(
            inspector.refs(),
            ["refs/heads/agent/x", "refs/heads/agent/y"]
        );
        assert!(inspector.finish().is_empty());
    }

    #[test]
    fn holds_back_until_the_flush() {
        let r = rules(None, false);
        let mut inspector = super::Inspector::default();
        let first = pkt(&format!("{}\0caps\n", command(Z, A, "refs/heads/x")));
        assert!(inspector.feed(&first, &r).unwrap().is_empty());
        assert_eq!(inspector.finish(), first);
    }

    #[test]
    fn refuses_a_push_whole() {
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let mut inspector = super::Inspector::default();
        let data = [
            pkt(&format!("{}\0caps\n", command(Z, A, "refs/heads/agent/x"))),
            pkt(&command(Z, A, "refs/heads/main")),
            b"0000".to_vec(),
        ]
        .concat();
        assert_eq!(
            inspector.feed(&data, &r),
            Err(super::InspectError::Refused(
                git_reflector_policy::RefUpdateError::Ref("refs/heads/main".to_owned())
            ))
        );
    }

    #[test]
    fn deletes() {
        let data = [
            pkt(&format!("{}\0caps\n", command(A, Z, "refs/heads/agent/x"))),
            b"0000".to_vec(),
        ]
        .concat();
        let refused = rules(Some(&["refs/heads/agent/*"]), false);
        assert!(super::Inspector::default().feed(&data, &refused).is_err());
        let allowed = rules(None, true);
        assert!(super::Inspector::default().feed(&data, &allowed).is_ok());
    }

    #[test]
    fn shallow_lines_and_sha256() {
        let z = "0".repeat(64);
        let a = "a".repeat(64);
        let data = [
            pkt(&format!("shallow {}\n", "b".repeat(64))),
            pkt(&format!("{}\0caps\n", command(&z, &a, "refs/heads/x"))),
            b"0000".to_vec(),
        ]
        .concat();
        let mut inspector = super::Inspector::default();
        assert_eq!(inspector.feed(&data, &rules(None, false)).unwrap(), data);
    }

    #[test]
    fn rejects_garbage() {
        let r = rules(None, true);
        let bad = [
            b"zzzzhello".to_vec(),
            b"+001hello".to_vec(),
            b"0001".to_vec(),
            pkt("nonsense\n"),
            pkt(&command("123", A, "refs/heads/x")),
            pkt(&command(Z, &"a".repeat(64), "refs/heads/x")),
            pkt(&command(Z, A, "HEAD")),
            pkt(&command(Z, A, "refs/heads/a/../../x")),
            pkt(&command(Z, A, "refs/heads/a b")),
            pkt("push-cert\0caps\n"),
        ];
        for data in bad {
            assert!(
                super::Inspector::default().feed(&data, &r).is_err(),
                "{}",
                String::from_utf8_lossy(&data)
            );
        }
    }
}

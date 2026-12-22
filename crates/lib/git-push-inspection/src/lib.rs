//! Inspection of pushes: the ref-update commands a client sends to `git-receive-pack`.
//!
//! After the server's ref advertisement, the client sends pkt-lines of the form
//! `<old-oid> <new-oid> <refname>`, the first followed by `\0` and capabilities, optionally after
//! `shallow <oid>` lines, and ends the list with a flush packet (`0000`). What follows, push
//! options and the pack, passes through untouched.
//!
//! A signed push (`git push --signed`) sends its commands inside a push certificate instead:
//! a `push-cert` line, then the certificate's lines up to `push-cert-end`. The certificate has a
//! header, a blank line, the commands, and the signature. The commands are read from it the way
//! `git-receive-pack` reads them, so the ones checked are the ones the upstream runs.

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
    refs: Vec<gr_policy::RefName>,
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

        /// The push certificate, if the push is signed.
        cert: CertState,
    },

    /// The command list is complete and allowed, so everything passes from now on.
    Passing,
}

impl Default for State {
    fn default() -> Self {
        Self::Reading {
            held: Vec::new(),
            read: 0,
            cert: CertState::Absent,
        }
    }
}

/// Where a push certificate stands.
#[derive(Debug, Default)]
enum CertState {
    /// None has started: the push is unsigned, so far.
    #[default]
    Absent,

    /// One is coming in.
    Reading(
        /// Its lines so far, as sent, each with its newline if it has one.
        Vec<u8>,
    ),

    /// One has ended, and its commands are checked.
    Read,
}

/// How the signatures git knows begin: a line starting with one of these starts the signature
/// of a push certificate.
const SIGNATURE_STARTS: [&[u8]; 4] = [
    b"-----BEGIN PGP SIGNATURE-----",
    b"-----BEGIN PGP MESSAGE-----",
    b"-----BEGIN SIGNED MESSAGE-----",
    b"-----BEGIN SSH SIGNATURE-----",
];

/// Why a push is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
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

    /// A push certificate is malformed, unfinished, or mixed with unsigned commands.
    #[error("protocol error: bad push certificate")]
    Certificate,

    /// The rules refuse a ref update.
    #[error(transparent)]
    Refused(#[from] gr_policy::access::RefUpdateError),
}

impl Inspector {
    /// Takes the next bytes from the client, and returns those that may go upstream now:
    /// nothing while the command list is incomplete, then everything held back.
    pub fn feed(
        &mut self,
        data: &[u8],
        rules: &gr_policy::access::PushRules,
    ) -> Result<Vec<u8>, Error> {
        let State::Reading { held, read, cert } = &mut self.state else {
            return Ok(data.to_vec());
        };
        held.extend_from_slice(data);
        if held.len() > MAX_COMMAND_BYTES {
            return Err(Error::TooLarge);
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
                .ok_or(Error::Header)?;
            match len {
                // A flush inside a certificate ends the list without finishing it.
                0 if matches!(cert, CertState::Reading(_)) => {
                    return Err(Error::Certificate);
                }
                0 => {
                    let held = std::mem::take(held);
                    self.state = State::Passing;
                    return Ok(held);
                }
                1..=3 => return Err(Error::SpecialPacket),
                _ => {}
            }
            let Some(payload) = rest.get(4..len) else {
                return Ok(Vec::new());
            };
            *read += len;
            if let CertState::Reading(text) = cert {
                // git reads each certificate line only up to a NUL, so a NUL would make it
                // see other lines than the ones checked here.
                if payload.contains(&0) {
                    return Err(Error::Certificate);
                }
                if payload == b"push-cert-end\n" {
                    for line in cert_commands(text).ok_or(Error::Certificate)? {
                        let (refname, change) = parse_command(line).ok_or(Error::Command)?;
                        rules.check(&refname, change)?;
                        self.refs.push(refname);
                    }
                    *cert = CertState::Read;
                } else {
                    text.extend_from_slice(payload);
                }
                continue;
            }
            let line = payload.split(|&b| b == 0).next().unwrap_or_default();
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = std::str::from_utf8(line).map_err(|_| Error::Command)?;
            if line.starts_with("shallow ") {
                continue;
            }
            if line == "push-cert" {
                // As in git, a certificate can't come after unsigned commands, nor twice.
                if !matches!(cert, CertState::Absent) || !self.refs.is_empty() {
                    return Err(Error::Certificate);
                }
                *cert = CertState::Reading(Vec::new());
                continue;
            }
            // Nor can unsigned commands come after a certificate.
            if matches!(cert, CertState::Read) {
                return Err(Error::Certificate);
            }
            let (refname, change) = parse_command(line).ok_or(Error::Command)?;
            rules.check(&refname, change)?;
            self.refs.push(refname);
        }
    }

    /// What may still go upstream when the client stops sending before its command list is
    /// complete: the commands it checked, which the upstream may as well see and reject as an
    /// unfinished list. Nothing goes while a certificate is unfinished, since its commands are
    /// checked only at its end, and neither does a packet that never arrived whole.
    pub fn finish(self) -> Vec<u8> {
        match self.state {
            State::Reading {
                cert: CertState::Reading(_),
                ..
            }
            | State::Passing => Vec::new(),
            State::Reading { mut held, read, .. } => {
                held.truncate(read);
                held
            }
        }
    }

    /// The refs the push updates, as far as its commands are read.
    pub fn refs(&self) -> &[gr_policy::RefName] {
        &self.refs
    }
}

/// The commands in the push certificate `cert`, as `git-receive-pack` finds them: the lines after
/// the first blank line, up to the last line that starts a signature, or to the end if none
/// does. `None` if the certificate has no blank line, or a command line isn't UTF-8.
fn cert_commands(cert: &[u8]) -> Option<Vec<&str>> {
    let start = cert.windows(2).position(|pair| pair == b"\n\n")? + 2;
    let mut end = cert.len();
    let mut line = 0;
    while line < cert.len() {
        let rest = &cert[line..];
        if SIGNATURE_STARTS.iter().any(|sig| rest.starts_with(sig)) {
            end = line;
        }
        line += rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |eol| eol + 1);
    }
    let Some(body) = cert.get(start..end).filter(|body| !body.is_empty()) else {
        return Some(Vec::new());
    };
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    body.split(|&b| b == b'\n')
        .map(|line| std::str::from_utf8(line).ok())
        .collect()
}

/// Parses `<old-oid> <new-oid> <refname>`, if `line` is one.
fn parse_command(line: &str) -> Option<(gr_policy::RefName, gr_policy::access::RefChange)> {
    let mut parts = line.splitn(3, ' ');
    let (old, new, refname) = (parts.next()?, parts.next()?, parts.next()?);
    // SHA-1 or SHA-256 object names, both of the same kind.
    let oid = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !oid(old) || !oid(new) || old.len() != new.len() {
        return None;
    }
    let refname = refname.parse().ok()?;
    // The all-zero name stands for no object: none before is a creation, none after a
    // deletion, which is what git takes a line with both for.
    let none = |oid: &str| oid.bytes().all(|b| b == b'0');
    let change = if none(new) {
        gr_policy::access::RefChange::Delete
    } else if none(old) {
        gr_policy::access::RefChange::Create
    } else {
        gr_policy::access::RefChange::Update
    };
    Some((refname, change))
}

#[cfg(test)]
mod tests {
    /// A pkt-line with `payload`.
    fn pkt(payload: &str) -> Vec<u8> {
        format!("{:04x}{payload}", payload.len() + 4).into_bytes()
    }

    /// Push rules that let a push create and move the refs of these globs, and delete them
    /// if `allow_delete`.
    fn rules(globs: Option<&[&str]>, allow_delete: bool) -> gr_policy::access::PushRules {
        let refs = match globs {
            None => gr_policy::access::RefFilter::Any,
            Some(globs) => gr_policy::access::RefFilter::Matching(
                globs
                    .iter()
                    .map(|glob| glob.parse().unwrap())
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
            ),
        };
        let rule = gr_policy::access::PushRule {
            refs,
            pushes: gr_policy::access::Pushes::Allowed(
                gr_policy::access::Changes::new(true, true, allow_delete).unwrap(),
            ),
        };
        gr_policy::access::PushRules(vec![rule].try_into().unwrap())
    }

    /// The null object name.
    const ZERO_OID: &str = "0000000000000000000000000000000000000000";

    /// Some object name.
    const SOME_OID: &str = "1111111111111111111111111111111111111111";

    /// The names of `refs`.
    fn names(refs: &[gr_policy::RefName]) -> Vec<&str> {
        refs.iter().map(gr_policy::RefName::as_str).collect()
    }

    /// A command line updating `refname` from `old` to `new`.
    fn command(old: &str, new: &str, refname: &str) -> String {
        format!("{old} {new} {refname}")
    }

    #[test]
    fn allows_matching_refs_across_chunks() {
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let mut data = pkt(&format!(
            "{}\0report-status side-band-64k\n",
            command(ZERO_OID, SOME_OID, "refs/heads/agent/x")
        ));
        data.extend(pkt(&format!(
            "{}\n",
            command(ZERO_OID, SOME_OID, "refs/heads/agent/y")
        )));
        data.extend(b"0000PACKdata");
        let mut inspector = super::Inspector::default();
        let mut out = Vec::new();
        for chunk in data.chunks(7) {
            out.extend(inspector.feed(chunk, &r).unwrap());
        }
        assert_eq!(out, data);
        assert_eq!(
            names(inspector.refs()),
            ["refs/heads/agent/x", "refs/heads/agent/y"]
        );
        assert!(inspector.finish().is_empty());
    }

    #[test]
    fn holds_back_until_the_flush() {
        let r = rules(None, false);
        let mut inspector = super::Inspector::default();
        let first = pkt(&format!(
            "{}\0caps\n",
            command(ZERO_OID, SOME_OID, "refs/heads/x")
        ));
        assert!(inspector.feed(&first, &r).unwrap().is_empty());
        assert_eq!(inspector.finish(), first);
    }

    #[test]
    fn refuses_a_push_whole() {
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let mut inspector = super::Inspector::default();
        let data = [
            pkt(&format!(
                "{}\0caps\n",
                command(ZERO_OID, SOME_OID, "refs/heads/agent/x")
            )),
            pkt(&command(ZERO_OID, SOME_OID, "refs/heads/main")),
            b"0000".to_vec(),
        ]
        .concat();
        assert_eq!(
            inspector.feed(&data, &r),
            Err(super::Error::Refused(
                gr_policy::access::RefUpdateError::Ref("refs/heads/main".parse().unwrap())
            ))
        );
    }

    #[test]
    fn deletes() {
        let data = [
            pkt(&format!(
                "{}\0caps\n",
                command(SOME_OID, ZERO_OID, "refs/heads/agent/x")
            )),
            b"0000".to_vec(),
        ]
        .concat();
        let refused = rules(Some(&["refs/heads/agent/*"]), false);
        assert!(super::Inspector::default().feed(&data, &refused).is_err());
        let allowed = rules(None, true);
        assert!(super::Inspector::default().feed(&data, &allowed).is_ok());
    }

    #[test]
    fn a_push_says_whether_it_creates_moves_or_deletes_a_ref() {
        /// Another object name.
        const OTHER_OID: &str = "2222222222222222222222222222222222222222";
        let push = |old: &str, new: &str| {
            let line = command(old, new, "refs/heads/main");
            [pkt(&format!("{line}\0caps\n")), b"0000".to_vec()].concat()
        };
        let (create, update, delete) = (
            push(ZERO_OID, SOME_OID),
            push(SOME_OID, OTHER_OID),
            push(SOME_OID, ZERO_OID),
        );
        // Rules that let a push do one of the three to the ref, and not the other two.
        let only = |create, update, delete| {
            let rule = gr_policy::access::PushRule {
                refs: gr_policy::access::RefFilter::Any,
                pushes: gr_policy::access::Pushes::Allowed(
                    gr_policy::access::Changes::new(create, update, delete).unwrap(),
                ),
            };
            gr_policy::access::PushRules(vec![rule].try_into().unwrap())
        };
        let passes = |data: &[u8], rules: &gr_policy::access::PushRules| {
            super::Inspector::default().feed(data, rules).is_ok()
        };
        let creating = only(true, false, false);
        assert!(passes(&create, &creating));
        assert!(!passes(&update, &creating) && !passes(&delete, &creating));
        let moving = only(false, true, false);
        assert!(passes(&update, &moving));
        assert!(!passes(&create, &moving) && !passes(&delete, &moving));
        let deleting = only(false, false, true);
        assert!(passes(&delete, &deleting));
        assert!(!passes(&create, &deleting) && !passes(&update, &deleting));
        // A line with no object on either side is a deletion, as git has it.
        assert!(passes(&push(ZERO_OID, ZERO_OID), &deleting));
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
            pkt(&command("123", SOME_OID, "refs/heads/x")),
            pkt(&command(ZERO_OID, &"a".repeat(64), "refs/heads/x")),
            pkt(&command(ZERO_OID, SOME_OID, "HEAD")),
            pkt(&command(ZERO_OID, SOME_OID, "refs/heads/a/../../x")),
            pkt(&command(ZERO_OID, SOME_OID, "refs/heads/a b")),
        ];
        for data in bad {
            assert!(
                super::Inspector::default().feed(&data, &r).is_err(),
                "{}",
                String::from_utf8_lossy(&data)
            );
        }
    }

    /// A signed push's command list: a certificate with these command lines, then a flush.
    fn signed(commands: &[String], signature: &str) -> Vec<u8> {
        let mut data = pkt("push-cert\0report-status\n");
        for line in [
            "certificate version 0.1\n",
            "pusher SHA256:x 1 +0000\n",
            "pushee ssh://reflector/x\n",
            "nonce 1-ab\n",
            "\n",
        ] {
            data.extend(pkt(line));
        }
        for command in commands {
            data.extend(pkt(&format!("{command}\n")));
        }
        for line in signature.lines() {
            data.extend(pkt(&format!("{line}\n")));
        }
        data.extend(pkt("push-cert-end\n"));
        data.extend(b"0000");
        data
    }

    /// An SSH signature, as `git push --signed` sends it.
    const SIGNATURE: &str = indoc::indoc! {"
        -----BEGIN SSH SIGNATURE-----
        U1NIU0lH
        -----END SSH SIGNATURE-----"};

    #[test]
    fn signed_pushes() {
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let allowed = command(ZERO_OID, SOME_OID, "refs/heads/agent/x");
        let data = signed(std::slice::from_ref(&allowed), SIGNATURE);
        let mut inspector = super::Inspector::default();
        // Held back until the flush, then let through unchanged.
        assert_eq!(inspector.feed(&data[..data.len() - 4], &r), Ok(Vec::new()));
        assert_eq!(
            inspector.feed(b"0000PACK", &r),
            Ok([data, b"PACK".to_vec()].concat())
        );
        assert_eq!(names(inspector.refs()), ["refs/heads/agent/x"]);

        let refused = command(ZERO_OID, SOME_OID, "refs/heads/main");
        let data = signed(&[allowed.clone(), refused.clone()], SIGNATURE);
        assert!(matches!(
            super::Inspector::default().feed(&data, &r),
            Err(super::Error::Refused(_))
        ));
    }

    #[test]
    fn signed_push_commands_end_at_the_last_signature() {
        // git reads commands up to the last line that starts a signature, so to git a fake one
        // earlier is a malformed command, not the end of the commands. Read that way, it is
        // refused; read up to the first signature line, the command after it would get through.
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let hidden = format!(
            "-----BEGIN SSH SIGNATURE-----\n{}\n{SIGNATURE}",
            command(ZERO_OID, SOME_OID, "refs/heads/main")
        );
        let data = signed(
            &[command(ZERO_OID, SOME_OID, "refs/heads/agent/x")],
            &hidden,
        );
        assert!(matches!(
            super::Inspector::default().feed(&data, &r),
            Err(super::Error::Command)
        ));
    }

    #[test]
    fn bad_certificates() {
        let r = rules(None, true);
        let cmd = command(ZERO_OID, SOME_OID, "refs/heads/x");
        let unfinished = [pkt("push-cert\n"), pkt("nonce 1\n"), b"0000".to_vec()].concat();
        let no_blank_line = [
            pkt("push-cert\n"),
            pkt("nonce 1\n"),
            pkt(&cmd),
            pkt("push-cert-end\n"),
            b"0000".to_vec(),
        ]
        .concat();
        let after_unsigned = [pkt(&cmd), signed(std::slice::from_ref(&cmd), SIGNATURE)].concat();
        let mut then_unsigned = signed(std::slice::from_ref(&cmd), SIGNATURE);
        then_unsigned.truncate(then_unsigned.len() - 4);
        then_unsigned.extend(pkt(&cmd));
        for data in [unfinished, no_blank_line, after_unsigned, then_unsigned] {
            assert_eq!(
                super::Inspector::default().feed(&data, &r),
                Err(super::Error::Certificate),
                "{}",
                String::from_utf8_lossy(&data)
            );
        }
    }

    #[test]
    fn nul_bytes_in_certificates() {
        // git reads a certificate line only up to a NUL. Here it would see the blank line before
        // `main`, while bytes after the NULs could hide it from a reader of whole payloads.
        let r = rules(Some(&["refs/heads/agent/*"]), false);
        let main = command(ZERO_OID, SOME_OID, "refs/heads/main");
        let agent = command(ZERO_OID, SOME_OID, "refs/heads/agent/x");
        let mut hidden = pkt("push-cert\0report-status\n");
        for payload in [
            "certificate version 0.1\n".to_owned(),
            "pusher x 1 +0000\n".to_owned(),
            "\0".to_owned(),
            "\n".to_owned(),
            format!("{main}\n"),
            "\0\n\n".to_owned(),
            format!("{agent}\n"),
        ] {
            hidden.extend(pkt(&payload));
        }
        for line in SIGNATURE.lines() {
            hidden.extend(pkt(&format!("{line}\n")));
        }
        hidden.extend(pkt("push-cert-end\n"));
        hidden.extend(b"0000");
        // `push-cert-end` with bytes after a NUL ends the certificate for git, too.
        let mut early_end = signed(std::slice::from_ref(&agent), SIGNATURE);
        let end = pkt("push-cert-end\n");
        let at = early_end.len() - 4 - end.len();
        early_end.splice(at..at + end.len(), pkt("push-cert-end\n\0x"));
        for data in [hidden, early_end] {
            assert_eq!(
                super::Inspector::default().feed(&data, &r),
                Err(super::Error::Certificate),
                "{}",
                String::from_utf8_lossy(&data)
            );
        }
    }

    #[test]
    fn an_unfinished_list_sends_only_checked_commands() {
        let r = rules(None, true);
        let checked = pkt(&format!(
            "{}\0caps\n",
            command(ZERO_OID, SOME_OID, "refs/heads/x")
        ));
        let partial = &pkt(&command(ZERO_OID, SOME_OID, "refs/heads/y"))[..20];
        let mut inspector = super::Inspector::default();
        assert_eq!(
            inspector.feed(&[checked.clone(), partial.to_vec()].concat(), &r),
            Ok(Vec::new())
        );
        assert_eq!(inspector.finish(), checked);

        // A certificate's commands are checked only at its end, so none of it goes.
        let mut unfinished = signed(&[command(ZERO_OID, SOME_OID, "refs/heads/x")], SIGNATURE);
        unfinished.truncate(unfinished.len() - 4 - pkt("push-cert-end\n").len());
        let mut inspector = super::Inspector::default();
        assert_eq!(inspector.feed(&unfinished, &r), Ok(Vec::new()));
        assert_eq!(inspector.finish(), Vec::<u8>::new());
    }
}

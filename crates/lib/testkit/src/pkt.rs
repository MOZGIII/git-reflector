//! git's pkt-lines, and the push command lists and certificates built from them.

/// The object name of no object: as the old side of a ref update, the ref is created; as the
/// new side, it is deleted.
pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// An object name for a ref update to point at.
pub const SOME_OID: &str = "1111111111111111111111111111111111111111";

/// A flush packet, which ends a list.
pub const FLUSH: &[u8] = b"0000";

/// An SSH signature, as `git push --signed` puts at the end of a certificate.
pub const SIGNATURE: &str =
    "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n";

/// A pkt-line holding `payload`: its length in four hex digits, header included, then the
/// payload.
pub fn line(payload: impl AsRef<[u8]>) -> Vec<u8> {
    let payload = payload.as_ref();
    let mut line = format!("{:04x}", payload.len() + 4).into_bytes();
    line.extend_from_slice(payload);
    line
}

/// A ref-update command: `<old> <new> <refname>`.
pub fn command(old: &str, new: &str, refname: &str) -> String {
    format!("{old} {new} {refname}")
}

/// A command creating `refname`.
pub fn create_command(refname: &str) -> String {
    command(ZERO_OID, SOME_OID, refname)
}

/// The command list of an unsigned push: `commands`, the first one with capabilities after a
/// NUL, then a flush.
pub fn command_list(commands: &[String]) -> Vec<u8> {
    let mut list = Vec::new();
    for (index, command) in commands.iter().enumerate() {
        let payload = if index == 0 {
            format!("{command}\0report-status\n")
        } else {
            format!("{command}\n")
        };
        list.extend(line(payload));
    }
    list.extend_from_slice(FLUSH);
    list
}

/// The command list of a signed push: a certificate with `commands`, then `signature`, one
/// pkt-line per line, then `push-cert-end` and a flush.
pub fn signed_command_list(commands: &[String], signature: &str) -> Vec<u8> {
    let mut list = certificate_start();
    for command in commands {
        list.extend(line(format!("{command}\n")));
    }
    for signature_line in signature.lines() {
        list.extend(line(format!("{signature_line}\n")));
    }
    list.extend(line("push-cert-end\n"));
    list.extend_from_slice(FLUSH);
    list
}

/// The start of a push certificate, up to and including the blank line after its header.
pub fn certificate_start() -> Vec<u8> {
    let mut start = line("push-cert\0report-status\n");
    for payload in [
        "certificate version 0.1\n",
        "pusher SHA256:x 1 +0000\n",
        "pushee ssh://reflector/x\n",
        "nonce 1-ab\n",
        "\n",
    ] {
        start.extend(line(payload));
    }
    start
}

/// The ref advertisement `git-receive-pack` sends first for an empty repository.
pub fn receive_pack_advertisement() -> Vec<u8> {
    let mut advertisement = line(format!(
        "{ZERO_OID} capabilities^{{}}\0report-status delete-refs ofs-delta\n"
    ));
    advertisement.extend_from_slice(FLUSH);
    advertisement
}

/// The ref advertisement `git-upload-pack` sends first, with one ref, `refs/heads/main`.
pub fn upload_pack_advertisement() -> Vec<u8> {
    let mut advertisement = line(format!(
        "{SOME_OID} refs/heads/main\0multi_ack side-band-64k\n"
    ));
    advertisement.extend_from_slice(FLUSH);
    advertisement
}

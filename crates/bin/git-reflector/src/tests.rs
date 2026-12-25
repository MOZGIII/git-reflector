//! Tests of what the binary has built in.

/// The description of the control API as the repository publishes it, for clients that aren't
/// built from this code, is the one this binary serves: under the binary's own version, which
/// the description carries. Running the tests with `GR_UPDATE_OPENAPI=true` writes it anew.
#[test]
fn the_published_description_is_the_one_served() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../api/control.openapi.json");
    let description = gr_control_http::openapi(super::VERSION);
    let mut text = serde_json::to_string_pretty(&description).unwrap();
    text.push('\n');
    // A switch: on with `true`, and never for being there.
    let update = envfury::maybe::<bool>("GR_UPDATE_OPENAPI")
        .expect("GR_UPDATE_OPENAPI is to be `true` or `false`")
        .unwrap_or(false);
    if update {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let published = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        published == text,
        "{} is not what this binary serves; run `GR_UPDATE_OPENAPI=true cargo test --workspace` \
         to write it anew, and look at what changed",
        path.display()
    );
}

/// A client key's line.
const KEY_1: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl one";

/// Another client key's line.
const KEY_2: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf two";

/// A directory of its own for a test, with a configuration in it that names a file of
/// identities, both with none.
fn identities_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "git-reflector-identities-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = "# the reflector\nidentities_from = \"team.toml\"\n";
    std::fs::write(dir.join("config.toml"), config).unwrap();
    std::fs::write(dir.join("team.toml"), "# the team\n").unwrap();
    dir
}

/// Runs `identities` with `args` on the configuration of `dir`, with nothing on its standard
/// input: what it failed with, as it says it, if it failed.
fn identities(dir: &std::path::Path, args: &[&str]) -> Result<(), String> {
    identities_with(dir, args, "")
}

/// Runs `identities` with `args` on the configuration of `dir`, with `stdin` on its standard
/// input: what it failed with, as it says it, if it failed.
fn identities_with(dir: &std::path::Path, args: &[&str], stdin: &str) -> Result<(), String> {
    let config = dir.join("config.toml");
    let config = config.to_str().unwrap();
    let args = ["git-reflector", "--config", config, "identities"]
        .into_iter()
        .chain(args.iter().copied());
    let cli = <super::Cli as clap::Parser>::try_parse_from(args).map_err(|e| e.to_string())?;
    super::run(cli, &mut stdin.as_bytes())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The comments of the keys the configuration of `dir` has for `identity`, in their order.
fn key_comments(dir: &std::path::Path, identity: &str) -> Vec<String> {
    let loaded = gr_config_loader::load(&dir.join("config.toml")).unwrap();
    let identity: gr_policy::IdentityName = identity.parse().unwrap();
    let keys = loaded.config.identities.get(&identity);
    let comments = keys
        .into_iter()
        .flatten()
        .map(|key| key.comment().to_string());
    comments.collect()
}

#[test]
fn identities_commands_take_keys_as_they_are_and_from_files() {
    let dir = identities_dir("keys");
    // A file of keys is read as `authorized_keys` is, and the keys given as they are
    // come first.
    let keys = dir.join("keys.pub");
    std::fs::write(&keys, format!("# two of them\n\n{KEY_2}\n")).unwrap();
    let keys = keys.to_str().unwrap();
    identities(&dir, &["add", "dev", "--key", KEY_1, "--key-file", keys]).unwrap();
    assert_eq!(key_comments(&dir, "dev"), ["one", "two"]);
    // Added again, nothing changes.
    let before = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(before.starts_with("# the reflector\n"), "{before}");
    identities(
        &dir,
        &["add", "dev", "--key-file", keys, "--key-file", keys],
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("config.toml")).unwrap(),
        before
    );

    // What holds no key, or what is no key, is refused, and so is a command with none.
    let empty = dir.join("empty.pub");
    std::fs::write(&empty, "# none\n").unwrap();
    let none = identities(&dir, &["add", "dev", "--key-file", empty.to_str().unwrap()]);
    assert!(none.unwrap_err().contains("no public key in it"));
    std::fs::write(&empty, "nonsense\n").unwrap();
    let no_key = identities(&dir, &["add", "dev", "--key-file", empty.to_str().unwrap()]);
    assert!(no_key.unwrap_err().contains("line 1"));
    assert!(identities(&dir, &["add", "dev", "--key", "nonsense"]).is_err());
    assert!(identities(&dir, &["add", "dev"]).is_err());
    assert!(identities(&dir, &["set", "dev"]).is_err());
    // A key is one identity's.
    let taken = identities(&dir, &["add", "ci", "--key", KEY_1]);
    assert!(
        taken
            .unwrap_err()
            .contains("is listed for identity dev already")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn identities_commands_edit_the_file_that_is_named() {
    let dir = identities_dir("file");
    let team = dir.join("team.toml");
    let team = team.to_str().unwrap();
    identities(&dir, &["add", "ci", "--key", KEY_1, "--file", team]).unwrap();
    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert_eq!(config, "# the reflector\nidentities_from = \"team.toml\"\n");
    let text = std::fs::read_to_string(dir.join("team.toml")).unwrap();
    assert!(
        text.contains("# the team") && text.contains(KEY_1),
        "{text}"
    );
    assert_eq!(key_comments(&dir, "ci"), ["one"]);

    // Its keys there are put in the place of those it had there.
    identities(&dir, &["set", "ci", "--key", KEY_2, "--file", team]).unwrap();
    assert_eq!(key_comments(&dir, "ci"), ["two"]);
    // The configuration file lists none for it, so there is nothing of it to take out
    // there.
    let elsewhere = identities(&dir, &["remove", "ci"]);
    assert!(elsewhere.unwrap_err().contains("lists no identity ci"));
    identities(&dir, &["remove", "ci", "--file", team]).unwrap();
    assert!(key_comments(&dir, "ci").is_empty());
    let stray = dir.join("stray.toml");
    std::fs::write(&stray, "").unwrap();
    let not_ours = identities(
        &dir,
        &[
            "add",
            "ci",
            "--key",
            KEY_1,
            "--file",
            stray.to_str().unwrap(),
        ],
    );
    assert!(not_ours.unwrap_err().contains("nor a file it includes"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn identities_remove_takes_one_key_out_by_its_line_or_its_fingerprint() {
    let dir = identities_dir("remove-key");
    identities(&dir, &["add", "dev", "--key", KEY_1, "--key", KEY_2]).unwrap();
    // By its line, whatever comment the line has.
    let other_comment = KEY_1.replace(" one", " another name");
    identities(&dir, &["remove", "dev", "--key", &other_comment]).unwrap();
    assert_eq!(key_comments(&dir, "dev"), ["two"]);
    let gone = identities(&dir, &["remove", "dev", "--key", KEY_1]);
    assert!(gone.unwrap_err().contains("writes no such key out"));
    // By its fingerprint.
    let key = ssh_key::PublicKey::from_openssh(KEY_2).unwrap();
    let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    assert!(fingerprint.starts_with("SHA256:"));
    identities(&dir, &["remove", "dev", "--key", &fingerprint]).unwrap();
    // The identity is left, with no keys.
    assert!(key_comments(&dir, "dev").is_empty());
    let loaded = gr_config_loader::load(&dir.join("config.toml")).unwrap();
    assert_eq!(loaded.config.identities.len(), 1);
    assert!(identities(&dir, &["remove", "dev", "--key", "nonsense"]).is_err());
    identities(&dir, &["remove", "dev"]).unwrap();
    let loaded = gr_config_loader::load(&dir.join("config.toml")).unwrap();
    assert!(loaded.config.identities.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn identities_commands_read_keys_from_standard_input() {
    let dir = identities_dir("stdin");
    // As a file of keys is read: a key to a line, with comments and empty lines left out.
    let keys = format!("# from a script\n{KEY_1}\n\n{KEY_2}\n");
    identities_with(&dir, &["add", "dev", "--key-file", "-"], &keys).unwrap();
    assert_eq!(key_comments(&dir, "dev"), ["one", "two"]);
    identities_with(&dir, &["set", "dev", "--key-file", "-"], KEY_2).unwrap();
    assert_eq!(key_comments(&dir, "dev"), ["two"]);
    // With a key given as it is, that one comes first.
    identities_with(
        &dir,
        &["set", "dev", "--key", KEY_1, "--key-file", "-"],
        KEY_2,
    )
    .unwrap();
    assert_eq!(key_comments(&dir, "dev"), ["one", "two"]);

    // What comes in holds a key, and each line of it is one, or nothing is done.
    let none = identities_with(&dir, &["add", "ci", "--key-file", "-"], "");
    assert!(none.unwrap_err().contains("stdin: no public key in it"));
    let no_key = identities_with(&dir, &["add", "ci", "--key-file", "-"], "nonsense\n");
    assert!(no_key.unwrap_err().contains("stdin: line 1"));
    assert!(key_comments(&dir, "ci").is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The reflector serves when it is told to, and not for being started: with no subcommand
/// the help is printed, and no other option stands in for one.
#[test]
fn a_command_line_with_no_subcommand_serves_nothing() {
    let parse = |args: &[&str]| <super::Cli as clap::Parser>::try_parse_from(args.iter().copied());
    let bare = parse(&["git-reflector"]).unwrap_err();
    assert_eq!(
        bare.kind(),
        clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    );
    assert!(bare.to_string().contains("Usage:"), "{bare}");
    let with_options = parse(&["git-reflector", "--config", "config.toml"]).unwrap_err();
    assert_eq!(
        with_options.kind(),
        clap::error::ErrorKind::MissingSubcommand
    );
    let serve = parse(&["git-reflector", "--config", "config.toml", "serve"]).unwrap();
    assert!(matches!(
        serve.command,
        super::Subcommand::Serve { listen: None }
    ));
}

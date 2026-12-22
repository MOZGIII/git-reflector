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
        "{} is not what this binary serves; run `GR_UPDATE_OPENAPI=true cargo test -p \
         git-reflector` to write it anew, and look at what changed",
        path.display()
    );
}

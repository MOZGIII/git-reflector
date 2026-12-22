//! Tests of the endpoint, on whichever platform they run.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A place for an endpoint of its own, named after the test. The name is kept short: a Unix
/// socket's path has to fit in about a hundred bytes, of which the temporary directory of macOS
/// takes half.
fn place(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("gr-cs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("nested").join("control.sock")
}

#[tokio::test(flavor = "multi_thread")]
async fn both_ends_meet_at_the_same_place() {
    let path = place("meet");
    let mut listener = super::Listener::bind(&path).await.unwrap();
    let serving = tokio::spawn(async move {
        // Two clients, one after the other.
        for _ in 0..2 {
            let mut stream = listener.accept().await;
            let mut asked = [0_u8; 4];
            stream.read_exact(&mut asked).await.unwrap();
            assert_eq!(&asked, b"ping");
            stream.write_all(b"pong").await.unwrap();
        }
        listener
    });
    for _ in 0..2 {
        let mut stream = super::connect(&path).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut answer = [0_u8; 4];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"pong");
    }
    let listener = serving.await.unwrap();

    // While it is listened on, the endpoint is in use.
    assert!(matches!(
        super::Listener::bind(&path).await,
        Err(super::BindError::InUse(_))
    ));
    drop(listener);
    super::remove(&path).unwrap();
    assert!(super::connect(&path).await.is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn a_socket_is_its_users_alone_and_one_left_behind_is_taken_over() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = place("modes");
    let listener = super::Listener::bind(&path).await.unwrap();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    // The directory that was missing was made for the user alone.
    assert_eq!(mode(path.parent().unwrap()), 0o700);

    // The listener is gone and its file is still there, as after a crash.
    drop(listener);
    assert!(path.exists());
    let again = super::Listener::bind(&path).await.unwrap();
    drop(again);
    super::remove(&path).unwrap();
    assert!(!path.exists());

    // A file that is no socket is nobody's leftover: it stays, whatever is asked of the path.
    std::fs::write(&path, "kept").unwrap();
    assert!(matches!(
        super::Listener::bind(&path).await,
        Err(super::BindError::NotASocket(_))
    ));
    super::remove(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
    // A link is no socket either, and what it leads to is left alone.
    let target = path.with_file_name("target");
    std::fs::write(&target, "kept").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(matches!(
        super::Listener::bind(&path).await,
        Err(super::BindError::NotASocket(_))
    ));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
    let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn a_socket_handed_down_serves_the_reflectors_user() {
    let path = place("handed-down");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Made at one path and moved to another, as launchd does: the path the socket knows of
    // itself then leads nowhere, and the socket is served on all the same.
    let made_at = path.with_file_name("made.sock");
    let made = std::os::unix::net::UnixListener::bind(&made_at).unwrap();
    std::fs::rename(&made_at, &path).unwrap();
    let mut listener = super::Listener::from_handed_down(made).unwrap();
    let serving = tokio::spawn(async move {
        let mut stream = listener.accept().await;
        stream.write_all(b"pong").await.unwrap();
    });
    let mut stream = super::connect(&path).await.unwrap();
    let mut answer = [0_u8; 4];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"pong");
    serving.await.unwrap();
    let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

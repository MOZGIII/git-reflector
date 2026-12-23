//! The sockets launchd listens on for a job and hands it when asked: the ones under `Sockets`
//! in the job's property list, each by its name there.
//!
//! launchd hands them over as bare descriptor numbers. This crate is where the project's
//! `unsafe` for taking ownership of them lives, behind a function that is safe to call.

#![cfg(target_os = "macos")]

use std::os::fd::FromRawFd as _;

/// The sockets launchd has under a name couldn't be taken.
#[derive(Debug, thiserror::Error)]
#[error("taking the sockets launchd has as {name:?}: {error}")]
pub struct ActivateError {
    /// What the sockets were asked for as: their name in the job's `Sockets`.
    pub name: String,

    /// What launchd answered.
    pub error: raunch::Error,
}

/// Takes the sockets launchd listens on for this process under `name`. There are none if
/// launchd didn't start this process, or its job has no sockets of that name. A name's
/// sockets are handed over once: asking again is an error.
#[expect(
    unsafe_code,
    reason = "launchd hands descriptors over as bare numbers, and taking one over is unsafe"
)]
pub fn activate(name: &str) -> Result<Vec<std::os::fd::OwnedFd>, ActivateError> {
    let descriptors = match raunch::activate_socket(name) {
        Ok(descriptors) => descriptors,
        Err(raunch::Error::NotManaged | raunch::Error::NotInPlist) => return Ok(Vec::new()),
        Err(error) => {
            return Err(ActivateError {
                name: name.to_owned(),
                error,
            });
        }
    };
    let sockets = descriptors.into_iter().map(|descriptor| {
        // SAFETY: launchd made the descriptor for this process and hands it over once, a
        // second request for the name being refused, so it is open and nothing else owns it.
        unsafe { std::os::fd::OwnedFd::from_raw_fd(descriptor) }
    });
    Ok(sockets.collect())
}

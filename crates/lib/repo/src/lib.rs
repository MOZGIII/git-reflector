//! Repository URLs in the forms git remotes use (`user@host:path` and
//! `ssh://user@host[:port]/path`), and patterns over them.

mod address;
pub mod glob;
mod pattern;
mod url;

pub use self::address::{DEFAULT_PORT, Host, ParseAddressError, Root, User};
pub use self::pattern::{
    MatchOptions, ParsePatternError, PathPattern, Pattern, RootMatching, SegmentGlob,
};
pub use self::url::{ParseUrlError, Path, Url};

//! Repository URLs in the forms git remotes use (`user@host:path` and
//! `ssh://user@host[:port]/path`), and patterns over them.

mod address;
pub mod glob;
mod pattern;
mod prefix;
mod selector;
mod url;

pub use self::address::{
    Address, DEFAULT_PORT, Host, ParseAddressError, ParseHostError, Root, User,
};
pub use self::pattern::{
    GitSuffix, LeadingSlash, MatchOptions, ParsePatternError, PathPattern, Pattern, SegmentGlob,
};
pub use self::prefix::{ParseUrlPrefixError, UrlPrefix};
pub use self::selector::{HostSelector, ParseHostSelectorError};
pub use self::url::{ParsePathError, ParseUrlError, Path, Url};

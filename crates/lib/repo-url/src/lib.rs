//! Repository URLs in the forms git remotes use (`user@host:path` and
//! `ssh://user@host[:port]/path`), and patterns over them.

pub mod address;
pub mod glob;
pub mod host_selector;
pub mod pattern;
pub mod prefix;
pub mod url;

pub use self::address::Address;
pub use self::host_selector::HostSelector;
pub use self::pattern::Pattern;
pub use self::prefix::Prefix;
pub use self::url::Url;

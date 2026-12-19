//! Repository URLs in the forms git remotes use (`user@host:path` and
//! `ssh://user@host[:port]/path`), and patterns over them.

pub mod address;
pub mod glob;
pub mod host_selector;
pub mod url;
pub mod url_pattern;
pub mod url_prefix;

pub use self::address::Address;
pub use self::host_selector::HostSelector;
pub use self::url::Url;
pub use self::url_pattern::UrlPattern;
pub use self::url_prefix::UrlPrefix;

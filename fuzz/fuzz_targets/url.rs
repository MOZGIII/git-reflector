//! URL and pattern parsing on any text: nothing panics, and an accepted URL parses the same
//! again from its printed form.

#![no_main]

libfuzzer_sys::fuzz_target!(|text: &str| {
    if let Ok(url) = text.parse::<gr_repo::Url>() {
        let again: gr_repo::Url = url.to_string().parse().unwrap();
        assert_eq!(again.address, url.address);
        assert_eq!(again.path, url.path);
        if let Ok(pattern) = url.to_string().parse::<gr_repo::Pattern>() {
            assert!(pattern.matches(&again, gr_repo::MatchOptions::default()));
        }
    }
    let _ = text.parse::<gr_repo::Pattern>();
    let _ = text.parse::<gr_repo::UrlPrefix>();
    let _ = text.parse::<gr_repo::HostSelector>();
});

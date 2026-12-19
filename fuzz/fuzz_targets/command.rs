//! The command parser on any text: nothing panics, and an accepted command's path holds nothing
//! a shell or git would read specially.

#![no_main]

libfuzzer_sys::fuzz_target!(|text: &str| {
    if let Ok(command) = text.parse::<gr_server::Command>() {
        let path = command.path.as_str();
        assert!(!path.is_empty());
        assert!(!path.contains(|c: char| c.is_control() || matches!(c, '\'' | '"' | '\\' | ' ')));
    }
});

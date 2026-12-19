//! Configuration loading on any text, in the format the input's first byte picks: nothing
//! panics.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&format, text)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let name = match format % 3 {
        0 => "config.toml",
        1 => "config.yaml",
        _ => "config.jsonc",
    };
    let _ = gr_config_loader::load_text(&std::path::Path::new("/c").join(name), text);
});

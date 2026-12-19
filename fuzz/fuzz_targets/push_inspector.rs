//! The push inspector on any bytes, fed in pieces whose sizes the input's first bytes give:
//! nothing panics, and the outcome is the same as fed whole.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&cuts, input)) = data.split_first() else {
        return;
    };
    let rules = gr_policy::PushRules {
        refs: gr_policy::RefFilter::Matching(
            vec!["refs/heads/agent/*".to_owned()].try_into().unwrap(),
        ),
        allow_delete: false,
    };
    let whole = gr_push::Inspector::default().feed(input, &rules);

    let mut inspector = gr_push::Inspector::default();
    let step = usize::from(cuts % 16) + 1;
    let mut out = Vec::new();
    let mut refused = None;
    for piece in input.chunks(step) {
        match inspector.feed(piece, &rules) {
            Ok(chunk) => out.extend(chunk),
            Err(error) => {
                refused = Some(error);
                break;
            }
        }
    }
    match (whole, refused) {
        (Ok(whole), None) => assert_eq!(whole, out),
        (Err(whole), Some(cut)) => assert_eq!(whole, cut),
        (whole, cut) => panic!("fed whole: {whole:?}; fed in pieces: {cut:?}"),
    }
});

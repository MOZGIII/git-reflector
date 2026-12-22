//! Properties of the push inspector, over generated inputs.

/// Rules that allow `refs/heads/agent/*` only.
fn rules() -> gr_policy::access::PushRules {
    let refs = gr_policy::access::RefFilter::Matching(
        vec!["refs/heads/agent/*".parse().unwrap()]
            .try_into()
            .unwrap(),
    );
    let rule = gr_policy::access::PushRule {
        refs,
        pushes: gr_policy::access::Pushes::Allowed(
            gr_policy::access::Changes::new(true, true, false).unwrap(),
        ),
    };
    gr_policy::access::PushRules(vec![rule].try_into().unwrap())
}

/// A pkt-line holding `payload`.
fn pkt(payload: &str) -> Vec<u8> {
    let mut line = format!("{:04x}", payload.len() + 4).into_bytes();
    line.extend_from_slice(payload.as_bytes());
    line
}

/// Payloads command lists are made of.
const PAYLOADS: [&str; 10] = [
    "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/agent/x\0report-status\n",
    "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/agent/y\n",
    "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/main\n",
    "shallow 1111111111111111111111111111111111111111\n",
    "push-cert\0report-status\n",
    "certificate version 0.1\n",
    "\n",
    "-----BEGIN SSH SIGNATURE-----\n",
    "push-cert-end\n",
    "garbage\n",
];

/// The outcome of inspecting `input`: what went through, which refs were read, and the error
/// if it was refused.
type Outcome = (Vec<u8>, Vec<String>, Option<gr_git_push_inspection::Error>);

/// Inspects `input` fed in pieces cut at `cuts`.
fn inspect(input: &[u8], cuts: &[usize]) -> Outcome {
    let mut inspector = gr_git_push_inspection::Inspector::default();
    let rules = rules();
    let mut out = Vec::new();
    let mut at = 0;
    let mut ends: Vec<usize> = cuts.iter().map(|cut| cut % (input.len() + 1)).collect();
    ends.sort_unstable();
    ends.push(input.len());
    for end in ends {
        let end = end.max(at);
        match inspector.feed(&input[at..end], &rules) {
            Ok(chunk) => out.extend(chunk),
            Err(error) => {
                let refs = inspector.refs().iter().map(ToString::to_string).collect();
                return (out, refs, Some(error));
            }
        }
        at = end;
    }
    let refs = inspector.refs().iter().map(ToString::to_string).collect();
    (out, refs, None)
}

proptest::proptest! {
    #[test]
    fn any_bytes_are_safe(input in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400)) {
        let _ = gr_git_push_inspection::Inspector::default().feed(&input, &rules());
    }

    #[test]
    fn the_outcome_is_the_same_however_the_input_is_cut(
        lines in proptest::collection::vec(0..PAYLOADS.len(), 0..10),
        rest in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20),
        cuts in proptest::collection::vec(proptest::prelude::any::<usize>(), 0..12),
    ) {
        let mut input: Vec<u8> = lines.iter().flat_map(|&i| pkt(PAYLOADS[i])).collect();
        input.extend_from_slice(b"0000");
        input.extend_from_slice(&rest);
        let whole = inspect(&input, &[]);
        let cut = inspect(&input, &cuts);
        proptest::prop_assert_eq!(cut, whole);
    }
}

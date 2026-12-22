//! Shell-style globs without character classes: `*` matches any run of characters, `/`
//! included, and `?` matches one character.

/// Whether letters must match in case.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Case {
    /// `A` and `a` are different.
    Sensitive,

    /// `A` and `a` are the same; only ASCII letters fold. The default: where case does count,
    /// this only makes two names that differ by it share their rules, and where it doesn't,
    /// the other would let one spelling past the rules for another.
    #[default]
    Insensitive,
}

/// Whether `text` matches `pattern`.
pub fn matches(pattern: &str, text: &str, case: Case) -> bool {
    let eq = |a: char, b: char| match case {
        Case::Sensitive => a == b,
        Case::Insensitive => a.eq_ignore_ascii_case(&b),
    };
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    // The last `*` seen, and the text position its current match ends at.
    let mut backtrack: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                backtrack = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || eq(c, t[ti]) => {
                pi += 1;
                ti += 1;
            }
            _ => match backtrack {
                Some((star, end)) => {
                    pi = star + 1;
                    ti = end + 1;
                    backtrack = Some((star, end + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::Case::{Insensitive, Sensitive};

    #[test]
    fn stars_and_questions() {
        assert!(super::matches(
            "refs/heads/agent/*",
            "refs/heads/agent/a/b",
            Sensitive
        ));
        assert!(!super::matches(
            "refs/heads/agent/*",
            "refs/heads/main",
            Sensitive
        ));
        assert!(super::matches("v?.*", "v1.2", Sensitive));
        assert!(super::matches("*", "", Sensitive));
        assert!(super::matches("a*b*c", "aXbYbZc", Sensitive));
        assert!(!super::matches("a*b*c", "aXbYbZ", Sensitive));
        assert!(!super::matches("?", "", Sensitive));
    }

    #[test]
    fn case() {
        assert!(!super::matches("Main", "main", Sensitive));
        assert!(super::matches("Ma?n*", "mAIN-x", Insensitive));
    }
}

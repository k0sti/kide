//! Merging and comparing the text of snapshots (§5.10).

use super::{Clash, hunks, lines, merge3_with};

/// `merge3` for code (§5.10): changes that overlap or touch are a clash,
/// marked in the text; also returns how many there are. Without a base,
/// different texts always clash, also if one is empty.
pub(crate) fn merge3_marked(base: Option<&[u8]>, a: &[u8], b: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut m = Marked(0);
    let mut out = merge3_with(base.unwrap_or_default(), a, b, &mut m)?;
    if base.is_none() && m.0 == 0 && a != b {
        let [a, b] = [a, b].map(|t| match t.is_empty() || t.ends_with(b"\n") {
            true => t.to_vec(),
            false => [t, b"\n"].concat(),
        });
        out.clear();
        m.write(b"", &a, &b, &mut out);
    }
    Some((out, m.0))
}

/// Both versions and the base's between markers, counted.
struct Marked(usize);

impl Clash for Marked {
    const TOUCH: bool = true;
    fn write(&mut self, base: &[u8], a: &[u8], b: &[u8], out: &mut Vec<u8>) {
        self.0 += 1;
        let parts: [&[u8]; 7] = [
            b"<<<<<<< ours\n",
            a,
            b"||||||| base\n",
            base,
            b"=======\n",
            b,
            b">>>>>>> theirs\n",
        ];
        out.extend(parts.concat());
    }
}

/// The changes from `a` to `b` as unified-diff hunks with three lines of
/// context; `None` if they differ too much.
pub(crate) fn unified(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    const CONTEXT: usize = 3;
    let (la, lb) = (lines(a), lines(b));
    let all = hunks(&la, &lb)?;
    let mut out = Vec::new();
    let mut put = |sign: u8, line: &[u8]| {
        out.push(sign);
        out.extend(line);
        if !line.ends_with(b"\n") {
            out.extend(b"\n\\ No newline at end of file\n");
        }
    };
    for hs in all.chunk_by(|h, g| g.o.0 - h.o.1 <= 2 * CONTEXT) {
        // `chunk_by` gives no empty groups; lines outside hunks are common.
        let (first, last) = (hs[0], hs[hs.len() - 1]);
        let before = first.o.0.min(CONTEXT);
        let after = (la.len() - last.o.1).min(CONTEXT);
        let range = |from: usize, to: usize| {
            let (from, to) = (from - before, to + after);
            match to - from {
                0 => format!("{from},0"),
                n => format!("{},{n}", from + 1),
            }
        };
        let (ra, rb) = (range(first.o.0, last.o.1), range(first.x.0, last.x.1));
        put(b'@', format!("@ -{ra} +{rb} @@\n").as_bytes());
        let mut at = first.o.0 - before;
        for h in hs {
            la[at..h.o.0].iter().for_each(|l| put(b' ', l));
            la[h.o.0..h.o.1].iter().for_each(|l| put(b'-', l));
            lb[h.x.0..h.x.1].iter().for_each(|l| put(b'+', l));
            at = h.o.1;
        }
        la[at..at + after].iter().for_each(|l| put(b' ', l));
    }
    Some(out)
}

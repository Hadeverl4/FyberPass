use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct GenOptions {
    pub length: usize,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self { length: 20, upper: true, digits: true, symbols: true }
    }
}

// Look-alike characters (l, I, O, 0, 1) are left out.
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?.:";

/// Uniform index below `n` (1 <= n <= 256), by rejection sampling.
fn below(n: usize) -> usize {
    let limit = 256 - 256 % n;
    let mut b = [0u8; 1];
    loop {
        getrandom::fill(&mut b).expect("system RNG failed");
        if (b[0] as usize) < limit {
            return b[0] as usize % n;
        }
    }
}

/// Random password containing at least one character of every enabled class.
pub fn password(o: GenOptions) -> Zeroizing<String> {
    let mut classes = vec![LOWER];
    if o.upper {
        classes.push(UPPER);
    }
    if o.digits {
        classes.push(DIGITS);
    }
    if o.symbols {
        classes.push(SYMBOLS);
    }
    let len = o.length.clamp(8, 128);
    let all: Vec<u8> = classes.concat();
    // Redrawing until every class appears keeps the result uniform over the
    // accepted set, unlike forcing characters into fixed positions.
    loop {
        let mut s = Zeroizing::new(String::with_capacity(len));
        for _ in 0..len {
            s.push(all[below(all.len())] as char);
        }
        if classes.iter().all(|c| s.bytes().any(|b| c.contains(&b))) {
            return s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_classes() {
        for _ in 0..200 {
            let p = password(GenOptions { length: 8, ..Default::default() });
            assert_eq!(p.len(), 8);
            assert!(p.bytes().any(|b| SYMBOLS.contains(&b)));
            assert!(p.bytes().any(|b| DIGITS.contains(&b)));
        }
        let p = password(GenOptions { length: 30, upper: false, digits: false, symbols: false });
        assert!(p.bytes().all(|b| LOWER.contains(&b)));
    }
}

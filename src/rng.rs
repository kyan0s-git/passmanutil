//! Cryptographically secure randomness from the operating system CSPRNG.
//!
//! Every random value in the program (salts, nonces, IDs, generated
//! passwords, shred patterns) comes from here.

/// Fill `buf` with OS randomness. Aborts the process if the OS CSPRNG is
/// unavailable: continuing without secure randomness would silently produce
/// weak keys or passwords, which is worse than stopping.
pub fn fill(buf: &mut [u8]) {
    if let Err(e) = getrandom::fill(buf) {
        eprintln!("fatal: operating system random number generator failed: {e}");
        std::process::abort();
    }
}

/// Uniformly random integer in `0..n` using rejection sampling (no modulo bias).
pub fn below(n: u64) -> u64 {
    assert!(n > 0, "rng::below called with n = 0");
    if n == 1 {
        return 0;
    }
    // Largest multiple of n that fits in u64; reject values at or above it.
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let mut b = [0u8; 8];
        fill(&mut b);
        let v = u64::from_le_bytes(b);
        if v < zone {
            return v % n;
        }
    }
}

/// Pick a uniformly random element.
pub fn choose<T: Copy>(items: &[T]) -> T {
    items[below(items.len() as u64) as usize]
}

/// Fisher–Yates shuffle using the secure RNG.
pub fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = below((i + 1) as u64) as usize;
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_in_range() {
        for n in [1u64, 2, 3, 7, 10, 62, 94, 7776] {
            for _ in 0..200 {
                assert!(below(n) < n);
            }
        }
    }

    #[test]
    fn below_roughly_uniform() {
        let mut counts = [0u32; 6];
        for _ in 0..60_000 {
            counts[below(6) as usize] += 1;
        }
        for c in counts {
            assert!((9_000..11_000).contains(&c), "skewed distribution: {counts:?}");
        }
    }
}

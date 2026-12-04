//! Which chunks have arrived, stored compactly and exchanged as `[start, end)` ranges.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bitmap {
    len: u64,
    words: Vec<u64>,
    count: u64,
}

impl Bitmap {
    pub fn new(len: u64) -> Self {
        Self {
            len,
            words: vec![0; len.div_ceil(64) as usize],
            count: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn is_complete(&self) -> bool {
        self.count == self.len
    }

    pub fn get(&self, i: u64) -> bool {
        i < self.len && self.words[(i / 64) as usize] & (1 << (i % 64)) != 0
    }

    /// Marks chunk `i`; returns true if it was not set before.
    pub fn set(&mut self, i: u64) -> bool {
        assert!(i < self.len, "chunk index out of range");
        let w = &mut self.words[(i / 64) as usize];
        let bit = 1u64 << (i % 64);
        if *w & bit != 0 {
            return false;
        }
        *w |= bit;
        self.count += 1;
        true
    }

    /// Set chunks as `[start, end)` ranges.
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.len {
            if self.get(i) {
                let start = i;
                while i < self.len && self.get(i) {
                    i += 1;
                }
                out.push((start, i));
            } else {
                i += 1;
            }
        }
        out
    }

    pub fn from_ranges(len: u64, ranges: &[(u64, u64)]) -> Self {
        let mut b = Self::new(len);
        for &(s, e) in ranges {
            for i in s..e.min(len) {
                b.set(i);
            }
        }
        b
    }

    /// Chunks still missing, in order.
    pub fn missing(&self) -> Vec<u64> {
        (0..self.len).filter(|&i| !self.get(i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_count_and_ranges() {
        let mut b = Bitmap::new(130);
        assert!(b.set(0) && b.set(1) && b.set(64) && b.set(129));
        assert!(!b.set(1), "setting twice is a no-op");
        assert_eq!(b.count(), 4);
        assert_eq!(b.ranges(), vec![(0, 2), (64, 65), (129, 130)]);
        let back = Bitmap::from_ranges(130, &b.ranges());
        assert_eq!(back, b);
        assert_eq!(back.missing().len(), 126);
    }

    #[test]
    fn complete() {
        let mut b = Bitmap::new(3);
        assert!(!b.is_complete());
        (0..3).for_each(|i| {
            b.set(i);
        });
        assert!(b.is_complete());
        assert!(Bitmap::new(0).is_complete());
    }
}

//! A fast hasher for maps keyed by what Docker and the kernel hand out.

/// `FxHash`, as rustc uses it: a fast hasher for maps of container addresses, MACs and
/// bridge ports, built or looked up for every source on every update. Docker and the kernel
/// give them out: nobody picks them to collide.
#[derive(Debug, Default, Clone, Copy)]
pub struct FxHasher(u64);

impl FxHasher {
    const fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl std::hash::Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0; 8];
            if let Some(start) = word.get_mut(..chunk.len()) {
                start.copy_from_slice(chunk);
            }
            self.add(u64::from_le_bytes(word));
        }
    }

    fn write_u8(&mut self, value: u8) {
        self.add(u64::from(value));
    }

    fn write_u32(&mut self, value: u32) {
        self.add(u64::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }

    /// Rotated, as rustc-hash 2 does: after the last multiply, the low bits depend only on the
    /// low bits of what was hashed (an IPv4 address's first octets), and the table picks the
    /// bucket from the low bits.
    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }
}

pub type FastHash = std::hash::BuildHasherDefault<FxHasher>;

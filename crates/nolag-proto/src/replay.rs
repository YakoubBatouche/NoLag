/// Bounded replay protection for a single packet-number space.
/// Sequence numbers are compared using wrapping arithmetic, so one u32 wrap is safe
/// as long as no valid packet is delayed by 2^31 or more sequence numbers.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u32,
    bitmap: u128,
    initialized: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { highest: 0, bitmap: 0, initialized: false }
    }
}

impl ReplayWindow {
    pub const WIDTH: u32 = 128;

    /// Returns true exactly once for each sequence number inside the moving window.
    pub fn accept(&mut self, sequence: u32) -> bool {
        if !self.initialized {
            self.highest = sequence;
            self.bitmap = 1;
            self.initialized = true;
            return true;
        }

        let ahead = sequence.wrapping_sub(self.highest) as i32;
        if ahead > 0 {
            let shift = ahead as u32;
            self.bitmap = if shift >= Self::WIDTH { 1 } else { (self.bitmap << shift) | 1 };
            self.highest = sequence;
            return true;
        }

        let behind = self.highest.wrapping_sub(sequence);
        if behind >= Self::WIDTH {
            return false;
        }
        let mask = 1_u128 << behind;
        if self.bitmap & mask != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }

    pub fn highest(&self) -> Option<u32> {
        self.initialized.then_some(self.highest)
    }
}

#[cfg(test)]
mod tests {
    use super::ReplayWindow;

    #[test]
    fn accepts_out_of_order_once_and_rejects_replays() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(10));
        assert!(window.accept(12));
        assert!(window.accept(11));
        assert!(!window.accept(11));
        assert!(!window.accept(10));
        assert!(window.accept(13));
    }

    #[test]
    fn rejects_packets_older_than_window() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(1000));
        assert!(window.accept(1128));
        assert!(!window.accept(1000));
    }

    #[test]
    fn supports_u32_wraparound() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(u32::MAX - 1));
        assert!(window.accept(u32::MAX));
        assert!(window.accept(0));
        assert!(window.accept(1));
        assert!(!window.accept(u32::MAX));
    }
}

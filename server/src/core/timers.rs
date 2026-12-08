//! Millisecond timer wheel (v2 architecture spec §4 hook 6).
//!
//! O(log N) schedule and O(log N) / O(1)-root removable cancel via a slab-indexed min-heap so
//! cancelled timers never accumulate as zombies (used by M3 DNS flights).

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimerKind {
    DnsFlight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimerEntry {
    pub kind: TimerKind,
    pub idx: u32,
    pub gen: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerHandle {
    pub idx: u32,
    pub gen: u32,
}

pub const NIL_TIMER: TimerHandle = TimerHandle { idx: u32::MAX, gen: 0 };

const HEAP_NONE: u32 = u32::MAX;

struct TimerSlot {
    deadline_ms: u64,
    entry: TimerEntry,
    heap_pos: u32,
    gen: u32,
}

pub struct TimerWheel {
    slots: Vec<TimerSlot>,
    free: Vec<u32>,
    heap: Vec<u32>,
}

impl TimerWheel {
    pub fn new() -> Self {
        Self { slots: Vec::new(), free: Vec::new(), heap: Vec::new() }
    }

    #[inline]
    fn key_at(&self, slot_idx: u32) -> (u64, TimerEntry) {
        let s = &self.slots[slot_idx as usize];
        (s.deadline_ms, s.entry)
    }

    #[inline]
    fn sift_up(&mut self, mut pos: usize) {
        let idx = self.heap[pos];
        let key = self.key_at(idx);
        while pos > 0 {
            let parent = (pos - 1) >> 1;
            let pidx = self.heap[parent];
            if key >= self.key_at(pidx) {
                break;
            }
            self.heap[pos] = pidx;
            self.slots[pidx as usize].heap_pos = pos as u32;
            pos = parent;
        }
        self.heap[pos] = idx;
        self.slots[idx as usize].heap_pos = pos as u32;
    }

    #[inline]
    fn sift_down(&mut self, mut pos: usize) {
        let n = self.heap.len();
        let idx = self.heap[pos];
        let key = self.key_at(idx);
        loop {
            let left = (pos << 1) + 1;
            if left >= n {
                break;
            }
            let right = left + 1;
            let mut best = left;
            if right < n && self.key_at(self.heap[right]) < self.key_at(self.heap[left]) {
                best = right;
            }
            let bidx = self.heap[best];
            if key <= self.key_at(bidx) {
                break;
            }
            self.heap[pos] = bidx;
            self.slots[bidx as usize].heap_pos = pos as u32;
            pos = best;
        }
        self.heap[pos] = idx;
        self.slots[idx as usize].heap_pos = pos as u32;
    }

    #[inline]
    pub fn schedule(&mut self, deadline_ms: u64, entry: TimerEntry) -> TimerHandle {
        let pos = self.heap.len() as u32;
        let (idx, gen) = if let Some(i) = self.free.pop() {
            let slot = &mut self.slots[i as usize];
            let g = slot.gen.wrapping_add(1).max(1);
            *slot = TimerSlot { deadline_ms, entry, heap_pos: pos, gen: g };
            (i, g)
        } else {
            let i = self.slots.len() as u32;
            self.slots.push(TimerSlot { deadline_ms, entry, heap_pos: pos, gen: 1 });
            (i, 1)
        };
        self.heap.push(idx);
        self.sift_up(pos as usize);
        TimerHandle { idx, gen }
    }

    fn remove_at(&mut self, pos: usize) -> TimerEntry {
        let idx = self.heap[pos];
        let entry = self.slots[idx as usize].entry;
        let slot = &mut self.slots[idx as usize];
        slot.heap_pos = HEAP_NONE;
        slot.gen = slot.gen.wrapping_add(1).max(1);
        self.free.push(idx);
        let last_idx = self.heap.pop().unwrap();
        if pos < self.heap.len() {
            self.heap[pos] = last_idx;
            self.slots[last_idx as usize].heap_pos = pos as u32;
            self.sift_up(pos);
            let cur = self.slots[last_idx as usize].heap_pos as usize;
            self.sift_down(cur);
        }
        entry
    }

    #[inline]
    pub fn cancel(&mut self, handle: TimerHandle) -> bool {
        if handle == NIL_TIMER {
            return false;
        }
        let Some(slot) = self.slots.get(handle.idx as usize) else { return false };
        let pos = slot.heap_pos;
        if pos == HEAP_NONE || slot.gen != handle.gen {
            return false;
        }
        self.remove_at(pos as usize);
        true
    }

    #[inline] pub fn next_deadline_ms(&self) -> Option<u64> { self.heap.first().map(|&idx| self.slots[idx as usize].deadline_ms) }

    pub fn drain_expired(&mut self, now_ms: u64, out: &mut Vec<TimerEntry>) {
        while let Some(&idx) = self.heap.first() {
            if self.slots[idx as usize].deadline_ms > now_ms {
                break;
            }
            out.push(self.remove_at(0));
        }
    }

    #[cfg(test)]
    #[inline] pub fn len(&self) -> usize { self.heap.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.heap.is_empty() }
}
impl Default for TimerWheel { fn default() -> Self { Self::new() } }

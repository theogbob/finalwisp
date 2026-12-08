//! Capped per-worker 32 KiB `BlockPool` and 12-byte `BlockChain` (v2 architecture spec §2.3).
//!
//! - `alloc() -> Option<BlockId>` is strictly fallible so memory caps act as clean backpressure.
//! - Reserves 1 dedicated turn-buffer block (`turn_block()`) so turn-end coalescing can never
//!   deadlock when the general pool reaches its cap.
//! - Idle connections hold `BlockChain::EMPTY` (12 bytes inline, 0 heap bytes).

use std::io;
use std::os::unix::io::RawFd;

use crate::io::sock;

pub const BLOCK_SIZE: usize = 32 * 1024;
pub const NIL_BLK: u32 = u32::MAX;
pub const POOL_IDLE_FLOOR: usize = 16;
pub const POOL_IDLE_MAX: usize = 128;
/// Blocks reserved exclusively for control frames (CONTINUE/CLOSE/PONG/101) so data queues
/// on one connection can never disconnect unrelated clients when the pool fills.
pub const CTRL_RESERVE_BLOCKS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct BlockId(pub u32);

pub struct PoolBlock {
    pub data: Box<[u8; BLOCK_SIZE]>,
    pub head: u32,
    pub len: u32,
    pub next: u32,
}

impl PoolBlock {
    fn new_zeroed() -> Self {
        Self { data: vec![0u8; BLOCK_SIZE].into_boxed_slice().try_into().unwrap(), head: 0, len: 0, next: NIL_BLK }
    }
    #[inline] pub fn readable(&self) -> &[u8] { &self.data[self.head as usize..self.len as usize] }
    #[inline] pub fn free_space(&self) -> usize { BLOCK_SIZE - self.len as usize }
    #[inline] pub fn reset(&mut self) { self.head = 0; self.len = 0; self.next = NIL_BLK; }
}

pub struct BlockPool {
    slots: Vec<Option<PoolBlock>>,
    free_slots: Vec<u32>,
    idle_blocks: Vec<u32>,
    live_blocks: usize,
    cap_blocks: usize,
    data_cap_blocks: usize,
    turn_block: PoolBlock,
}

impl BlockPool {
    pub fn new(cap_blocks: usize) -> Self {
        let cap = cap_blocks.max(1);
        let reserve = if cap > CTRL_RESERVE_BLOCKS * 2 { CTRL_RESERVE_BLOCKS } else { 0 };
        Self {
            slots: Vec::with_capacity(cap.min(64)),
            free_slots: Vec::new(),
            idle_blocks: Vec::with_capacity(POOL_IDLE_MAX.min(cap)),
            live_blocks: 0,
            cap_blocks: cap,
            data_cap_blocks: cap - reserve,
            turn_block: PoolBlock::new_zeroed(),
        }
    }

    /// Reserved 32 KiB turn-buffer block (never subject to general pool exhaustion).
    #[inline] pub fn turn_block_mut(&mut self) -> &mut PoolBlock { &mut self.turn_block }
    #[inline] pub fn live_blocks(&self) -> usize { self.live_blocks }
    #[inline] pub fn cap_blocks(&self) -> usize { self.cap_blocks }
    #[inline] pub fn data_cap_blocks(&self) -> usize { self.data_cap_blocks }
    #[inline] pub fn alloc(&mut self) -> Option<BlockId> { self.alloc_under(self.data_cap_blocks) }
    #[inline] pub fn alloc_ctrl(&mut self) -> Option<BlockId> { self.alloc_under(self.cap_blocks) }

    #[inline]
    fn alloc_under(&mut self, limit: usize) -> Option<BlockId> {
        if self.live_blocks >= limit {
            return None;
        }
        if let Some(id) = self.idle_blocks.pop() {
            let b = self.slots[id as usize].as_mut().unwrap();
            b.reset();
            self.live_blocks += 1;
            return Some(BlockId(id));
        }
        let blk = PoolBlock::new_zeroed();
        let id = if let Some(id) = self.free_slots.pop() {
            self.slots[id as usize] = Some(blk);
            id
        } else {
            let id = self.slots.len() as u32;
            self.slots.push(Some(blk));
            id
        };
        self.live_blocks += 1;
        Some(BlockId(id))
    }

    #[inline]
    pub fn release(&mut self, id: BlockId) {
        debug_assert!(self.live_blocks > 0);
        self.live_blocks -= 1;
        if self.idle_blocks.len() < POOL_IDLE_MAX {
            self.idle_blocks.push(id.0);
        } else {
            self.slots[id.0 as usize] = None;
            self.free_slots.push(id.0);
        }
    }

    /// Called on `MEM_SOFT` to release cached idle blocks above `floor`.
    pub fn shrink_idle(&mut self, floor: usize) -> usize {
        let mut freed = 0;
        while self.idle_blocks.len() > floor {
            if let Some(id) = self.idle_blocks.pop() {
                self.slots[id as usize] = None;
                self.free_slots.push(id);
                freed += 1;
            }
        }
        freed
    }

    #[inline(always)] pub fn get(&self, id: BlockId) -> &PoolBlock { self.slots[id.0 as usize].as_ref().unwrap() }
    #[inline(always)] pub fn get_mut(&mut self, id: BlockId) -> &mut PoolBlock { self.slots[id.0 as usize].as_mut().unwrap() }
}

/// 12-byte inline linked list of pooled 32 KiB blocks (zero heap owners).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockChain {
    pub head: u32,
    pub tail: u32,
    pub bytes: u32,
}

const _: () = assert!(std::mem::size_of::<BlockChain>() == 12);

impl BlockChain {
    pub const EMPTY: Self = Self { head: NIL_BLK, tail: NIL_BLK, bytes: 0 };

    #[inline(always)] pub const fn is_empty(&self) -> bool { self.bytes == 0 }
    #[inline(always)] pub const fn len(&self) -> usize { self.bytes as usize }
    pub fn try_push_slice(&mut self, pool: &mut BlockPool, src: &[u8]) -> bool { self.try_push_slice_inner(pool, src, false) }
    pub fn try_push_slice_ctrl(&mut self, pool: &mut BlockPool, src: &[u8]) -> bool { self.try_push_slice_inner(pool, src, true) }

    /// Atomically push `a` then `b` into this chain (all-or-nothing against `data_cap_blocks`).
    pub fn try_push_two(&mut self, pool: &mut BlockPool, a: &[u8], b: &[u8]) -> bool {
        let Some(total) = a.len().checked_add(b.len()) else { return false; };
        if pool.live_blocks() + self.extra_blocks_needed(pool, total) > pool.data_cap_blocks() { return false; }
        self.try_push_slice_inner(pool, a, false) && self.try_push_slice_inner(pool, b, false)
    }

    /// Returns how many new blocks would be allocated to append `len` bytes.
    #[inline]
    pub fn extra_blocks_needed(&self, pool: &BlockPool, len: usize) -> usize {
        let avail_tail = if self.tail != NIL_BLK {
            pool.get(BlockId(self.tail)).free_space()
        } else {
            0
        };
        len.saturating_sub(avail_tail).div_ceil(BLOCK_SIZE)
    }

    #[inline(always)]
    fn link_tail(&mut self, pool: &mut BlockPool, id: BlockId) {
        if self.tail == NIL_BLK {
            self.head = id.0;
        } else {
            pool.get_mut(BlockId(self.tail)).next = id.0;
        }
        self.tail = id.0;
    }

    fn try_push_slice_inner(&mut self, pool: &mut BlockPool, src: &[u8], is_ctrl: bool) -> bool {
        if src.is_empty() {
            return true;
        }
        let need_blocks = self.extra_blocks_needed(pool, src.len());
        let limit = if is_ctrl { pool.cap_blocks() } else { pool.data_cap_blocks() };
        if pool.live_blocks() + need_blocks > limit {
            return false;
        }
        let mut rem = src;
        while !rem.is_empty() {
            if self.tail == NIL_BLK || pool.get(BlockId(self.tail)).free_space() == 0 {
                let id = if is_ctrl { pool.alloc_ctrl() } else { pool.alloc() }
                    .expect("prechecked block capacity");
                self.link_tail(pool, id);
            }
            let b = pool.get_mut(BlockId(self.tail));
            let take = b.free_space().min(rem.len());
            let off = b.len as usize;
            b.data[off..off + take].copy_from_slice(&rem[..take]);
            b.len += take as u32;
            self.bytes += take as u32;
            rem = &rem[take..];
        }
        true
    }

    pub fn advance(&mut self, pool: &mut BlockPool, mut n: usize) {
        debug_assert!(n <= self.bytes as usize);
        self.bytes -= n as u32;
        while n > 0 && self.head != NIL_BLK {
            let id = BlockId(self.head);
            let b = pool.get_mut(id);
            let avail = (b.len - b.head) as usize;
            if n < avail {
                b.head += n as u32;
                return;
            }
            n -= avail;
            let next = b.next;
            self.head = next;
            if next == NIL_BLK {
                self.tail = NIL_BLK;
            }
            pool.release(id);
        }
    }

    /// Ensure tail block has at least `min_space` free bytes for zero-copy socket read directly
    /// into the output block. Returns `None` if `pool` hit its cap (clean backpressure).
    #[inline]
    pub fn try_reserve_tail(
        &mut self,
        pool: &mut BlockPool,
        min_space: usize,
    ) -> Option<(BlockId, usize, usize, bool)> {
        if self.tail != NIL_BLK {
            let b = pool.get(BlockId(self.tail));
            let free = b.free_space();
            if free >= min_space {
                return Some((BlockId(self.tail), b.len as usize, free, false));
            }
        }
        let id = pool.alloc()?;
        self.link_tail(pool, id);
        Some((id, 0, BLOCK_SIZE, true))
    }

    /// Roll back a freshly allocated empty tail block when `read()` returned `<= 0`.
    #[inline]
    pub fn rollback_fresh_tail(&mut self, pool: &mut BlockPool, id: BlockId) {
        debug_assert_eq!(self.tail, id.0);
        debug_assert_eq!(pool.get(id).len, 0);
        if self.head == id.0 {
            self.head = NIL_BLK;
            self.tail = NIL_BLK;
        } else {
            let mut cur = self.head;
            while cur != NIL_BLK {
                let nxt = pool.get(BlockId(cur)).next;
                if nxt == id.0 {
                    pool.get_mut(BlockId(cur)).next = NIL_BLK;
                    self.tail = cur;
                    break;
                }
                cur = nxt;
            }
        }
        pool.release(id);
    }

    /// Gather up to 32 blocks and flush to `fd` until empty or `WouldBlock`.
    /// Returns `Ok((bytes_written, hit_would_block))`.
    pub fn writev_to(&mut self, pool: &mut BlockPool, fd: RawFd) -> io::Result<(usize, bool)> {
        let mut total_done = 0usize;
        // Single-block fast path: avoids zero-initializing 32-element stack arrays on small RR/ctrl.
        if self.head != NIL_BLK && self.head == self.tail {
            while self.bytes > 0 {
                let slice = pool.get(BlockId(self.head)).readable();
                match sock::send_flags(fd, slice, 0)? {
                    Some(0) => {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "zero write"));
                    }
                    Some(n) => {
                        self.advance(pool, n);
                        total_done += n;
                    }
                    None => return Ok((total_done, true)),
                }
            }
            return Ok((total_done, false));
        }
        while self.bytes > 0 {
            let mut ids = [BlockId(NIL_BLK); 32];
            let mut cnt = 0usize;
            let mut cur = self.head;
            while cur != NIL_BLK && cnt < 32 {
                let b = pool.get(BlockId(cur));
                if b.len > b.head {
                    ids[cnt] = BlockId(cur);
                    cnt += 1;
                }
                cur = b.next;
            }
            if cnt == 0 {
                break;
            }
            let mut slices: [&[u8]; 32] = [&[]; 32];
            for i in 0..cnt {
                slices[i] = pool.get(ids[i]).readable();
            }
            match sock::writev_slices(fd, &slices[..cnt])? {
                Some(0) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "zero write"));
                }
                Some(n) => {
                    self.advance(pool, n);
                    total_done += n;
                }
                None => {
                    return Ok((total_done, true));
                }
            }
        }
        Ok((total_done, false))
    }

    /// Copy up to `dst.len()` leading bytes from this chain into `dst` without modifying the chain.
    #[inline]
    pub fn copy_prefix(&self, pool: &BlockPool, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        let mut cur = self.head;
        while cur != NIL_BLK && copied < dst.len() {
            let b = pool.get(BlockId(cur));
            let s = b.readable();
            let take = s.len().min(dst.len() - copied);
            dst[copied..copied + take].copy_from_slice(&s[..take]);
            copied += take;
            cur = b.next;
        }
        copied
    }

    /// Copy full contents into a contiguous `Vec` (cold path: rare non-FIN WS fragment completion).
    pub fn to_vec(&self, pool: &BlockPool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes as usize);
        let mut cur = self.head;
        while cur != NIL_BLK {
            let b = pool.get(BlockId(cur));
            out.extend_from_slice(b.readable());
            cur = b.next;
        }
        out
    }

    pub fn clear(&mut self, pool: &mut BlockPool) {
        let mut id = self.head;
        while id != NIL_BLK {
            let next = pool.get(BlockId(id)).next;
            pool.release(BlockId(id));
            id = next;
        }
        *self = Self::EMPTY;
    }
}

// Ported from libarchive's archive_ppmd7.c, archive_ppmd7_private.h and archive_ppmd_private.h
// (libarchive 3.8.11), whose headers read:
//
//   Ppmd7.c -- PPMdH codec
//   2010-03-12 : Igor Pavlov : Public domain
//   This code is based on PPMd var.H (2001): Dmitry Shkarin : Public domain
//
// This port is distributed with rar-reader under its 2-clause BSD license.
// Copyright (c) 2026 Josh Lambert.

//! PPMd variant H with the range decoder RAR uses.
//!
//! The model lives in one byte array, as in the C code built for 64-bit targets: contexts,
//! states and free-list nodes are addressed by 32-bit offsets into it. Every access is bounds
//! checked; an access outside the array, a loop that does not end where a sound model would, or
//! a division by zero marks the model broken instead of panicking, and the decoder then reports
//! the data as corrupt. A sound model never trips these checks, so valid data decodes exactly as
//! libarchive decodes it.

use std::cell::Cell;

const PPMD_INT_BITS: u32 = 7;
const PPMD_PERIOD_BITS: u32 = 7;
const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);
const PPMD_N1: usize = 4;
const PPMD_N2: usize = 4;
const PPMD_N3: usize = 4;
const PPMD_N4: usize = (128 + 3 - PPMD_N1 - 2 * PPMD_N2 - 3 * PPMD_N3) / 4;
const PPMD_NUM_INDEXES: usize = PPMD_N1 + PPMD_N2 + PPMD_N3 + PPMD_N4;
/// The largest model order.
pub(crate) const PPMD7_MAX_ORDER: usize = 64;

const K_TOP_VALUE: u32 = 1 << 24;
const MAX_FREQ: u32 = 124;
const UNIT_SIZE: u32 = 12;

const K_INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const PPMD7_K_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

fn get_mean(prob: u32) -> u32 {
    (prob + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS
}

/// SEE context for PPM contexts with masked symbols.
#[derive(Clone, Copy, Default)]
struct See {
    summ: u16,
    shift: u8,
    count: u8,
}

impl See {
    fn update(&mut self) {
        if u32::from(self.shift) < PPMD_PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = (3u32 << self.shift) as u8;
                self.shift += 1;
            }
        }
    }
}

/// Where the byte stream feeding the range decoder comes from.
pub(crate) trait ByteIn {
    /// The next byte, or 0 at the end of the input (the caller notices the truncation).
    fn read_byte(&mut self) -> u8;
}

/// The range decoder of RAR's PPMd blocks (PpmdRAR_RangeDec in libarchive).
pub(crate) struct RangeDecoder {
    range: u32,
    code: u32,
    low: u32,
    bottom: u32,
    /// Set when a sound stream could not have produced the current state.
    pub(crate) broken: bool,
}

impl RangeDecoder {
    pub(crate) fn new() -> Self {
        Self {
            range: 0,
            code: 0,
            low: 0,
            bottom: 0,
            broken: false,
        }
    }

    /// Reads the first four bytes. `false` when they cannot start a valid stream.
    pub(crate) fn init(&mut self, input: &mut dyn ByteIn) -> bool {
        self.low = 0;
        self.bottom = 0;
        self.range = 0xFFFF_FFFF;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(input.read_byte());
        }
        if self.code == 0xFFFF_FFFF {
            return false;
        }
        self.bottom = 0x8000;
        self.broken = false;
        true
    }

    fn get_threshold(&mut self, total: u32) -> u32 {
        let r = self.range.checked_div(total).unwrap_or(0);
        if r == 0 {
            self.broken = true;
            self.range = 1;
            return 0;
        }
        self.range = r;
        self.code.wrapping_sub(self.low) / r
    }

    fn normalize(&mut self, input: &mut dyn ByteIn) {
        let mut rounds = 0;
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                if self.range >= self.bottom {
                    break;
                }
                self.range = self.low.wrapping_neg() & (self.bottom - 1);
            }
            if self.range == 0 || rounds > 8 {
                // A sound stream never empties the range; stop instead of looping forever.
                self.broken = true;
                self.range = 1;
                break;
            }
            self.code = (self.code << 8) | u32::from(input.read_byte());
            self.range <<= 8;
            self.low <<= 8;
            rounds += 1;
        }
    }

    fn decode(&mut self, start: u32, size: u32, input: &mut dyn ByteIn) {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize(input);
    }

    fn decode_bit(&mut self, size0: u32, input: &mut dyn ByteIn) -> u32 {
        let value = self.get_threshold(PPMD_BIN_SCALE);
        if value < size0 {
            self.decode(0, size0, input);
            0
        } else {
            self.decode(size0, PPMD_BIN_SCALE.wrapping_sub(size0), input);
            1
        }
    }
}

/// A PPMd variant H model.
pub(crate) struct Ppmd7 {
    heap: Vec<u8>,
    size: u32,
    align_offset: u32,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,
    glue_count: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; PPMD_NUM_INDEXES],
    ns2indx: [u8; 256],
    ns2bsindx: [u8; 256],
    hb2flag: [u8; 256],
    dummy_see: See,
    see: [[See; 16]; 25],
    bin_summ: Box<[[u16; 64]; 128]>,
    broken: Cell<bool>,
}

type State = [u8; 6];

impl Ppmd7 {
    /// Ppmd7_Construct and Ppmd7_Alloc: a model with `size` bytes of memory. `None` when the
    /// size is too small for a model or the memory cannot be had.
    pub(crate) fn new(size: u32) -> Option<Self> {
        // RestartModel needs room for the root context and its 256 states; RAR always asks
        // for at least 1 MiB.
        if size < 2048 {
            return None;
        }
        let align_offset = 4 - (size & 3);
        let total = (align_offset as usize)
            .checked_add(size as usize)?
            .checked_add(UNIT_SIZE as usize)?;
        // Zeroed memory from the allocator: pages are touched only as the model grows. The
        // caller has already checked the size against its memory limit.
        let heap = vec![0u8; total];

        let mut p = Self {
            heap,
            size,
            align_offset,
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            glue_count: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            indx2units: [0; PPMD_NUM_INDEXES],
            units2indx: [0; 128],
            free_list: [0; PPMD_NUM_INDEXES],
            ns2indx: [0; 256],
            ns2bsindx: [0; 256],
            hb2flag: [0; 256],
            dummy_see: See::default(),
            see: [[See::default(); 16]; 25],
            bin_summ: Box::new([[0; 64]; 128]),
            broken: Cell::new(false),
        };
        let mut k = 0usize;
        for i in 0..PPMD_NUM_INDEXES {
            let step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            for _ in 0..step {
                p.units2indx[k] = i as u8;
                k += 1;
            }
            p.indx2units[i] = k as u8;
        }
        p.ns2bsindx[0] = 0;
        p.ns2bsindx[1] = 2;
        for v in &mut p.ns2bsindx[2..11] {
            *v = 4;
        }
        for v in &mut p.ns2bsindx[11..] {
            *v = 6;
        }
        let mut i = 0usize;
        while i < 3 {
            p.ns2indx[i] = i as u8;
            i += 1;
        }
        let (mut m, mut k) = (i, 1usize);
        while i < 256 {
            p.ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
            i += 1;
        }
        for v in &mut p.hb2flag[0x40..] {
            *v = 8;
        }
        Some(p)
    }

    /// Bytes of model memory.
    pub(crate) fn size(&self) -> u32 {
        self.size
    }

    /// `InitEsc`, the escape frequency new contexts start from.
    pub(crate) fn init_esc(&self) -> u32 {
        self.init_esc
    }

    /// Sets `InitEsc` (RAR's PPMd block flags may give it).
    pub(crate) fn set_init_esc(&mut self, esc: u32) {
        self.init_esc = esc;
    }

    /// `true` once the model reached a state a sound stream cannot produce.
    pub(crate) fn is_broken(&self) -> bool {
        self.broken.get()
    }

    // ---- checked memory access ----

    fn fail(&self) {
        self.broken.set(true);
    }

    fn r8(&self, o: u32) -> u8 {
        match self.heap.get(o as usize) {
            Some(&b) => b,
            None => {
                self.fail();
                0
            }
        }
    }

    fn w8(&mut self, o: u32, v: u8) {
        match self.heap.get_mut(o as usize) {
            Some(b) => *b = v,
            None => self.fail(),
        }
    }

    fn r16(&self, o: u32) -> u16 {
        let o = o as usize;
        match self.heap.get(o..o + 2) {
            Some(b) => u16::from_le_bytes([b[0], b[1]]),
            None => {
                self.fail();
                0
            }
        }
    }

    fn w16(&mut self, o: u32, v: u16) {
        let o = o as usize;
        match self.heap.get_mut(o..o + 2) {
            Some(b) => b.copy_from_slice(&v.to_le_bytes()),
            None => self.fail(),
        }
    }

    fn r32(&self, o: u32) -> u32 {
        let o = o as usize;
        match self.heap.get(o..o + 4) {
            Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            None => {
                self.fail();
                0
            }
        }
    }

    fn w32(&mut self, o: u32, v: u32) {
        let o = o as usize;
        match self.heap.get_mut(o..o + 4) {
            Some(b) => b.copy_from_slice(&v.to_le_bytes()),
            None => self.fail(),
        }
    }

    fn copy_units(&mut self, dest: u32, src: u32, num: u32) {
        let n = num as usize * UNIT_SIZE as usize;
        let (d, s) = (dest as usize, src as usize);
        if s + n <= self.heap.len() && d + n <= self.heap.len() {
            self.heap.copy_within(s..s + n, d);
        } else {
            self.fail();
        }
    }

    fn get_state(&self, s: u32) -> State {
        let o = s as usize;
        match self.heap.get(o..o + 6) {
            Some(b) => [b[0], b[1], b[2], b[3], b[4], b[5]],
            None => {
                self.fail();
                [0; 6]
            }
        }
    }

    fn put_state(&mut self, s: u32, v: State) {
        let o = s as usize;
        match self.heap.get_mut(o..o + 6) {
            Some(b) => b.copy_from_slice(&v),
            None => self.fail(),
        }
    }

    // State fields: Symbol, Freq, SuccessorLow, SuccessorHigh.
    fn sym(&self, s: u32) -> u8 {
        self.r8(s)
    }
    fn freq(&self, s: u32) -> u32 {
        u32::from(self.r8(s + 1))
    }
    fn set_freq(&mut self, s: u32, f: u32) {
        self.w8(s + 1, f as u8);
    }
    fn successor(&self, s: u32) -> u32 {
        u32::from(self.r16(s + 2)) | u32::from(self.r16(s + 4)) << 16
    }
    fn set_successor(&mut self, s: u32, v: u32) {
        self.w16(s + 2, (v & 0xFFFF) as u16);
        self.w16(s + 4, (v >> 16) as u16);
    }

    // Context fields: NumStats, SummFreq, Stats, Suffix; OneState overlays SummFreq and Stats.
    fn num_stats(&self, c: u32) -> u32 {
        u32::from(self.r16(c))
    }
    fn set_num_stats(&mut self, c: u32, v: u32) {
        self.w16(c, v as u16);
    }
    fn summ_freq(&self, c: u32) -> u32 {
        u32::from(self.r16(c + 2))
    }
    fn set_summ_freq(&mut self, c: u32, v: u32) {
        self.w16(c + 2, v as u16);
    }
    fn stats(&self, c: u32) -> u32 {
        self.r32(c + 4)
    }
    fn set_stats(&mut self, c: u32, v: u32) {
        self.w32(c + 4, v);
    }
    fn suffix(&self, c: u32) -> u32 {
        self.r32(c + 8)
    }
    fn set_suffix(&mut self, c: u32, v: u32) {
        self.w32(c + 8, v);
    }
    fn one_state(c: u32) -> u32 {
        c + 2
    }

    // Free-list node fields: Stamp, NU, Next, Prev.
    fn stamp(&self, n: u32) -> u32 {
        u32::from(self.r16(n))
    }
    fn set_stamp(&mut self, n: u32, v: u32) {
        self.w16(n, v as u16);
    }
    fn nu(&self, n: u32) -> u32 {
        u32::from(self.r16(n + 2))
    }
    fn set_nu(&mut self, n: u32, v: u32) {
        self.w16(n + 2, v as u16);
    }
    fn node_next(&self, n: u32) -> u32 {
        self.r32(n + 4)
    }
    fn set_node_next(&mut self, n: u32, v: u32) {
        self.w32(n + 4, v);
    }
    fn node_prev(&self, n: u32) -> u32 {
        self.r32(n + 8)
    }
    fn set_node_prev(&mut self, n: u32, v: u32) {
        self.w32(n + 8, v);
    }

    fn i2u(&self, indx: usize) -> u32 {
        match self.indx2units.get(indx) {
            Some(&u) => u32::from(u),
            None => {
                self.fail();
                1
            }
        }
    }

    fn u2i(&self, nu: u32) -> usize {
        match (nu as usize)
            .checked_sub(1)
            .and_then(|i| self.units2indx.get(i))
        {
            Some(&i) => usize::from(i),
            None => {
                self.fail();
                0
            }
        }
    }

    /// Finds the state of `symbol` among the `n` states at `s`.
    fn find_state(&self, mut s: u32, n: u32, symbol: u8) -> u32 {
        for _ in 0..n.clamp(1, 256) {
            if self.sym(s) == symbol {
                return s;
            }
            s = s.wrapping_add(6);
        }
        self.fail();
        s
    }

    // ---- memory allocator ----

    fn insert_node(&mut self, node: u32, indx: usize) {
        let head = self.free_list.get(indx).copied().unwrap_or(0);
        self.w32(node, head);
        match self.free_list.get_mut(indx) {
            Some(f) => *f = node,
            None => self.fail(),
        }
    }

    fn remove_node(&mut self, indx: usize) -> u32 {
        let node = self.free_list.get(indx).copied().unwrap_or(0);
        let next = self.r32(node);
        match self.free_list.get_mut(indx) {
            Some(f) => *f = next,
            None => self.fail(),
        }
        node
    }

    fn split_block(&mut self, ptr: u32, old_indx: usize, new_indx: usize) {
        let nu = self.i2u(old_indx).wrapping_sub(self.i2u(new_indx));
        let ptr = ptr.wrapping_add(self.i2u(new_indx) * UNIT_SIZE);
        let mut i = self.u2i(nu);
        if self.i2u(i) != nu {
            i = i.wrapping_sub(1);
            let k = self.i2u(i);
            self.insert_node(
                ptr.wrapping_add(k * UNIT_SIZE),
                nu.wrapping_sub(k).wrapping_sub(1) as usize,
            );
        }
        self.insert_node(ptr, i);
    }

    fn glue_free_blocks(&mut self) {
        let head = self.align_offset + self.size;
        let mut n = head;
        self.glue_count = 255;
        let limit = self.heap.len() as u32 / UNIT_SIZE + 2;

        // Create a doubly-linked list of free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let nu = self.i2u(i);
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            let mut guard = 0;
            while next != 0 {
                let node = next;
                self.set_node_next(node, n);
                self.set_node_prev(n, next);
                n = next;
                next = self.r32(node);
                self.set_stamp(node, 0);
                self.set_nu(node, nu);
                guard += 1;
                if guard > limit || self.is_broken() {
                    self.fail();
                    return;
                }
            }
        }
        self.set_stamp(head, 1);
        self.set_node_next(head, n);
        self.set_node_prev(n, head);
        if self.lo_unit != self.hi_unit {
            self.set_stamp(self.lo_unit, 1);
        }

        // Glue free blocks.
        let mut guard = 0;
        while n != head {
            let node = n;
            let mut nu = self.nu(node);
            loop {
                let node2 = node.wrapping_add(nu.wrapping_mul(UNIT_SIZE));
                let nu2 = self.nu(node2);
                nu += nu2;
                if self.stamp(node2) != 0 || nu >= 0x10000 {
                    break;
                }
                if nu2 == 0 || self.is_broken() {
                    self.fail();
                    return;
                }
                let (prev2, next2) = (self.node_prev(node2), self.node_next(node2));
                self.set_node_next(prev2, next2);
                self.set_node_prev(next2, prev2);
                self.set_nu(node, nu);
            }
            n = self.node_next(node);
            guard += 1;
            if guard > limit || self.is_broken() {
                self.fail();
                return;
            }
        }

        // Fill lists of free blocks.
        n = self.node_next(head);
        let mut guard = 0;
        while n != head {
            let mut node = n;
            let next = self.node_next(node);
            let mut nu = self.nu(node);
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES - 1);
                nu -= 128;
                node = node.wrapping_add(128 * UNIT_SIZE);
            }
            let mut i = self.u2i(nu);
            if self.i2u(i) != nu {
                i = i.wrapping_sub(1);
                let k = self.i2u(i);
                self.insert_node(
                    node.wrapping_add(k * UNIT_SIZE),
                    nu.wrapping_sub(k).wrapping_sub(1) as usize,
                );
            }
            self.insert_node(node, i);
            n = next;
            guard += 1;
            if guard > limit || self.is_broken() {
                self.fail();
                return;
            }
        }
    }

    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES {
                let num_bytes = self.i2u(indx) * UNIT_SIZE;
                self.glue_count = self.glue_count.wrapping_sub(1);
                return if self.units_start.wrapping_sub(self.text) > num_bytes {
                    self.units_start -= num_bytes;
                    self.units_start
                } else {
                    0
                };
            }
            if self.free_list[i] != 0 {
                break;
            }
        }
        let ret = self.remove_node(i);
        self.split_block(ret, i, indx);
        ret
    }

    fn alloc_units(&mut self, indx: usize) -> u32 {
        if self.free_list.get(indx).copied().unwrap_or(0) != 0 {
            return self.remove_node(indx);
        }
        let num_bytes = self.i2u(indx) * UNIT_SIZE;
        if num_bytes <= self.hi_unit.wrapping_sub(self.lo_unit) {
            let r = self.lo_unit;
            self.lo_unit += num_bytes;
            return r;
        }
        if indx >= PPMD_NUM_INDEXES {
            self.fail();
            return 0;
        }
        self.alloc_units_rare(indx)
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.u2i(old_nu);
        let i1 = self.u2i(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1);
            self.copy_units(ptr, old_ptr, new_nu);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    // ---- model ----

    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.lo_unit = self.hi_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.units_start = self.lo_unit;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= UNIT_SIZE;
        self.min_context = self.hi_unit;
        self.max_context = self.hi_unit;
        let c = self.min_context;
        self.set_suffix(c, 0);
        self.set_num_stats(c, 256);
        self.set_summ_freq(c, 256 + 1);
        self.found_state = self.lo_unit;
        self.lo_unit += 256 / 2 * UNIT_SIZE;
        self.set_stats(c, self.found_state);
        for i in 0..256u32 {
            let s = self.found_state + i * 6;
            self.put_state(s, [i as u8, 1, 0, 0, 0, 0]);
        }
        for i in 0..128 {
            for k in 0..8 {
                let val = (PPMD_BIN_SCALE - u32::from(K_INIT_BIN_ESC[k]) / (i as u32 + 2)) as u16;
                for m in (0..64).step_by(8) {
                    self.bin_summ[i][k + m] = val;
                }
            }
        }
        for (i, row) in self.see.iter_mut().enumerate() {
            for s in row.iter_mut() {
                s.shift = (PPMD_PERIOD_BITS - 4) as u8;
                s.summ = ((5 * i as u32 + 10) << s.shift) as u16;
                s.count = 4;
            }
        }
    }

    /// Ppmd7_Init: starts a new model of the given order.
    pub(crate) fn init(&mut self, max_order: u32) {
        self.max_order = max_order;
        self.broken.set(false);
        self.restart_model();
        self.dummy_see = See {
            summ: 0,
            shift: PPMD_PERIOD_BITS as u8,
            count: 64,
        };
    }

    fn create_successors(&mut self, skip: bool) -> u32 {
        let mut c = self.min_context;
        let up_branch = self.successor(self.found_state);
        let fs_symbol = self.sym(self.found_state);
        let mut ps = [0u32; PPMD7_MAX_ORDER];
        let mut num_ps = 0usize;
        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }
        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s = if self.num_stats(c) != 1 {
                self.find_state(self.stats(c), self.num_stats(c), fs_symbol)
            } else {
                Self::one_state(c)
            };
            let successor = self.successor(s);
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    return c;
                }
                break;
            }
            if num_ps >= PPMD7_MAX_ORDER || self.is_broken() {
                self.fail();
                return 0;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }

        let up_symbol = self.r8(up_branch);
        let up_successor = up_branch.wrapping_add(1);
        let up_freq = if self.num_stats(c) == 1 {
            self.freq(Self::one_state(c))
        } else {
            let s = self.find_state(self.stats(c), self.num_stats(c), up_symbol);
            let cf = self.freq(s).wrapping_sub(1);
            let s0 = self
                .summ_freq(c)
                .wrapping_sub(self.num_stats(c))
                .wrapping_sub(cf);
            let add = if cf.wrapping_mul(2) <= s0 {
                u32::from(cf.wrapping_mul(5) > s0)
            } else if s0 == 0 {
                self.fail();
                1
            } else {
                (cf.wrapping_mul(2)
                    .wrapping_add(s0.wrapping_mul(3))
                    .wrapping_sub(1))
                    / (2 * s0)
            };
            1u32.wrapping_add(add)
        };
        let up_state: State = [
            up_symbol,
            up_freq as u8,
            (up_successor & 0xFFFF) as u8,
            ((up_successor >> 8) & 0xFF) as u8,
            ((up_successor >> 16) & 0xFF) as u8,
            (up_successor >> 24) as u8,
        ];

        while num_ps != 0 {
            let c1 = if self.hi_unit != self.lo_unit {
                self.hi_unit = self.hi_unit.wrapping_sub(UNIT_SIZE);
                self.hi_unit
            } else if self.free_list[0] != 0 {
                self.remove_node(0)
            } else {
                let c1 = self.alloc_units_rare(0);
                if c1 == 0 {
                    return 0;
                }
                c1
            };
            self.set_num_stats(c1, 1);
            self.put_state(Self::one_state(c1), up_state);
            self.set_suffix(c1, c);
            num_ps -= 1;
            self.set_successor(ps[num_ps], c1);
            c = c1;
        }
        c
    }

    fn swap_states(&mut self, t1: u32, t2: u32) {
        let a = self.get_state(t1);
        let b = self.get_state(t2);
        self.put_state(t1, b);
        self.put_state(t2, a);
    }

    fn update_model(&mut self) {
        let fs = self.found_state;
        let fs_symbol = self.sym(fs);
        let mut f_successor = self.successor(fs);

        if self.freq(fs) < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let c = self.suffix(self.min_context);
            if self.num_stats(c) == 1 {
                let s = Self::one_state(c);
                if self.freq(s) < 32 {
                    self.set_freq(s, self.freq(s) + 1);
                }
            } else {
                let mut s = self.stats(c);
                if self.sym(s) != fs_symbol {
                    s = self.find_state(
                        s.wrapping_add(6),
                        self.num_stats(c).wrapping_sub(1),
                        fs_symbol,
                    );
                    if self.freq(s) >= self.freq(s.wrapping_sub(6)) {
                        self.swap_states(s, s.wrapping_sub(6));
                        s = s.wrapping_sub(6);
                    }
                }
                if self.freq(s) < MAX_FREQ - 9 {
                    self.set_freq(s, self.freq(s) + 2);
                    self.set_summ_freq(c, self.summ_freq(c) + 2);
                }
            }
        }

        if self.order_fall == 0 {
            let c = self.create_successors(true);
            self.min_context = c;
            self.max_context = c;
            if c == 0 {
                self.restart_model();
                return;
            }
            self.set_successor(self.found_state, c);
            return;
        }

        let t = self.text;
        self.w8(t, fs_symbol);
        self.text = t.wrapping_add(1);
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }

        if f_successor != 0 {
            if f_successor <= successor {
                let cs = self.create_successors(false);
                if cs == 0 {
                    self.restart_model();
                    return;
                }
                f_successor = cs;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = f_successor;
                self.text = self
                    .text
                    .wrapping_sub(u32::from(self.max_context != self.min_context));
            }
        } else {
            self.set_successor(self.found_state, successor);
            f_successor = self.min_context;
        }

        let ns = self.num_stats(self.min_context);
        let s0 = self
            .summ_freq(self.min_context)
            .wrapping_sub(ns)
            .wrapping_sub(self.freq(self.found_state).wrapping_sub(1));

        let mut c = self.max_context;
        let mut guard = 0;
        while c != self.min_context {
            guard += 1;
            if guard > 2 * PPMD7_MAX_ORDER + 2 || self.is_broken() {
                self.fail();
                return;
            }
            let ns1 = self.num_stats(c);
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    // Expand for one UNIT.
                    let old_nu = ns1 >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let ptr = self.alloc_units(i + 1);
                        if ptr == 0 {
                            self.restart_model();
                            return;
                        }
                        let old_ptr = self.stats(c);
                        self.copy_units(ptr, old_ptr, old_nu);
                        self.insert_node(old_ptr, i);
                        self.set_stats(c, ptr);
                    }
                }
                let sf = self.summ_freq(c);
                self.set_summ_freq(
                    c,
                    sf + u32::from(2 * ns1 < ns) + 2 * u32::from((4 * ns1 <= ns) & (sf <= 8 * ns1)),
                );
            } else {
                let s = self.alloc_units(0);
                if s == 0 {
                    self.restart_model();
                    return;
                }
                let st = self.get_state(Self::one_state(c));
                self.put_state(s, st);
                self.set_stats(c, s);
                let f = self.freq(s);
                if f < MAX_FREQ / 4 - 1 {
                    self.set_freq(s, f << 1);
                } else {
                    self.set_freq(s, MAX_FREQ - 4);
                }
                self.set_summ_freq(c, self.freq(s) + self.init_esc + u32::from(ns > 3));
            }
            let mut cf = 2u32
                .wrapping_mul(self.freq(self.found_state))
                .wrapping_mul(self.summ_freq(c) + 6);
            let sf = s0.wrapping_add(self.summ_freq(c));
            if cf < sf.wrapping_mul(6) {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= sf.wrapping_mul(4));
                self.set_summ_freq(c, self.summ_freq(c) + 3);
            } else {
                cf = 4
                    + u32::from(cf >= sf.wrapping_mul(9))
                    + u32::from(cf >= sf.wrapping_mul(12))
                    + u32::from(cf >= sf.wrapping_mul(15));
                self.set_summ_freq(c, self.summ_freq(c) + cf);
            }
            let s = self.stats(c).wrapping_add(ns1.wrapping_mul(6));
            self.set_successor(s, successor);
            self.w8(s, fs_symbol);
            self.set_freq(s, cf);
            self.set_num_stats(c, ns1 + 1);
            c = self.suffix(c);
        }
        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    fn rescale(&mut self) {
        let mc = self.min_context;
        let stats = self.stats(mc);
        let num_stats = self.num_stats(mc);
        let mut s = self.found_state;
        if !(2..=256).contains(&num_stats)
            || s < stats
            || (s - stats) % 6 != 0
            || (s - stats) / 6 >= num_stats
        {
            self.fail();
            return;
        }
        // Move the found state to the front.
        {
            let tmp = self.get_state(s);
            while s != stats {
                let prev = self.get_state(s - 6);
                self.put_state(s, prev);
                s -= 6;
            }
            self.put_state(s, tmp);
        }
        let mut esc_freq = self.summ_freq(mc).wrapping_sub(self.freq(s));
        self.set_freq(s, self.freq(s) + 4);
        let adder = u32::from(self.order_fall != 0);
        self.set_freq(s, (self.freq(s) + adder) >> 1);
        let mut sum_freq = self.freq(s);

        let mut i = num_stats - 1;
        loop {
            s += 6;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            self.set_freq(s, (self.freq(s) + adder) >> 1);
            sum_freq += self.freq(s);
            if self.freq(s) > self.freq(s - 6) {
                let mut s1 = s;
                let tmp = self.get_state(s1);
                loop {
                    let prev = self.get_state(s1 - 6);
                    self.put_state(s1, prev);
                    s1 -= 6;
                    if s1 == stats || u32::from(tmp[1]) <= self.freq(s1 - 6) {
                        break;
                    }
                }
                self.put_state(s1, tmp);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }

        if self.freq(s) == 0 {
            let mut i = 0;
            loop {
                i += 1;
                s -= 6;
                if self.freq(s) != 0 || s <= stats {
                    break;
                }
            }
            esc_freq = esc_freq.wrapping_add(i);
            self.set_num_stats(mc, num_stats - i);
            if self.num_stats(mc) == 1 {
                let mut tmp = self.get_state(stats);
                loop {
                    tmp[1] -= tmp[1] >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let indx = self.u2i((num_stats + 1) >> 1);
                self.insert_node(stats, indx);
                self.found_state = Self::one_state(mc);
                self.put_state(self.found_state, tmp);
                return;
            }
            let n0 = (num_stats + 1) >> 1;
            let n1 = (self.num_stats(mc) + 1) >> 1;
            if n0 != n1 {
                let ns = self.shrink_units(stats, n0, n1);
                self.set_stats(mc, ns);
            }
        }
        self.set_summ_freq(mc, sum_freq + esc_freq - (esc_freq >> 1));
        self.found_state = self.stats(mc);
    }

    fn make_esc_freq(&mut self, num_masked: u32) -> (Option<(usize, usize)>, u32) {
        let mc = self.min_context;
        let ns = self.num_stats(mc);
        let non_masked = ns.wrapping_sub(num_masked);
        if ns != 256 {
            let row = match (non_masked as usize)
                .checked_sub(1)
                .and_then(|i| self.ns2indx.get(i))
            {
                Some(&r) => usize::from(r),
                None => {
                    self.fail();
                    0
                }
            };
            let suffix_ns = self.num_stats(self.suffix(mc));
            let col = usize::from(non_masked < suffix_ns.wrapping_sub(ns))
                + 2 * usize::from(self.summ_freq(mc) < 11 * ns)
                + 4 * usize::from(num_masked > non_masked)
                + self.hi_bits_flag as usize;
            let col = col.min(15);
            let see = &mut self.see[row][col];
            let r = u32::from(see.summ >> see.shift);
            see.summ = see.summ.wrapping_sub(r as u16);
            (Some((row, col)), r + u32::from(r == 0))
        } else {
            (None, 1)
        }
    }

    fn see_mut(&mut self, see: Option<(usize, usize)>) -> &mut See {
        match see {
            Some((r, c)) => &mut self.see[r][c],
            None => &mut self.dummy_see,
        }
    }

    fn next_context(&mut self) {
        let c = self.successor(self.found_state);
        if self.order_fall == 0 && c > self.text {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
        }
    }

    fn update1(&mut self) {
        let mut s = self.found_state;
        self.set_freq(s, self.freq(s) + 4);
        let mc = self.min_context;
        self.set_summ_freq(mc, self.summ_freq(mc) + 4);
        if self.freq(s) > self.freq(s.wrapping_sub(6)) {
            self.swap_states(s, s.wrapping_sub(6));
            s = s.wrapping_sub(6);
            self.found_state = s;
            if self.freq(s) > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    fn update1_0(&mut self) {
        let mc = self.min_context;
        let fs = self.found_state;
        self.prev_success = u32::from(2 * self.freq(fs) > self.summ_freq(mc));
        self.run_length += self.prev_success as i32;
        self.set_summ_freq(mc, self.summ_freq(mc) + 4);
        self.set_freq(fs, self.freq(fs) + 4);
        if self.freq(fs) > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    fn update_bin(&mut self) {
        let fs = self.found_state;
        let f = self.freq(fs);
        self.set_freq(fs, f + u32::from(f < 128));
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context();
    }

    fn update2(&mut self) {
        let mc = self.min_context;
        let fs = self.found_state;
        self.set_summ_freq(mc, self.summ_freq(mc) + 4);
        self.set_freq(fs, self.freq(fs) + 4);
        if self.freq(fs) > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
    }

    /// Ppmd7_DecodeSymbol: the next byte, -1 at the end of the model's data, -2 for an error.
    pub(crate) fn decode_symbol(&mut self, rc: &mut RangeDecoder, input: &mut dyn ByteIn) -> i32 {
        let r = self.decode_symbol_inner(rc, input);
        if self.is_broken() || rc.broken {
            -2
        } else {
            r
        }
    }

    fn decode_symbol_inner(&mut self, rc: &mut RangeDecoder, input: &mut dyn ByteIn) -> i32 {
        // MASK(sym): 0xFF (-1 as a signed char) for symbols still possible, 0 for masked ones.
        let mut char_mask: [u8; 256];
        let mc = self.min_context;
        let ns = self.num_stats(mc);
        if ns != 1 {
            if !(2..=256).contains(&ns) {
                self.fail();
                return -2;
            }
            let mut s = self.stats(mc);
            let count = rc.get_threshold(self.summ_freq(mc));
            let mut hi_cnt = self.freq(s);
            if count < hi_cnt {
                rc.decode(0, self.freq(s), input);
                self.found_state = s;
                let symbol = self.sym(s);
                self.update1_0();
                return i32::from(symbol);
            }
            self.prev_success = 0;
            let mut i = ns - 1;
            loop {
                s += 6;
                hi_cnt += self.freq(s);
                if hi_cnt > count {
                    rc.decode(hi_cnt - self.freq(s), self.freq(s), input);
                    self.found_state = s;
                    let symbol = self.sym(s);
                    self.update1();
                    return i32::from(symbol);
                }
                i -= 1;
                if i == 0 {
                    break;
                }
            }
            if count >= self.summ_freq(mc) {
                return -2;
            }
            self.hi_bits_flag = u32::from(self.hb2flag[usize::from(self.sym(self.found_state))]);
            rc.decode(hi_cnt, self.summ_freq(mc).wrapping_sub(hi_cnt), input);
            char_mask = [0xFF; 256];
            char_mask[usize::from(self.sym(s))] = 0;
            let mut i = ns - 1;
            loop {
                s -= 6;
                char_mask[usize::from(self.sym(s))] = 0;
                i -= 1;
                if i == 0 {
                    break;
                }
            }
        } else {
            let one = Self::one_state(mc);
            let row = match self.freq(one).checked_sub(1) {
                Some(r) if r < 128 => r as usize,
                _ => {
                    self.fail();
                    return -2;
                }
            };
            let suffix_ns = self.num_stats(self.suffix(mc));
            let nsb = match (suffix_ns as usize)
                .checked_sub(1)
                .and_then(|i| self.ns2bsindx.get(i))
            {
                Some(&v) => u32::from(v),
                None => {
                    self.fail();
                    return -2;
                }
            };
            self.hi_bits_flag = u32::from(self.hb2flag[usize::from(self.sym(self.found_state))]);
            let col = self.prev_success
                + nsb
                + self.hi_bits_flag
                + 2 * u32::from(self.hb2flag[usize::from(self.sym(one))])
                + ((self.run_length >> 26) & 0x20) as u32;
            let col = (col as usize).min(63);
            let prob = u32::from(self.bin_summ[row][col]);
            if rc.decode_bit(prob, input) == 0 {
                self.bin_summ[row][col] = (prob + (1 << PPMD_INT_BITS) - get_mean(prob)) as u16;
                self.found_state = one;
                let symbol = self.sym(one);
                self.update_bin();
                return i32::from(symbol);
            }
            let prob = prob - get_mean(prob);
            self.bin_summ[row][col] = prob as u16;
            self.init_esc = u32::from(PPMD7_K_EXP_ESCAPE[(prob >> 10) as usize & 15]);
            char_mask = [0xFF; 256];
            char_mask[usize::from(self.sym(one))] = 0;
            self.prev_success = 0;
        }
        let mut ps = [0u32; 256];
        loop {
            let num_masked = self.num_stats(self.min_context);
            loop {
                self.order_fall += 1;
                let suffix = self.suffix(self.min_context);
                if suffix == 0 {
                    return -1;
                }
                self.min_context = suffix;
                if self.num_stats(suffix) != num_masked || self.is_broken() {
                    break;
                }
            }
            let mc = self.min_context;
            let ns = self.num_stats(mc);
            if ns > 256 || ns <= num_masked {
                self.fail();
                return -2;
            }
            let mut hi_cnt = 0u32;
            let mut s = self.stats(mc);
            let mut i = 0usize;
            let num = (ns - num_masked) as usize;
            let mut seen = 0;
            loop {
                let k = char_mask[usize::from(self.sym(s))];
                if k != 0 {
                    hi_cnt += self.freq(s);
                    ps[i] = s;
                    i += 1;
                }
                s = s.wrapping_add(6);
                seen += 1;
                if i == num {
                    break;
                }
                if seen >= ns || self.is_broken() {
                    self.fail();
                    return -2;
                }
            }
            let (see, mut freq_sum) = self.make_esc_freq(num_masked);
            freq_sum = freq_sum.wrapping_add(hi_cnt);
            let count = rc.get_threshold(freq_sum);
            if count < hi_cnt {
                let mut acc = 0u32;
                let mut k = 0;
                loop {
                    acc += self.freq(ps[k]);
                    if acc > count || k + 1 >= i {
                        break;
                    }
                    k += 1;
                }
                let s = ps[k];
                rc.decode(acc - self.freq(s), self.freq(s), input);
                self.see_mut(see).update();
                self.found_state = s;
                let symbol = self.sym(s);
                self.update2();
                return i32::from(symbol);
            }
            if count >= freq_sum {
                return -2;
            }
            rc.decode(hi_cnt, freq_sum - hi_cnt, input);
            let see = self.see_mut(see);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            for &st in &ps[..i] {
                char_mask[usize::from(self.sym(st))] = 0;
            }
            if self.is_broken() || rc.broken {
                return -2;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes<'a>(&'a [u8], usize);

    impl ByteIn for Bytes<'_> {
        fn read_byte(&mut self) -> u8 {
            let b = self.0.get(self.1).copied().unwrap_or(0);
            self.1 += 1;
            b
        }
    }

    #[test]
    fn tables_match_the_reference_construction() {
        let p = Ppmd7::new(1 << 20).unwrap();
        assert_eq!(p.indx2units[0], 1);
        assert_eq!(p.indx2units[3], 4);
        assert_eq!(p.indx2units[4], 6);
        assert_eq!(p.indx2units[11], 24);
        assert_eq!(p.indx2units[PPMD_NUM_INDEXES - 1], 128);
        assert_eq!(p.units2indx[127], (PPMD_NUM_INDEXES - 1) as u8);
        assert_eq!(&p.ns2indx[..8], &[0, 1, 2, 3, 4, 4, 5, 5]);
        assert_eq!(p.ns2indx[255], 24);
        assert_eq!(p.ns2bsindx[10], 4);
        assert_eq!(p.ns2bsindx[11], 6);
        assert_eq!((p.hb2flag[0x3f], p.hb2flag[0x40]), (0, 8));
        assert!(Ppmd7::new(100).is_none());
    }

    #[test]
    fn any_input_decodes_without_panicking() {
        // Pseudo-random streams through models of several orders: every call returns a byte,
        // -1 or -2, and the model memory stays inside its array.
        let mut seed = 0x1234_5678u32;
        for order in [2u32, 4, 8, 16, 64] {
            let data: Vec<u8> = (0..20_000)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            let mut p = Ppmd7::new(1 << 16).unwrap();
            p.init(order);
            let mut rc = RangeDecoder::new();
            let mut input = Bytes(&data, 0);
            if !rc.init(&mut input) {
                continue;
            }
            for _ in 0..50_000 {
                let s = p.decode_symbol(&mut rc, &mut input);
                assert!((-2..=255).contains(&s));
                if s < 0 {
                    break;
                }
            }
        }
    }
}

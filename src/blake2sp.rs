//! BLAKE2sp with a 32-byte digest, the hash RAR 5 stores for files archived with `-htb`.
//!
//! BLAKE2s is written from RFC 7693. BLAKE2sp runs eight BLAKE2s leaves (fanout 8, depth 2, leaf i
//! at node offset i, the last leaf marked as the last node) over 64-byte blocks dealt out in turn,
//! and hashes the eight leaf digests with a root node; the tree parameters follow libarchive's
//! bundled BLAKE2 reference code (archive_blake2sp_ref.c, Samuel Neves, used under CC0 1.0).

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const BLOCK: usize = 64;
const OUT: usize = 32;
const DEGREE: usize = 8;

/// One BLAKE2s instance with the parameter block of a BLAKE2sp node.
#[derive(Clone)]
struct Blake2s {
    h: [u32; 8],
    t: [u32; 2],
    buf: [u8; BLOCK],
    buflen: usize,
    last_node: bool,
}

impl Blake2s {
    /// `node_offset` is the leaf number (0 for the root); `node_depth` is 0 for leaves, 1 for the
    /// root.
    fn new(node_offset: u32, node_depth: u8) -> Self {
        // Parameter block (RFC 7693 section 2.5 and the BLAKE2 tree mode): digest length 32,
        // key length 0, fanout 8, depth 2; leaf length 0; node offset; node depth; inner length 32.
        let p0 = OUT as u32 | (DEGREE as u32) << 16 | 2 << 24;
        let p3 = u32::from(node_depth) << 16 | (OUT as u32) << 24;
        let mut h = IV;
        h[0] ^= p0;
        h[2] ^= node_offset;
        h[3] ^= p3;
        Self {
            h,
            t: [0; 2],
            buf: [0; BLOCK],
            buflen: 0,
            last_node: false,
        }
    }

    fn increment(&mut self, n: u32) {
        self.t[0] = self.t[0].wrapping_add(n);
        if self.t[0] < n {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    fn compress(&mut self, block: &[u8; BLOCK], last: bool) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        if last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    /// Adds data. The last block is held back until more data comes or `finish` is called,
    /// because the final block is compressed with the final flag.
    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let fill = BLOCK - self.buflen;
        if data.len() > fill {
            self.buf[self.buflen..].copy_from_slice(&data[..fill]);
            self.buflen = 0;
            self.increment(BLOCK as u32);
            let block = self.buf;
            self.compress(&block, false);
            data = &data[fill..];
            while data.len() > BLOCK {
                self.increment(BLOCK as u32);
                let mut block = [0u8; BLOCK];
                block.copy_from_slice(&data[..BLOCK]);
                self.compress(&block, false);
                data = &data[BLOCK..];
            }
        }
        self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
        self.buflen += data.len();
    }

    fn finish(mut self) -> [u8; OUT] {
        self.increment(self.buflen as u32);
        for b in &mut self.buf[self.buflen..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; OUT];
        for (i, w) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// BLAKE2sp-256, fed in any number of pieces.
#[derive(Clone)]
pub(crate) struct Blake2sp {
    leaves: [Blake2s; DEGREE],
    root: Blake2s,
    buf: [u8; DEGREE * BLOCK],
    buflen: usize,
}

impl Blake2sp {
    pub(crate) fn new() -> Self {
        let mut leaves = [0u32, 1, 2, 3, 4, 5, 6, 7].map(|i| Blake2s::new(i, 0));
        leaves[DEGREE - 1].last_node = true;
        let mut root = Blake2s::new(0, 1);
        root.last_node = true;
        Self {
            leaves,
            root,
            buf: [0; DEGREE * BLOCK],
            buflen: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        let left = self.buflen;
        let fill = self.buf.len() - left;
        let mut left = left;
        if left > 0 && data.len() >= fill {
            self.buf[left..].copy_from_slice(&data[..fill]);
            for i in 0..DEGREE {
                let block: [u8; BLOCK] = {
                    let mut b = [0u8; BLOCK];
                    b.copy_from_slice(&self.buf[i * BLOCK..(i + 1) * BLOCK]);
                    b
                };
                self.leaves[i].update(&block);
            }
            data = &data[fill..];
            left = 0;
        }
        let stride = DEGREE * BLOCK;
        let whole = data.len() - data.len() % stride;
        for i in 0..DEGREE {
            let mut off = i * BLOCK;
            while off + BLOCK <= whole {
                self.leaves[i].update(&data[off..off + BLOCK]);
                off += stride;
            }
        }
        let rest = &data[whole..];
        self.buf[left..left + rest.len()].copy_from_slice(rest);
        self.buflen = left + rest.len();
    }

    pub(crate) fn finish(self) -> [u8; OUT] {
        let Self {
            leaves,
            mut root,
            buf,
            buflen,
        } = self;
        for (i, mut leaf) in leaves.into_iter().enumerate() {
            if buflen > i * BLOCK {
                let left = (buflen - i * BLOCK).min(BLOCK);
                leaf.update(&buf[i * BLOCK..i * BLOCK + left]);
            }
            root.update(&leaf.finish());
        }
        root.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// BLAKE2s-256 with the plain sequential parameter block, to check the compression function
    /// against RFC 7693's example.
    fn blake2s_256(data: &[u8]) -> [u8; OUT] {
        let mut s = Blake2s::new(0, 0);
        // Undo the tree parameters: fanout 1, depth 1, inner length 0.
        s.h = IV;
        s.h[0] ^= 0x0101_0020;
        s.update(data);
        s.finish()
    }

    #[test]
    fn rfc7693_abc() {
        assert_eq!(
            hex(&blake2s_256(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn pieces_do_not_change_the_digest() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i ^ (i >> 5)) as u8).collect();
        let mut whole = Blake2sp::new();
        whole.update(&data);
        let whole = whole.finish();
        for step in [1usize, 3, 63, 64, 65, 511, 512, 513, 1000] {
            let mut h = Blake2sp::new();
            for piece in data.chunks(step) {
                h.update(piece);
            }
            assert_eq!(h.finish(), whole, "pieces of {step}");
        }
    }
}

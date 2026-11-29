// Ported from libarchive's archive_read_support_format_rar.c (libarchive 3.8.11): create_code,
// add_value, new_node, make_table, make_table_recurse and read_next_symbol.
//
// Copyright (c) 2003-2007 Tim Kientzle
// Copyright (c) 2011 Andres Mejia
// Copyright (c) 2026 Josh Lambert
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! RAR 4 prefix codes: a tree built from code lengths, with a lookup table of up to 10 bits made
//! on first use.

use crate::bits::BitReader;
use crate::{Error, Result};

#[derive(Clone, Copy)]
struct TableEntry {
    length: u32,
    value: i32,
}

/// A prefix code. Tree nodes hold two branches; a leaf has both branches equal to its value;
/// an open branch is -1 or -2, as in libarchive.
#[derive(Default)]
pub(crate) struct HuffmanCode {
    tree: Vec<[i32; 2]>,
    minlength: i32,
    maxlength: i32,
    tablesize: u32,
    table: Option<Vec<TableEntry>>,
}

impl HuffmanCode {
    fn new_node(&mut self) {
        self.tree.push([-1, -2]);
    }

    /// Builds the code for symbols `0..lengths.len()` from their code lengths (0 = unused):
    /// codes are given in order of length, then of symbol.
    pub(crate) fn create(lengths: &[u8], maxlength: u8) -> Result<Self> {
        let mut code = Self {
            tree: Vec::with_capacity(2 * lengths.len()),
            minlength: i32::MAX,
            maxlength: i32::MIN,
            tablesize: 0,
            table: None,
        };
        code.new_node();
        let mut codebits: u32 = 0;
        let mut symbolsleft = lengths.len();
        for i in 1..=maxlength {
            for (j, &len) in lengths.iter().enumerate() {
                if len != i {
                    continue;
                }
                code.add_value(j as i32, codebits, u32::from(i))?;
                codebits += 1;
                symbolsleft -= 1;
                if symbolsleft == 0 {
                    break;
                }
            }
            if symbolsleft == 0 {
                break;
            }
            codebits <<= 1;
        }
        Ok(code)
    }

    fn add_value(&mut self, value: i32, codebits: u32, length: u32) -> Result<()> {
        self.table = None;
        self.maxlength = self.maxlength.max(length as i32);
        self.minlength = self.minlength.min(length as i32);
        let mut lastnode = 0usize;
        for bitpos in (0..length).rev() {
            let bit = ((codebits >> bitpos) & 1) as usize;
            // Leaf node check.
            if self.tree[lastnode][0] == self.tree[lastnode][1] {
                return Err(Error::Corrupt("prefix found"));
            }
            // Open branch check.
            if self.tree[lastnode][bit] < 0 {
                self.new_node();
                self.tree[lastnode][bit] = (self.tree.len() - 1) as i32;
            }
            // Set to branch.
            lastnode = self.tree[lastnode][bit] as usize;
        }
        if self.tree[lastnode] != [-1, -2] {
            return Err(Error::Corrupt("prefix found"));
        }
        // Set leaf value.
        self.tree[lastnode] = [value, value];
        Ok(())
    }

    fn make_table(&mut self) -> Result<()> {
        self.tablesize = if self.maxlength < self.minlength || self.maxlength > 10 {
            10
        } else {
            self.maxlength as u32
        };
        let mut table = vec![
            TableEntry {
                length: 0,
                value: 0
            };
            1 << self.tablesize
        ];
        self.make_table_recurse(0, &mut table, 0, self.tablesize)?;
        self.table = Some(table);
        Ok(())
    }

    fn make_table_recurse(
        &self,
        node: i32,
        table: &mut [TableEntry],
        depth: u32,
        maxdepth: u32,
    ) -> Result<()> {
        if node < 0 || node as usize >= self.tree.len() {
            return Err(Error::Corrupt("invalid location to Huffman tree specified"));
        }
        let n = self.tree[node as usize];
        let currtablesize = 1usize << (maxdepth - depth);
        if n[0] == n[1] {
            for e in &mut table[..currtablesize] {
                *e = TableEntry {
                    length: depth,
                    value: n[0],
                };
            }
        } else if depth == maxdepth {
            table[0] = TableEntry {
                length: maxdepth + 1,
                value: node,
            };
        } else {
            let (lo, hi) = table[..currtablesize].split_at_mut(currtablesize / 2);
            let r0 = self.make_table_recurse(n[0], lo, depth + 1, maxdepth);
            let r1 = self.make_table_recurse(n[1], hi, depth + 1, maxdepth);
            r0.and(r1)?;
        }
        Ok(())
    }

    /// Reads one symbol. `Ok(None)` means the input ended (libarchive: truncated data).
    pub(crate) fn read_symbol(&mut self, br: &mut BitReader<'_>) -> Result<Option<u32>> {
        if self.table.is_none() {
            self.make_table()?;
        }
        let tablesize = self.tablesize;
        // Look ahead (peek) at bits.
        if !br.read_ahead(tablesize) {
            return Ok(None);
        }
        let bits = br.bits(tablesize) as usize;
        let entry = match &self.table {
            Some(t) => t[bits],
            None => return Err(Error::Corrupt("Huffman table missing")),
        };
        if entry.length <= tablesize {
            // Skip length bits.
            br.consume(entry.length);
            return u32::try_from(entry.value)
                .map(Some)
                .map_err(|_| Error::Corrupt("invalid prefix code in bitstream"));
        }
        // Skip tablesize bits.
        br.consume(tablesize);
        let mut node = entry.value;
        let mut steps = 0;
        loop {
            let n = *self
                .tree
                .get(node as usize)
                .ok_or(Error::Corrupt("invalid prefix code in bitstream"))?;
            if n[0] == n[1] {
                return u32::try_from(n[0])
                    .map(Some)
                    .map_err(|_| Error::Corrupt("invalid prefix code in bitstream"));
            }
            steps += 1;
            if steps > 64 {
                return Err(Error::Corrupt("invalid prefix code in bitstream"));
            }
            if !br.read_ahead(1) {
                return Ok(None);
            }
            let bit = br.bits(1) as usize;
            br.consume(1);
            if n[bit] < 0 {
                return Err(Error::Corrupt("invalid prefix code in bitstream"));
            }
            node = n[bit];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits_to_bytes(bits: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = 0u8;
        let mut n = 0;
        for c in bits.chars().filter(|c| *c == '0' || *c == '1') {
            cur = cur << 1 | (c == '1') as u8;
            n += 1;
            if n == 8 {
                out.push(cur);
                cur = 0;
                n = 0;
            }
        }
        if n > 0 {
            out.push(cur << (8 - n));
        }
        out
    }

    #[test]
    fn canonical_codes_in_length_then_symbol_order() {
        // Lengths: A=2 B=1 C=3 D=3 -> B=0, A=10, C=110, D=111.
        let mut code = HuffmanCode::create(&[2, 1, 3, 3], 15).unwrap();
        let data = bits_to_bytes("0 10 110 111 0 111 10");
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        let got: Vec<u32> = (0..7)
            .map(|_| code.read_symbol(&mut br).unwrap().unwrap())
            .collect();
        assert_eq!(got, [1, 0, 2, 3, 1, 3, 0]);
    }

    #[test]
    fn long_codes_walk_the_tree_past_the_table() {
        // 13 symbols of lengths 1..12 and one more of 12: a complete code deeper than 10 bits.
        let mut lengths: Vec<u8> = (1..=12).collect();
        lengths.push(12);
        let mut code = HuffmanCode::create(&lengths, 15).unwrap();
        // Symbol 11 (length 12) is 111111111110, symbol 12 is 111111111111.
        // As in libarchive, a symbol is read only when a full table width (10 bits) is
        // available, so the input carries some padding after the last code.
        let data = bits_to_bytes("111111111110 111111111111 0 10 0000000000");
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        let got: Vec<u32> = (0..4)
            .map(|_| code.read_symbol(&mut br).unwrap().unwrap())
            .collect();
        assert_eq!(got, [11, 12, 0, 1]);
    }

    #[test]
    fn over_subscribed_and_empty_codes() {
        // Three codes of length 1 cannot all fit.
        assert!(HuffmanCode::create(&[1, 1, 1], 15).is_err());
        // An empty code builds, but reading from it is an error, as in libarchive.
        let mut empty = HuffmanCode::create(&[0, 0, 0], 15).unwrap();
        let data = [0u8; 4];
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        assert!(empty.read_symbol(&mut br).is_err());
    }

    #[test]
    fn incomplete_code_and_truncation() {
        // Only "0" is assigned: as in libarchive, the lookup table cannot be made for a code
        // with an open branch, so the first read fails.
        let mut code = HuffmanCode::create(&[1], 15).unwrap();
        let data = [0u8];
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        assert!(code.read_symbol(&mut br).is_err());
        // A complete code read past the end of the input reports truncation (None).
        let mut code = HuffmanCode::create(&[1, 1], 15).unwrap();
        let data = [0b1000_0000u8];
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        for _ in 0..8 {
            assert!(code.read_symbol(&mut br).unwrap().is_some());
        }
        assert_eq!(code.read_symbol(&mut br).unwrap(), None);
    }
}

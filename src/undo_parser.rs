use anyhow::{bail, Result};
use crate::models::TxOutUndo;

// ---------------------------------------------------------------------------
// Varint helpers
// ---------------------------------------------------------------------------

fn read_cvarint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut n: u64 = 0;
    loop {
        if *pos >= data.len() {
            bail!("read_cvarint: unexpected EOF at pos={}", *pos);
        }
        let ch = data[*pos];
        *pos += 1;
        n = (n << 7) | (ch & 0x7F) as u64;
        if ch & 0x80 != 0 {
            n = n.wrapping_add(1);
        } else {
            return Ok(n);
        }
    }
}

fn read_compact_size(data: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= data.len() {
        bail!("read_compact_size: EOF");
    }
    let first = data[*pos];
    *pos += 1;
    match first {
        0x00..=0xFC => Ok(first as u64),
        0xFD => {
            let v = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap());
            *pos += 2; Ok(v as u64)
        }
        0xFE => {
            let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
            *pos += 4; Ok(v as u64)
        }
        _ => {
            let v = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
            *pos += 8; Ok(v)
        }
    }
}

fn decompress_amount(x: u64) -> u64 {
    if x == 0 { return 0; }
    let x = x - 1;
    let e = (x % 10) as u32;
    let x = x / 10;
    let n = if e < 9 {
        let d = (x % 9) + 1;
        let x = x / 9;
        x * 10 + d
    } else {
        x + 1
    };
    n * 10u64.pow(e)
}

fn decompress_script(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let nsize = read_cvarint(data, pos)?;
    match nsize {
        0 => {
            if *pos + 20 > data.len() { bail!("P2PKH: need 20 bytes"); }
            let mut s = vec![0x76u8, 0xa9, 0x14];
            s.extend_from_slice(&data[*pos..*pos + 20]); s.extend_from_slice(&[0x88, 0xac]);
            *pos += 20; Ok(s)
        }
        1 => {
            if *pos + 20 > data.len() { bail!("P2SH: need 20 bytes"); }
            let mut s = vec![0xa9u8, 0x14];
            s.extend_from_slice(&data[*pos..*pos + 20]); s.push(0x87);
            *pos += 20; Ok(s)
        }
        2 | 3 => {
            if *pos + 32 > data.len() { bail!("P2PK-comp: need 32 bytes"); }
            let mut s = vec![0x21u8, nsize as u8];
            s.extend_from_slice(&data[*pos..*pos + 32]); s.push(0xac);
            *pos += 32; Ok(s)
        }
        4 | 5 => {
            if *pos + 32 > data.len() { bail!("P2PK-uncomp: need 32 bytes"); }
            let mut s = vec![0x41u8, 0x04];
            s.extend_from_slice(&data[*pos..*pos + 32]); s.extend_from_slice(&[0u8; 32]); s.push(0xac);
            *pos += 32; Ok(s)
        }
        n => {
            let len = (n - 6) as usize;
            if *pos + len > data.len() { bail!("raw: need {} bytes", len); }
            let sc = data[*pos..*pos + len].to_vec();
            *pos += len; Ok(sc)
        }
    }
}

// ---------------------------------------------------------------------------
// Parse undo payload
// ---------------------------------------------------------------------------

fn parse_undo_payload(payload: &[u8]) -> Result<Vec<Vec<TxOutUndo>>> {
    let mut pos = 0usize;
    let num_txs = read_compact_size(payload, &mut pos)? as usize;
    let mut block_undos: Vec<Vec<TxOutUndo>> = Vec::with_capacity(num_txs);

    println!("[DEBUG] Starting new block undo payload. num_txs={}", num_txs);

    for tx_i in 0..num_txs {
        let num_inputs = read_compact_size(payload, &mut pos)? as usize;
        let mut tx_undo: Vec<TxOutUndo> = Vec::with_capacity(num_inputs);

        if tx_i < 2 {
            println!("[DEBUG] tx_i={}, num_inputs={}", tx_i, num_inputs);
        }

        for inp_i in 0..num_inputs {
            let code = read_cvarint(payload, &mut pos)?;
            let height = (code >> 1) as u32;
            let is_coinbase = (code & 1) == 1;

            // FIX: Skip the backwards-compatibility nVersion dummy byte
            // (No asterisk needed here because pos is a local variable)
            pos += 1;

            let comp_amount = read_cvarint(payload, &mut pos)?;
            let value = decompress_amount(comp_amount);

            let script_pubkey = decompress_script(payload, &mut pos)
                .map_err(|e| anyhow::anyhow!("tx_undo[{}] inp[{}]: {}", tx_i, inp_i, e))?;

            tx_undo.push(TxOutUndo {
                _height: height,
                _is_coinbase: is_coinbase,
                value,
                script_pubkey,
            });
        }
        block_undos.push(tx_undo);
    }
    Ok(block_undos)
}

pub fn parse_block_undo(rev_decoded: &[u8], pos: &mut usize) -> Result<Vec<Vec<TxOutUndo>>> {
    if *pos + 8 > rev_decoded.len() {
        bail!("parse_block_undo: not enough data for 8-byte header");
    }

    let _magic = u32::from_le_bytes(rev_decoded[*pos..*pos + 4].try_into().unwrap());
    let payload_size = u32::from_le_bytes(rev_decoded[*pos + 4..*pos + 8].try_into().unwrap()) as usize;
    *pos += 8;

    if *pos + payload_size + 32 > rev_decoded.len() {
        *pos = rev_decoded.len(); 
        bail!("parse_block_undo: truncated payload");
    }

    let undo_data = &rev_decoded[*pos..*pos + payload_size];
    *pos += payload_size + 32;

    parse_undo_payload(undo_data)
}
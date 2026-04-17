use crate::models::*;
use crate::varint::*;
use sha2::{Digest, Sha256};

pub fn parse_tx(raw: &[u8]) -> Result<ParsedTx, String> {
    let mut pos = 0;

    // 1. Version
    if raw.len() < 4 { return Err("Tx too short".into()); }
    let version = read_u32_le(raw, &mut pos);

    // 2. Check for SegWit Marker/Flag
    let mut segwit = false;
    // If next byte is 0, and byte after is 1, it's SegWit (BIP141)
    if pos + 2 <= raw.len() && raw[pos] == 0x00 && raw[pos + 1] == 0x01 {
        segwit = true;
        pos += 2;
    }

    // 3. Inputs
    let vin_count = read_varint(raw, &mut pos) as usize;
    let mut inputs = Vec::new();

    for _ in 0..vin_count {
        if pos + 36 > raw.len() { return Err("Unexpected EOF in inputs".into()); }
        let txid_bytes = &raw[pos..pos + 32];
        let prev_txid = hex::encode(txid_bytes.iter().rev().cloned().collect::<Vec<_>>());
        pos += 32;

        let prev_vout = read_u32_le(raw, &mut pos);

        let script_len = read_varint(raw, &mut pos) as usize;
        if pos + script_len > raw.len() { return Err("Script too long".into()); }
        let script_sig = raw[pos..pos + script_len].to_vec();
        pos += script_len;

        let sequence = read_u32_le(raw, &mut pos);

        inputs.push(ParsedInput {
            prev_txid,
            prev_vout,
            script_sig,
            sequence,
            witness: Vec::new(), // Populated later
        });
    }

    // 4. Outputs
    let vout_count = read_varint(raw, &mut pos) as usize;
    let mut outputs = Vec::new();

    for _ in 0..vout_count {
        if pos + 8 > raw.len() { return Err("Unexpected EOF in outputs".into()); }
        let value = read_u64_le(raw, &mut pos);
        let script_len = read_varint(raw, &mut pos) as usize;
        if pos + script_len > raw.len() { return Err("Script too long".into()); }
        let script_pubkey = raw[pos..pos + script_len].to_vec();
        pos += script_len;

        outputs.push(ParsedOutput {
            value,
            script_pubkey,
        });
    }

    // 5. Witnesses (if SegWit)
    if segwit {
        for input in inputs.iter_mut() {
            let count = read_varint(raw, &mut pos) as usize;
            for _ in 0..count {
                let size = read_varint(raw, &mut pos) as usize;
                if pos + size > raw.len() { return Err("Witness item too long".into()); }
                let item = raw[pos..pos + size].to_vec();
                pos += size;
                input.witness.push(item);
            }
        }
    }

    // 6. Locktime
    if pos + 4 > raw.len() { return Err("Unexpected EOF at locktime".into()); }
    let locktime = read_u32_le(raw, &mut pos);

    // CRITICAL FIX: Slice the raw data to exactly what was consumed.
    // This prevents `tx.raw` from containing the rest of the block buffer.
    let tx_bytes = &raw[0..pos];

    // 7. Calculate IDs using ONLY the transaction bytes
    let txid = compute_txid(tx_bytes, segwit);
    let wtxid = if segwit { Some(compute_wtxid(tx_bytes)) } else { None };

    // 8. Weight/Vbytes
    let (weight, vbytes) = compute_weight_vbytes(tx_bytes, segwit);

    Ok(ParsedTx {
        version,
        segwit,
        inputs,
        outputs,
        locktime,
        raw: tx_bytes.to_vec(), // Store only the transaction bytes
        txid,
        wtxid,
        weight,
        vbytes
    })
}

fn double_sha256(data: &[u8]) -> Vec<u8> {
    let h1 = Sha256::digest(data);
    let h2 = Sha256::digest(&h1);
    h2.to_vec()
}

fn compute_txid(raw: &[u8], is_segwit: bool) -> String {
    if !is_segwit {
        let hash = double_sha256(raw);
        return hex::encode(hash.iter().rev().cloned().collect::<Vec<_>>());
    }
    // If SegWit, strip witness data to get legacy txid
    let stripped = serialize_legacy_from_raw(raw);
    let hash = double_sha256(&stripped);
    hex::encode(hash.iter().rev().cloned().collect::<Vec<_>>())
}

fn compute_wtxid(raw: &[u8]) -> String {
    let hash = double_sha256(raw);
    hex::encode(hash.iter().rev().cloned().collect::<Vec<_>>())
}

// Helper to strip witness data for TXID calculation
fn serialize_legacy_from_raw(raw: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let mut out = Vec::new();
    
    // Version
    out.extend_from_slice(&raw[0..4]);
    pos += 4;
    
    // Skip Marker (00) Flag (01)
    pos += 2; 
    
    // Inputs
    let vin_count = read_varint(raw, &mut pos);
    crate::varint::write_varint(&mut out, vin_count);
    
    for _ in 0..vin_count {
        // PrevTxId (32) + Vout (4)
        out.extend_from_slice(&raw[pos..pos+36]);
        pos += 36;
        // ScriptSig
        let sl = read_varint(raw, &mut pos);
        let sl_usize = sl as usize;
        crate::varint::write_varint(&mut out, sl);
        out.extend_from_slice(&raw[pos..pos+sl_usize]);
        pos += sl_usize;
        // Sequence
        out.extend_from_slice(&raw[pos..pos+4]);
        pos += 4;
    }
    
    // Outputs
    let vout_count = read_varint(raw, &mut pos);
    crate::varint::write_varint(&mut out, vout_count);
    for _ in 0..vout_count {
        // Value (8)
        out.extend_from_slice(&raw[pos..pos+8]);
        pos += 8;
        // ScriptPubkey
        let sl = read_varint(raw, &mut pos);
        let sl_usize = sl as usize;
        crate::varint::write_varint(&mut out, sl);
        out.extend_from_slice(&raw[pos..pos+sl_usize]);
        pos += sl_usize;
    }
    
    // Skip witnesses in raw
    for _ in 0..vin_count {
        let count = read_varint(raw, &mut pos);
        for _ in 0..count {
            let size = read_varint(raw, &mut pos) as usize;
            pos += size;
        }
    }
    
    // Locktime
    out.extend_from_slice(&raw[pos..pos+4]);
    
    out
}

pub fn compute_weight_vbytes(raw: &[u8], segwit: bool) -> (usize, usize) {
    if !segwit {
        let size = raw.len();
        return (size * 4, size);
    }
    
    let stripped = serialize_legacy_from_raw(raw);
    let base_size = stripped.len();
    let total_size = raw.len();
    
    let weight = (base_size * 3) + total_size;
    let vbytes = (weight + 3) / 4; 
    
    (weight, vbytes)
}
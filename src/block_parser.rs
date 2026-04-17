use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::analysis::analyze_transaction;
use crate::merkle::compute_merkle_root;
use crate::models::FixturePrevout;
use crate::out_models::*;
use crate::parser::parse_tx;
use crate::undo_parser::parse_block_undo;
use crate::varint::read_varint;

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(data);
    Sha256::digest(&h1).into()
}

/// Encode bytes as hex in reversed order (Bitcoin's standard display convention).
fn hex_rev(b: &[u8]) -> String {
    hex::encode(b.iter().rev().cloned().collect::<Vec<_>>())
}

/// Apply XOR obfuscation key to a slice, given the slice's starting offset in
/// the original file so that the key index stays consistent.
fn xor_decode(data: &[u8], file_offset: usize, key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[(file_offset + i) % key.len()])
        .collect()
}

/// Extract the BIP34 block height from a coinbase scriptSig.
/// The scriptSig begins with a minimally-encoded little-endian push of the height.
fn extract_bip34_height(script_sig: &[u8]) -> Option<u32> {
    if script_sig.is_empty() {
        return None;
    }
    let push_len = script_sig[0] as usize;
    if push_len == 0 || push_len > 4 || 1 + push_len > script_sig.len() {
        return None;
    }
    let mut buf = [0u8; 4];
    buf[..push_len].copy_from_slice(&script_sig[1..1 + push_len]);
    Some(u32::from_le_bytes(buf))
}

// ---------------------------------------------------------------------------
// BlockParser — public struct
// ---------------------------------------------------------------------------

pub struct BlockParser {
    /// Raw bytes of blk*.dat, XOR-decoded upfront so parsers see clean data.
    blk_decoded: Vec<u8>,
    /// Raw bytes of rev*.dat, XOR-decoded upfront.
    rev_decoded: Vec<u8>,
}

impl BlockParser {
    pub fn new(blk_path: &str, rev_path: &str, xor_path: &str) -> Result<Self> {
        let blk_raw = fs::read(blk_path)?;
        let rev_raw = fs::read(rev_path)?;

        // Load the XOR key.  Bitcoin Core writes it as raw bytes (may be empty).
        // An all-zero or empty key means no obfuscation.
        let xor_raw = fs::read(xor_path).unwrap_or_default();
        let xor_key: Vec<u8> = if xor_raw.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            xor_raw
        };

        eprintln!(
            "[block_parser] blk={} bytes, rev={} bytes, xor_key={} bytes",
            blk_raw.len(), rev_raw.len(), xor_key.len()
        );

        // XOR-decode both files upfront.  Every byte at file offset `i` is
        // XOR'd with key[i % key.len()].  When the key is empty this is a no-op.
        let blk_decoded = xor_decode(&blk_raw, 0, &xor_key);
        let rev_decoded = xor_decode(&rev_raw, 0, &xor_key);

        Ok(Self { blk_decoded, rev_decoded })
    }

    /// Iterate over every block record in blk_decoded, parse each one, and
    /// write `out/<block_hash>.json` for every block that parses successfully.
    pub fn parse_all(&self, out_dir: &Path) -> Result<()> {
        let mut blk_pos = 0usize;
        let mut rev_pos = 0usize;
        let mut block_idx  = 0usize;
        let mut written    = 0usize;

        while blk_pos + 8 <= self.blk_decoded.len() {
            // --- Read the 8-byte record header: [magic u32 LE][block_size u32 LE] ---
            let magic      = u32::from_le_bytes(self.blk_decoded[blk_pos..blk_pos + 4].try_into().unwrap());
            let block_size = u32::from_le_bytes(self.blk_decoded[blk_pos + 4..blk_pos + 8].try_into().unwrap()) as usize;
            blk_pos += 8;

            // A magic of 0 means we've hit the padding at the end of the file.
            if magic == 0 {
                break;
            }

            if blk_pos + block_size > self.blk_decoded.len() {
                eprintln!("[block {}] truncated block data, stopping", block_idx);
                break;
            }

            let block_data = &self.blk_decoded[blk_pos..blk_pos + block_size];
            blk_pos += block_size;

            match parse_single_block(block_data, &self.rev_decoded, &mut rev_pos) {
                Ok((block_hash, json)) => {
                    let path = out_dir.join(format!("{}.json", block_hash));
                    match fs::write(&path, &json) {
                        Ok(_) => {
                            eprintln!("[block {}] wrote {}", block_idx, path.display());
                            written += 1;
                        }
                        Err(e) => eprintln!("[block {}] write error: {}", block_idx, e),
                    }
                }
                Err(e) => {
                    eprintln!("[block {}] parse error: {}", block_idx, e);
                }
            }

            block_idx += 1;
        }

        eprintln!("[parse_all] done: {} blocks scanned, {} files written", block_idx, written);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Core per-block logic
// ---------------------------------------------------------------------------

fn parse_single_block(
    data: &[u8],
    rev_decoded: &[u8],
    rev_pos: &mut usize,
) -> Result<(String, String)> {
    // -----------------------------------------------------------------------
    // 1. Parse the 80-byte block header
    // -----------------------------------------------------------------------
    if data.len() < 80 {
        bail!("block header too short: {} bytes", data.len());
    }

    let block_hash      = hex_rev(&double_sha256(&data[0..80]));
    let version         = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let prev_block_hash = hex_rev(&data[4..36]);
    let merkle_root_hdr = hex_rev(&data[36..68]);
    let timestamp       = u32::from_le_bytes(data[68..72].try_into().unwrap());
    let bits            = hex_rev(&data[72..76]);
    let nonce           = u32::from_le_bytes(data[76..80].try_into().unwrap());

    // -----------------------------------------------------------------------
    // 2. Parse all transactions
    // -----------------------------------------------------------------------
    let mut pos = 80usize;
    let tx_count = read_varint(data, &mut pos) as usize;
    if tx_count == 0 {
        bail!("block has 0 transactions");
    }

    let mut txs = Vec::with_capacity(tx_count);
    for i in 0..tx_count {
        let tx = parse_tx(&data[pos..])
            .map_err(|e| anyhow::anyhow!("TX {}: {}", i, e))?;
        pos += tx.raw.len();
        txs.push(tx);
    }

    // -----------------------------------------------------------------------
    // 3. Verify merkle root
    // -----------------------------------------------------------------------
    let txids: Vec<String> = txs.iter().map(|t| t.txid.clone()).collect();
    let computed_merkle  = compute_merkle_root(&txids);
    let merkle_root_valid = computed_merkle == merkle_root_hdr;

    // -----------------------------------------------------------------------
    // 4. Validate coinbase (first transaction)
    // -----------------------------------------------------------------------
    let coinbase_tx = &txs[0];
    let is_coinbase  = coinbase_tx.inputs.len() == 1
        && coinbase_tx.inputs[0].prev_txid == "0".repeat(64)
        && coinbase_tx.inputs[0].prev_vout == 0xFFFF_FFFF;

    if !is_coinbase {
        bail!("first transaction is not a valid coinbase");
    }

    let coinbase_script_hex  = hex::encode(&coinbase_tx.inputs[0].script_sig);
    let bip34_height         = extract_bip34_height(&coinbase_tx.inputs[0].script_sig);
    let coinbase_total_out: u64 = coinbase_tx.outputs.iter().map(|o| o.value).sum();

    // -----------------------------------------------------------------------
    // 5. Parse undo data for non-coinbase inputs
    // -----------------------------------------------------------------------
    // The rev file has one record per block, containing undo entries for every
    // non-coinbase transaction in that block (i.e., txs[1..]).
    // block_undos[i] corresponds to txs[i+1].
    let block_undos = parse_block_undo(rev_decoded, rev_pos)?;

    // -----------------------------------------------------------------------
    // 6. Analyze every transaction
    // -----------------------------------------------------------------------
    let mut analyzed_txs: Vec<TxOutput>              = Vec::with_capacity(tx_count);
    let mut total_fees:    u64                        = 0;
    let mut total_weight:  usize                      = 0;
    let mut script_type_summary: HashMap<String, usize> = HashMap::new();

    // --- Coinbase (tx index 0) ---
    // Prevouts for the coinbase input are dummy (no real spent output).
    {
        let dummy_prevouts: Vec<FixturePrevout> = coinbase_tx.inputs.iter().map(|inp| {
            FixturePrevout {
                txid: inp.prev_txid.clone(),
                vout: inp.prev_vout,
                value_sats: 0,
                script_pubkey_hex: String::new(),
            }
        }).collect();

        let analyzed = analyze_transaction(txs[0].clone(), dummy_prevouts);
        total_weight += analyzed.weight;
        for vout in &analyzed.vout {
            *script_type_summary.entry(vout.script_type.clone()).or_insert(0) += 1;
        }
        analyzed_txs.push(analyzed);
    }

    // --- Non-coinbase transactions (tx index 1..) ---
    for (i, tx) in txs.iter().enumerate().skip(1) {
        let undo_idx = i - 1; // block_undos[0] corresponds to txs[1]

        if undo_idx >= block_undos.len() {
            bail!("TX {}: no undo entry (have {})", i, block_undos.len());
        }
        let tx_undo = &block_undos[undo_idx];

        if tx_undo.len() < tx.inputs.len() {
            bail!(
                "TX {}: {} inputs but undo has only {} entries",
                i, tx.inputs.len(), tx_undo.len()
            );
        }

        // Build prevouts from the undo data, matched by input order.
        let prevouts: Vec<FixturePrevout> = tx.inputs.iter().enumerate().map(|(j, inp)| {
            let coin = &tx_undo[j];
            FixturePrevout {
                txid: inp.prev_txid.clone(),
                vout: inp.prev_vout,
                value_sats: coin.value,
                script_pubkey_hex: hex::encode(&coin.script_pubkey),
            }
        }).collect();

        let analyzed = analyze_transaction(tx.clone(), prevouts);
        total_fees   += analyzed.fee_sats;
        total_weight += analyzed.weight;
        for vout in &analyzed.vout {
            *script_type_summary.entry(vout.script_type.clone()).or_insert(0) += 1;
        }
        analyzed_txs.push(analyzed);
    }

    // -----------------------------------------------------------------------
    // 7. Compute block-level stats
    // -----------------------------------------------------------------------
    let total_vbytes  = (total_weight + 3) / 4;
    let avg_fee_rate  = if total_vbytes > 0 {
        (total_fees as f64 / total_vbytes as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };

    // -----------------------------------------------------------------------
    // 8. Build and serialize the output
    // -----------------------------------------------------------------------
    let output = BlockOutput {
        ok:   true,
        mode: "block".into(),
        block_header: HeaderOut {
            version,
            prev_block_hash,
            merkle_root: merkle_root_hdr,
            merkle_root_valid,
            timestamp,
            bits,
            nonce,
            block_hash: block_hash.clone(),
        },
        tx_count,
        coinbase: CoinbaseOut {
            bip34_height,
            coinbase_script_hex,
            total_output_sats: coinbase_total_out,
        },
        transactions: analyzed_txs,
        block_stats: BlockStats {
            total_fees_sats:      total_fees,
            total_weight,
            avg_fee_rate_sat_vb:  avg_fee_rate,
            script_type_summary,
        },
    };

    Ok((block_hash, serde_json::to_string_pretty(&output)?))
}
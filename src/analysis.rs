use crate::models::*;
use crate::out_models::*;
use crate::scripts::*;

pub fn analyze_transaction(tx: ParsedTx, prevouts: Vec<FixturePrevout>) -> TxOutput {
    let mut warnings = Vec::new();
    let mut vin_out = Vec::new();
    let mut total_input_sats = 0;

    // Process Inputs
    for (_idx, input) in tx.inputs.iter().enumerate() {
        // Find match
        let prev = prevouts.iter().find(|p| p.txid == input.prev_txid && p.vout == input.prev_vout);
        
        if prev.is_none() {
            // ERROR: Missing prevout (handled in main, but here we might panic or return dummy)
        }
        let prev = prev.unwrap();
        total_input_sats += prev.value_sats;

        let script_type = classify_input(&input.script_sig, &input.witness, &hex::decode(&prev.script_pubkey_hex).unwrap_or_default());
        let address = generate_address(&hex::decode(&prev.script_pubkey_hex).unwrap_or_default(), "mainnet");

        // Witness hex dump
        let witness_strs: Vec<String> = input.witness.iter().map(|w| hex::encode(w)).collect();
        
        // Relative Timelock (BIP68)
        let relative_timelock = if input.sequence & (1 << 31) != 0 {
            RelativeTimelock { enabled: false, r#type: None, value: None }
        } else {
            let is_time = input.sequence & (1 << 22) != 0;
            let value = input.sequence & 0xFFFF;
            RelativeTimelock {
                enabled: true,
                r#type: Some(if is_time { "time".into() } else { "blocks".into() }),
                value: Some(value),
            }
        };

        vin_out.push(VinOut {
            txid: input.prev_txid.clone(),
            vout: input.prev_vout,
            sequence: input.sequence,
            script_sig_hex: hex::encode(&input.script_sig),
            script_asm: disassemble(&input.script_sig),
            witness: witness_strs,
            script_type: script_type.as_str().into(),
            address,
            prevout: PrevoutOut {
                value_sats: prev.value_sats,
                script_pubkey_hex: prev.script_pubkey_hex.clone(),
            },
            relative_timelock,
        });
    }

    // Process Outputs
    let mut vout_out = Vec::new();
    let mut total_output_sats = 0;
    
    for (i, out) in tx.outputs.iter().enumerate() {
        total_output_sats += out.value;
        let script_type = classify_output_script(&out.script_pubkey);
        let address = generate_address(&out.script_pubkey, "mainnet");

        // DUST Warning
        if script_type != ScriptType::OpReturn && out.value < 546 {
            warnings.push(Warning { code: "DUST_OUTPUT".into() });
        }
        if script_type == ScriptType::Unknown {
            warnings.push(Warning { code: "UNKNOWN_OUTPUT_SCRIPT".into() });
        }

        let mut op_ret_data = None;
        if script_type == ScriptType::OpReturn {
             let (hex, utf8, proto) = parse_op_return_data(&out.script_pubkey);
             op_ret_data = Some(OpReturnData {
                 op_return_data_hex: hex,
                 op_return_data_utf8: utf8,
                 op_return_protocol: proto,
             });
        }

        vout_out.push(VoutOut {
            n: i as u32,
            value_sats: out.value,
            script_pubkey_hex: hex::encode(&out.script_pubkey),
            script_asm: disassemble(&out.script_pubkey),
            script_type: script_type.as_str().into(),
            address,
            op_return_data_hex: op_ret_data.as_ref().map(|o| o.op_return_data_hex.clone()),
            op_return_data_utf8: op_ret_data.as_ref().and_then(|o| o.op_return_data_utf8.clone()),
            op_return_protocol: op_ret_data.as_ref().map(|o| o.op_return_protocol.clone()),
        });
    }

    // Fee
    let fee_sats = total_input_sats.saturating_sub(total_output_sats);
    let fee_rate = fee_sats as f64 / tx.vbytes as f64;

    if fee_sats > 1_000_000 || fee_rate > 200.0 {
        warnings.push(Warning { code: "HIGH_FEE".into() });
    }

    let rbf = tx.inputs.iter().any(|i| i.sequence < 0xFFFFFFFE);
    if rbf {
        warnings.push(Warning { code: "RBF_SIGNALING".into() });
    }
    
    // Segwit Savings
    let segwit_savings = if tx.segwit {
        // "weight if legacy" = total_bytes * 4
        let weight_legacy = tx.raw.len() * 4;
        let savings_pct = ((weight_legacy as f64 - tx.weight as f64) / weight_legacy as f64) * 100.0;
        
        // Approximate witness bytes?
        // raw_len = base + witness
        // weight = base*4 + witness
        // weight - raw_len = base*3
        // base = (weight - raw_len) / 3
        let base_len = (tx.weight - tx.raw.len()) / 3;
        let witness_len = tx.raw.len() - base_len;
        
        Some(SegwitSavings {
             witness_bytes: witness_len,
             non_witness_bytes: base_len,
             total_bytes: tx.raw.len(),
             weight_actual: tx.weight,
             weight_if_legacy: weight_legacy,
             savings_pct: (savings_pct * 100.0).round() / 100.0,
        })
    } else {
        None
    };

    let (lt_type, lt_val) = if tx.locktime == 0 {
        ("none", 0)
    } else if tx.locktime < 500_000_000 {
        ("block_height", tx.locktime)
    } else {
        ("unix_timestamp", tx.locktime)
    };

    TxOutput {
        ok: true,
        network: "mainnet".into(),
        segwit: tx.segwit,
        txid: tx.txid,
        wtxid: tx.wtxid,
        version: tx.version,
        locktime: tx.locktime,
        size_bytes: tx.raw.len(),
        weight: tx.weight,
        vbytes: tx.vbytes,
        total_input_sats,
        total_output_sats,
        fee_sats,
        fee_rate_sat_vb: (fee_rate * 100.0).round() / 100.0,
        rbf_signaling: rbf,
        locktime_type: lt_type.into(),
        locktime_value: lt_val,
        segwit_savings,
        vin: vin_out,
        vout: vout_out,
        warnings,
    }
}
use serde::Serialize;

#[derive(Serialize)]
pub struct BlockOutput {
    pub ok: bool,
    pub mode: String,
    pub block_header: HeaderOut,
    pub tx_count: usize,
    pub coinbase: CoinbaseOut,
    pub transactions: Vec<TxOutput>,
    pub block_stats: BlockStats,
}

#[derive(Serialize)]
pub struct HeaderOut {
    pub version: u32,
    pub prev_block_hash: String,
    pub merkle_root: String,
    pub merkle_root_valid: bool,
    pub timestamp: u32,
    pub bits: String,
    pub nonce: u32,
    pub block_hash: String,
}

#[derive(Serialize)]
pub struct CoinbaseOut {
    pub bip34_height: Option<u32>,
    pub coinbase_script_hex: String,
    pub total_output_sats: u64,
}

#[derive(Serialize)]
pub struct BlockStats {
    pub total_fees_sats: u64,
    pub total_weight: usize,
    pub avg_fee_rate_sat_vb: f64,
    pub script_type_summary: std::collections::HashMap<String, usize>,
}

#[derive(Serialize)]
pub struct TxOutput {
    pub ok: bool,
    pub network: String,
    pub segwit: bool,
    pub txid: String,
    pub wtxid: Option<String>,
    pub version: u32,
    pub locktime: u32,
    pub size_bytes: usize,
    pub weight: usize,
    pub vbytes: usize,
    pub total_input_sats: u64,
    pub total_output_sats: u64,
    pub fee_sats: u64,
    pub fee_rate_sat_vb: f64,
    pub rbf_signaling: bool,
    pub locktime_type: String,
    pub locktime_value: u32,
    pub segwit_savings: Option<SegwitSavings>,
    pub vin: Vec<VinOut>,
    pub vout: Vec<VoutOut>,
    pub warnings: Vec<Warning>,
}

#[derive(Serialize)]
pub struct SegwitSavings {
    pub witness_bytes: usize,
    pub non_witness_bytes: usize,
    pub total_bytes: usize,
    pub weight_actual: usize,
    pub weight_if_legacy: usize,
    pub savings_pct: f64,
}

#[derive(Serialize)]
pub struct VinOut {
    pub txid: String,
    pub vout: u32,
    pub sequence: u32,
    pub script_sig_hex: String,
    pub script_asm: String,
    pub witness: Vec<String>,
    pub script_type: String,
    pub address: Option<String>,
    pub prevout: PrevoutOut,
    pub relative_timelock: RelativeTimelock,
}

#[derive(Serialize)]
pub struct PrevoutOut {
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

#[derive(Serialize)]
pub struct RelativeTimelock {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u32>,
}

#[derive(Serialize)]
pub struct VoutOut {
    pub n: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
    pub script_asm: String,
    pub script_type: String,
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_data_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_data_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_protocol: Option<String>,
}

#[derive(Serialize)]
pub struct Warning {
    pub code: String,
}

// Helper struct used in analysis.rs to hold OP_RETURN data before serialization
pub struct OpReturnData {
    pub op_return_data_hex: String,
    pub op_return_data_utf8: Option<String>,
    pub op_return_protocol: String,
}
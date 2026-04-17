use serde::Deserialize;

// We define ParsedInput right here, so we don't need to 'use' it.

#[derive(Debug, Clone)]
pub struct ParsedTx {
    pub version: u32,
    pub segwit: bool,
    pub inputs: Vec<ParsedInput>,   // Uses the struct defined below
    pub outputs: Vec<ParsedOutput>, // Uses the struct defined below
    pub locktime: u32,
    pub raw: Vec<u8>,
    pub txid: String,
    pub wtxid: Option<String>,
    pub weight: usize,
    pub vbytes: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedInput {
    pub prev_txid: String,
    pub prev_vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>, // The witness stack
}

#[derive(Debug, Clone)]
pub struct ParsedOutput {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

// --- Fixture Structs (for loading the JSON file) ---

#[derive(Deserialize)]
pub struct TxFixture {
    pub raw_tx: String,
    pub prevouts: Vec<FixturePrevout>,
}

#[derive(Deserialize)]
pub struct FixturePrevout {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}


// TxUndo is just a collection of Undo records for the inputs of a transaction
#[derive(Debug, Clone)]
pub struct TxOutUndo {
    pub _height: u32,
    pub _is_coinbase: bool,
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}
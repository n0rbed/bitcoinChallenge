// main.rs
mod parser;
mod models;
mod varint;
mod scripts;
mod analysis;
mod out_models;
mod block_parser;
mod undo_parser;
mod merkle;

use std::fs;
use std::path::Path;
use clap::Parser;
use crate::models::TxFixture;
use anyhow::{Context, Result, bail};

#[derive(Parser)]
#[command(name = "chainlens")]
struct Cli {
    /// Path to the fixture JSON file (Single Transaction Mode)
    #[arg(required_unless_present = "block")]
    fixture: Option<String>,

    /// Block parsing mode: --block <blk> <rev> <xor>
    #[arg(long, num_args = 3, value_names = ["BLK", "REV", "XOR"])]
    block: Option<Vec<String>>,
}

fn main() {
    let cli = Cli::parse();

    if let Some(block_args) = cli.block {
        let blk = &block_args[0];
        let rev = &block_args[1];
        let xor = &block_args[2];
        
        let out_dir = Path::new("out");
        if !out_dir.exists() {
            fs::create_dir(out_dir).expect("Failed to create out dir");
        }

        let parser = block_parser::BlockParser::new(blk, rev, xor)
            .expect("Failed to init block parser");
            
        parser.parse_all(out_dir).expect("Failed to parse blocks");
    } else if let Some(fixture_path) = cli.fixture {
        if let Err(e) = run_tx_mode(&fixture_path) {
            // Requirement: On error, print JSON error to stdout and exit 1
            let err_json = serde_json::json!({
                "ok": false,
                "error": {
                    "code": "RuntimeError",
                    "message": e.to_string()
                }
            });
            println!("{}", err_json);
            std::process::exit(1);
        }
    }
}

fn run_tx_mode(path: &str) -> Result<()> {
    // A. Read the Fixture File
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read fixture file: {}", path))?;
    
    // B. Parse JSON wrapper
    let fixture: TxFixture = serde_json::from_str(&content)
        .context("Failed to parse fixture JSON structure")?;
    
    // C. Convert Hex String -> Raw Bytes
    let raw_tx = hex::decode(&fixture.raw_tx)
        .context("Failed to decode raw_tx hex string")?;
    
    // D. PARSE: Turn Raw Bytes into Rust Struct (parser.rs)
    let parsed = parser::parse_tx(&raw_tx)
        .map_err(|e| anyhow::anyhow!("Transaction parse error: {}", e))?;
    
    // E. VALIDATE: Ensure all inputs in the TX exist in the 'prevouts' JSON
    // The challenge guarantees prevouts are provided, but we must check.
    for (i, input) in parsed.inputs.iter().enumerate() {
        let found = fixture.prevouts.iter().any(|p| 
            p.txid == input.prev_txid && p.vout == input.prev_vout
        );
        
        if !found {
            bail!("Input #{} references {}:{} which is missing from fixture prevouts", 
                  i, input.prev_txid, input.prev_vout);
        }
    }

    // F. ANALYZE: Combine ParsedTx + Prevouts to get Fees, Weights, Addresses (analysis.rs)
    let output = analysis::analyze_transaction(parsed, fixture.prevouts);
    
    // G. Serialize Output to JSON
    let json_output = serde_json::to_string_pretty(&output)?;
    
    // H. Write to out/<txid>.json
    let out_dir = Path::new("out");
    if !out_dir.exists() {
        fs::create_dir(out_dir).context("Failed to create 'out' directory")?;
    }
    
    let filename = out_dir.join(format!("{}.json", output.txid));
    fs::write(&filename, &json_output)
        .with_context(|| format!("Failed to write output to {:?}", filename))?;
    
    // I. Print to stdout (Required by spec)
    println!("{}", json_output);
    
    Ok(())
}
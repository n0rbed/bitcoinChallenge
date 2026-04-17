use sha2::{Sha256, Digest};

pub fn compute_merkle_root(txids: &[String]) -> String {
    if txids.is_empty() { return "00".repeat(32); }

    let mut hashes: Vec<Vec<u8>> = txids.iter()
        .map(|hex| hex::decode(hex).unwrap().into_iter().rev().collect()) // Decode and Reverse to internal byte order
        .collect();

    while hashes.len() > 1 {
        let mut next_level = Vec::new();
        
        for i in (0..hashes.len()).step_by(2) {
            let h1 = &hashes[i];
            let h2 = if i + 1 < hashes.len() { &hashes[i+1] } else { h1 }; // Duplicate last if odd

            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(h1);
            combined.extend_from_slice(h2);

            let first = Sha256::digest(&combined);
            let second = Sha256::digest(&first);
            next_level.push(second.to_vec());
        }
        hashes = next_level;
    }

    // Return reversed hex (RPC display order)
    hex::encode(hashes[0].iter().rev().cloned().collect::<Vec<_>>())
}
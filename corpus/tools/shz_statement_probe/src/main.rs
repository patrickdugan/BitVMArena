//! Statement-layer probe of two SatsHedgeZero provers, on the target's own native functions.
//!
//! Target A: `lightninger_dlc_batch_relation` (the DLC batcher's settlement relation and the
//! 304-byte statement its SP1 guest commits). Target B: the V3 clearing step of
//! `lightninger_bitvm3_clearing`, synthesized on Nova's `TestConstraintSystem` (a constraint
//! check of one step; no fold, no compression, no SP1).
//!
//! Usage: `shz-statement-probe <artifacts/regtest dir> [SatsHedgeZero checkout] > probe.json`
//!
//! The probe loads the recorded regtest fixture, reproduces the recorded statement byte for
//! byte, then feeds mutated inputs to the same functions and reports, per probe, whether the
//! target accepted and which statement fields changed. Rebuilt settlements carry no witnesses:
//! nothing here says Bitcoin would accept them. A mutation that also needs a new Nova proof to
//! reach the SP1 guest is marked `needs_new_clearing_proof`; no such proof is produced here.
use lightninger_dlc_batch_relation as rel;
use rel::H32;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, panic,
    path::{Path, PathBuf},
};

const TARGET_REPO: &str = "https://github.com/patrickdugan/SatsHedgeZero";
const TARGET_REV: &str = "a852b320f0a9940b6ba23607537f4e4192197979";
const LOCK: &[u8] = include_bytes!("../Cargo.lock");

const A: &str = "dlc_batcher_relation";
const B: &str = "clearing_step";
const GUEST: &str = "lightninger_dlc_batch_relation::guest_statement";

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

const FIELDS: [(&str, usize, usize); 12] = [
    ("header", 0, 35),
    ("network_code", 35, 36),
    ("chain_genesis_hash", 36, 68),
    ("contract_id", 68, 100),
    ("commitment_hash", 100, 132),
    ("assertion_txid", 132, 164),
    ("settlement_txid", 164, 196),
    ("program_hash", 196, 228),
    ("verifying_key_hash", 228, 260),
    ("policy_hash", 260, 292),
    ("epoch_id", 292, 300),
    ("assertion_vout", 300, 304),
];

fn fields_changed(a: &[u8; 304], b: &[u8; 304]) -> Vec<&'static str> {
    FIELDS.iter().filter(|(_, s, e)| a[*s..*e] != b[*s..*e]).map(|f| f.0).collect()
}

fn fields_json(s: &[u8; 304]) -> Value {
    let mut m = serde_json::Map::new();
    for (name, a, b) in FIELDS.iter().skip(1) {
        let v = match *name {
            "network_code" => json!(s[*a]),
            "epoch_id" => json!(u64::from_le_bytes(s[*a..*b].try_into().unwrap())),
            "assertion_vout" => json!(u32::from_le_bytes(s[*a..*b].try_into().unwrap())),
            _ => json!(hex::encode(&s[*a..*b])),
        };
        m.insert(name.to_string(), v);
    }
    Value::Object(m)
}

fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic".into())
}

fn guest(g: &rel::GuestIn, zk: &[H32], vk: &H32) -> Result<[u8; 304], String> {
    match panic::catch_unwind(panic::AssertUnwindSafe(|| rel::guest_statement(g, zk, vk))) {
        Ok(r) => r,
        Err(p) => Err(format!("panic: {}", panic_text(p))),
    }
}

/// One executed probe: the target function's verdict on the mutated input.
#[allow(clippy::too_many_arguments)]
fn executed(id: &str, target: &str, mutation: &str, function: &str, honest_ref: &str, honest: &[u8; 304], res: Result<[u8; 304], String>, adjustments: &[&str], detail: Value) -> Value {
    let (accepted, error, stmt) = match res {
        Ok(s) => (true, Value::Null, Some(s)),
        Err(e) => (false, json!(e), None),
    };
    json!({
        "id": id, "target": target, "kind": "executed", "mutation": mutation, "target_function": function,
        "accepted": accepted, "error": error,
        "statement_hex": stmt.map(hex::encode), "statement_sha256": stmt.map(|s| sha_hex(&s)),
        "honest_ref": honest_ref,
        "statement_equals_honest": stmt.is_some_and(|s| &s == honest),
        "fields_changed": stmt.map(|s| fields_changed(honest, &s)).unwrap_or_default(),
        "prover_adjustments": adjustments, "detail": detail,
    })
}

/// A claim about the target's source: line `line` of `file` contains `text`.
struct Claim(&'static str, usize, &'static str);
/// A claim of absence: no line of `file` contains `pattern`.
struct Absent(&'static str, &'static str);

struct Source {
    root: Option<PathBuf>,
    files: BTreeMap<String, String>,
}

impl Source {
    fn lines(&mut self, file: &str) -> Option<Vec<String>> {
        let p = self.root.as_ref()?.join(file);
        let b = fs::read(&p).ok()?;
        self.files.insert(file.to_string(), sha_hex(&b));
        Some(String::from_utf8_lossy(&b).lines().map(str::to_string).collect())
    }
    fn reading(&mut self, id: &str, target: &str, question: &str, finding: &str, claims: &[Claim], absent: &[Absent]) -> Value {
        let mut all = self.root.is_some();
        let mut cs = Vec::new();
        for Claim(file, line, text) in claims {
            let ok = self.lines(file).is_some_and(|l| l.get(line - 1).is_some_and(|x| x.contains(text)));
            all &= ok;
            cs.push(json!({"file": file, "line": line, "contains": text, "verified": ok}));
        }
        let mut ab = Vec::new();
        for Absent(file, pattern) in absent {
            let hits = self.lines(file).map(|l| l.iter().filter(|x| x.contains(pattern)).count());
            all &= hits == Some(0);
            ab.push(json!({"file": file, "pattern": pattern, "matching_lines": hits, "verified": hits == Some(0)}));
        }
        json!({
            "id": id, "target": target, "kind": "source_reading", "mutation": question, "target_function": Value::Null,
            "accepted": Value::Null, "error": Value::Null, "statement_hex": Value::Null, "statement_sha256": Value::Null,
            "honest_ref": Value::Null, "statement_equals_honest": Value::Null, "fields_changed": [],
            "finding": finding, "claims": cs, "absent": ab, "source_claims_verified": all,
        })
    }
}

fn ser_tx(t: &rel::ParsedTx) -> Vec<u8> {
    let mut b = t.version.to_le_bytes().to_vec();
    b.extend(rel::compact(t.inputs.len()));
    for (txid, vout, sequence) in &t.inputs {
        let mut x = *txid;
        x.reverse();
        b.extend(x);
        b.extend(vout.to_le_bytes());
        b.push(0);
        b.extend(sequence.to_le_bytes());
    }
    b.extend(rel::compact(t.outputs.len()));
    for (value, spk) in &t.outputs {
        b.extend(value.to_le_bytes());
        b.extend(rel::compact(spk.len()));
        b.extend(spk);
    }
    b.extend(t.locktime.to_le_bytes());
    b
}

/// Rewrite output N to the marker of the (changed) manifest.
fn remark(tx: &mut rel::ParsedTx, m: &rel::Manifest) {
    let n = m.accounts.len();
    tx.outputs[n] = (0, rel::marker_script(&m.hash()));
}

/// Install the witness-free serialization of `tx` and make the TapSighash `z_K` (a guest input the
/// guest does not verify) name its txid and the manifest's spent outputs.
fn install(g: &mut rel::GuestIn, tx: &rel::ParsedTx) -> H32 {
    g.settlement = ser_tx(tx);
    let txid = rel::parse_tx(&g.settlement).expect("probe serialization parses").txid;
    let l = rel::limb_reprs(&txid);
    g.tap_zk[3] = l[0];
    g.tap_zk[4] = l[1];
    let (am, sp) = g.manifest.spent();
    let c = rel::limb_reprs(&rel::spent_commitment(&am, &sp));
    g.tap_zk[5] = c[0];
    g.tap_zk[6] = c[1];
    txid
}

fn add_small(r: &H32, x: u64) -> H32 {
    assert!(r[16..] == [0u8; 16], "not a small non-negative element");
    let v = u128::from_le_bytes(r[..16].try_into().unwrap()) + x as u128;
    let mut o = [0u8; 32];
    o[..16].copy_from_slice(&v.to_le_bytes());
    o
}

fn hexes(z: &[H32]) -> Vec<String> {
    z.iter().map(hex::encode).collect()
}

fn settled_json(g: &rel::GuestIn) -> Value {
    match rel::check_settlement(&g.settlement, &g.manifest, &g.batches) {
        Ok(s) => json!({"txid": hex::encode(s.txid), "payouts": s.payouts, "net": s.net, "fronted": s.fronted}),
        Err(e) => json!({"error": e}),
    }
}

const TAP_NOTE: &str = "tap_zk[3..7] set to the rebuilt transaction's txid and spent outputs (the TapSighash fold's z_K is a guest input the guest does not verify)";
const UNSIGNED_NOTE: &str = "rebuilt settlement carries no witnesses";

#[cfg(feature = "clearing")]
mod cl {
    //! Target B on the target's own step circuit, synthesized on `TestConstraintSystem`.
    use super::{panic_text, rel, H32};
    use ff::PrimeField;
    use halo2curves::bn256::Fr as F;
    use lightninger_bitvm3_clearing::clearing_step::{check_step, commitment_hash, program_hash, ClearingStep, Key, PoolState, RowIn};
    use lightninger_bitvm3_clearing::gadgets::sha256_native;
    use serde_json::{json, Value};
    use shz_nova_bitvm::bitvm3::{BitcoinNetworkCode, UtxoRefL2SettlementStatementV0, BITCOIN_TESTNET4_GENESIS_HASH_HEX};
    use std::{panic, time::Instant};

    pub fn to_f(r: &H32) -> F {
        let mut x = <F as PrimeField>::Repr::default();
        x.as_mut().copy_from_slice(r);
        Option::<F>::from(F::from_repr(x)).expect("canonical field element")
    }
    pub fn repr(f: &F) -> H32 {
        f.to_repr().as_ref().try_into().unwrap()
    }
    fn small(r: &H32) -> Option<u128> {
        (r[16..] == [0u8; 16]).then(|| u128::from_le_bytes(r[..16].try_into().unwrap()))
    }
    fn signed(r: &H32) -> Result<i128, String> {
        if let Some(v) = small(r) {
            return i128::try_from(v).map_err(|_| "out of range".to_string());
        }
        small(&repr(&-to_f(r))).and_then(|v| i128::try_from(v).ok()).map(|v| -v).ok_or_else(|| "element is not a small signed integer".to_string())
    }

    /// Inverse of `PoolState::to_z`, checked by re-encoding.
    pub fn decode_state(z: &[H32], a: usize) -> Result<PoolState, String> {
        if z.len() != PoolState::arity(a) {
            return Err(format!("state has {} elements, table {a} needs {}", z.len(), PoolState::arity(a)));
        }
        let u = |r: &H32| small(r).and_then(|v| u64::try_from(v).ok()).ok_or_else(|| "element is not a u64".to_string());
        let mut keys: Vec<Key> = Vec::with_capacity(a);
        for j in 0..a {
            let l: Vec<u128> = (0..3).map(|i| small(&z[5 + a + 3 * j + i]).ok_or("key limb out of range")).collect::<Result<_, _>>()?;
            let mut txid = [0u8; 32];
            txid[0..12].copy_from_slice(&l[0].to_be_bytes()[4..]);
            txid[12..24].copy_from_slice(&l[1].to_be_bytes()[4..]);
            txid[24..32].copy_from_slice(&((l[2] >> 32) as u64).to_be_bytes());
            keys.push((txid, l[2] as u32));
        }
        let mut chain = [0u8; 32];
        chain[..16].copy_from_slice(&z[5 + 4 * a][..16]);
        chain[16..].copy_from_slice(&z[6 + 4 * a][..16]);
        let st = PoolState {
            seq: u(&z[0])?,
            cash: i64::try_from(signed(&z[1])?).map_err(|_| "cash out of range")?,
            fund: u(&z[2])?,
            carry: u(&z[3])?,
            book: signed(&z[4])?,
            claims: (0..a).map(|j| u(&z[5 + j])).collect::<Result<_, _>>()?,
            keys,
            chain,
        };
        if st.to_z().iter().map(repr).collect::<Vec<_>>() != z {
            return Err("state does not re-encode to the given z".into());
        }
        Ok(st)
    }

    pub fn encode_state(s: &PoolState) -> Vec<H32> {
        s.to_z().iter().map(repr).collect()
    }

    fn rows_of(st: &PoolState, b: &rel::Batch) -> Result<Vec<RowIn>, String> {
        b.rows
            .iter()
            .map(|r| {
                let slot = st.keys.iter().position(|k| k.0 == r.channel_txid && k.1 == r.channel_vout).ok_or_else(|| format!("batch {}: channel is not in the account table", b.seq))?;
                Ok(RowIn { slot, pnl: r.pnl, released: r.released })
            })
            .collect()
    }

    pub struct Run {
        pub ok: bool,
        pub z: Vec<H32>,
        /// `z` after each step.
        pub states: Vec<Vec<H32>>,
        pub log: Value,
    }

    /// Feed each batch's `(slot, pnl, released)` rows through `ClearingStep` from `z_start`, one
    /// `check_step` (constraint satisfaction on `TestConstraintSystem`) per batch.
    pub fn run(a: usize, r: usize, z_start: &[H32], batches: &[rel::Batch]) -> Result<Run, String> {
        let mut st = decode_state(z_start, a)?;
        let mut z = z_start.to_vec();
        let (mut log, mut states, mut ok) = (Vec::new(), Vec::new(), true);
        for b in batches {
            let rows = rows_of(&st, b)?;
            if rows.len() > r {
                return Err(format!("batch {} has {} rows, step capacity {r}", b.seq, rows.len()));
            }
            let zin: Vec<F> = z.iter().map(to_f).collect();
            let step = ClearingStep::new(a, r, st.clone(), rows.clone());
            let t = Instant::now();
            let (sat, which, out, n) = panic::catch_unwind(panic::AssertUnwindSafe(|| check_step(&step, &zin))).map_err(|p| format!("check_step panicked: {}", panic_text(p)))?;
            log.push(json!({"state_seq": st.seq, "batch_seq": b.seq, "rows": rows.iter().map(|x| json!({"slot": x.slot, "pnl": x.pnl, "released": x.released})).collect::<Vec<_>>(),
                "satisfied": sat, "first_unsatisfied": which, "constraints": n, "seconds": (t.elapsed().as_secs_f64() * 100.0).round() / 100.0}));
            if !sat {
                ok = false;
                break;
            }
            z = out.iter().map(repr).collect();
            st = decode_state(&z, a)?;
            states.push(z.clone());
        }
        Ok(Run { ok, z, states, log: json!({"function": "lightninger_bitvm3_clearing::clearing_step::check_step", "all_steps_satisfied": ok, "steps": log}) })
    }

    /// The clearing-only statement, field for field as `prove_clearing` assembles it
    /// (research/lightninger_bitvm3_clearing/src/main.rs:156-168). `vk` is the recorded key hash for
    /// this `(A, R)` (the key is a function of the blank step; rebuilding it is a Nova setup).
    pub fn clearing_only_statement(zk: &[H32], a: usize, r: usize, live: bool, vk: &H32, settlement_txid: H32) -> Result<[u8; 304], String> {
        let z: Vec<F> = zk.iter().map(to_f).collect();
        let st = decode_state(zk, a)?;
        Ok(UtxoRefL2SettlementStatementV0 {
            network_code: if live { BitcoinNetworkCode::Testnet4 } else { BitcoinNetworkCode::Regtest },
            chain_genesis_hash: if live { hex::decode(BITCOIN_TESTNET4_GENESIS_HASH_HEX).unwrap().try_into().unwrap() } else { [0; 32] },
            contract_id: sha256_native(if live { b"lightninger/venue/testnet4".as_slice() } else { b"lightninger/venue/regtest-drill".as_slice() }),
            commitment_hash: commitment_hash(&z),
            assertion_txid: [0; 32],
            settlement_txid,
            program_hash: program_hash(a, r),
            verifying_key_hash: *vk,
            policy_hash: [0; 32],
            epoch_id: st.seq,
            assertion_vout: 0,
        }
        .encode())
    }

    /// `shz_dex::routing::clearing::BatchClearing::digest` of the same batch content.
    pub fn dex_digest(b: &rel::Batch) -> H32 {
        use shz_dex::routing::clearing::{BatchClearing, ClearingRow, Waterfall};
        use shz_dlc::BtcOutPoint;
        let layer = match b.layer {
            0 => Waterfall::None,
            1 => Waterfall::Margin,
            2 => Waterfall::OwnClaim,
            3 => Waterfall::Fund,
            4 => Waterfall::Haircut,
            _ => Waterfall::Carried,
        };
        BatchClearing {
            rows: b
                .rows
                .iter()
                .map(|r| ClearingRow {
                    channel: BtcOutPoint { txid: r.channel_txid, vout: r.channel_vout },
                    pnl: r.pnl,
                    released: r.released,
                    collected: r.collected,
                    own_claim_used: r.own_claim_used,
                    shortfall: r.shortfall,
                    haircut: r.haircut,
                    claim_before: r.claim_before,
                    claim_after: r.claim_after,
                    paid: r.paid,
                    net: r.net,
                })
                .collect(),
            claim_haircuts: b.claim_haircuts.iter().map(|(t, v, h)| (BtcOutPoint { txid: *t, vout: *v }, *h)).collect(),
            shortfall: b.shortfall,
            fund_absorbed: b.fund_absorbed,
            haircut: b.haircut,
            layer,
            cash_before: b.cash_before,
            cash_after: b.cash_after,
            fund_after: b.fund_after,
            carry_after: b.carry_after,
            claims_after: b.claims_after,
        }
        .digest()
    }
}

/// `z_K` for a mutated batch list: from the step circuit when target B is compiled in, otherwise
/// the recorded `z_K` with the sequence and chain the relation checks patched in.
fn derive_zk(a: usize, r: usize, z_start: &[H32], batches: &[rel::Batch], all_batches: &[rel::Batch], fallback: &[H32]) -> (Vec<H32>, Value) {
    let chain = rel::chain_of(all_batches).unwrap_or([0; 32]);
    #[cfg(feature = "clearing")]
    {
        match cl::run(a, r, z_start, batches) {
            Ok(run) => {
                let n = run.z.len();
                let chain_ok = run.ok && run.z[n - 2..] == rel::limb_reprs(&chain);
                let mut log = run.log;
                log["circuit_checked"] = json!(true);
                log["final_chain_equals_relation_chain_of_batches"] = json!(chain_ok);
                (run.z, log)
            }
            Err(e) => (fallback.to_vec(), json!({"circuit_checked": false, "error": e})),
        }
    }
    #[cfg(not(feature = "clearing"))]
    {
        let _ = (a, r, z_start, batches);
        let mut z = fallback.to_vec();
        let n = z.len();
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&(all_batches.last().map_or(0, |b| b.seq) + 1).to_le_bytes());
        z[0] = s;
        let l = rel::limb_reprs(&chain);
        z[n - 2] = l[0];
        z[n - 1] = l[1];
        (z, json!({"circuit_checked": false, "note": "built without target B: z_K is the recorded one with seq and chain patched"}))
    }
}

fn probe(dir: &Path, root: Option<PathBuf>) -> Result<Value, String> {
    let mut fixtures = BTreeMap::new();
    let mut load = |name: &str| -> Result<Value, String> {
        let b = fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        fixtures.insert(name.to_string(), sha_hex(&b));
        serde_json::from_slice(&b).map_err(|e| format!("{name}: {e}"))
    };
    let gi = load("guest_input.json")?;
    let receipt = load("receipt.json")?;
    let joint = load("joint_statement.json")?;
    let manifest_file = load("manifest.json")?;
    let batches_file = load("batches.json")?;
    let txs_file = load("txs.json")?;

    let h = |v: &Value| -> Result<H32, String> { hex::decode(v.as_str().ok_or("hex string expected")?).map_err(|e| e.to_string())?.try_into().map_err(|_| "32 bytes expected".to_string()) };
    let list = |v: &Value| -> Result<Vec<H32>, String> { v.as_array().ok_or("array expected")?.iter().map(&h).collect() };
    // research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs:429-441 (`guest_in`)
    let base = rel::GuestIn {
        steps: gi["steps"].as_u64().ok_or("steps")? as u32,
        table: gi["table"].as_u64().ok_or("table")? as u32,
        z0: list(&gi["z0"])?,
        tap_zk: list(&gi["tap_zk"])?,
        secq_zk_sha256: h(&gi["secq_zk_sha256"])?,
        m17: serde_json::from_value(gi["m17"].clone()).map_err(|e| e.to_string())?,
        manifest: serde_json::from_value(gi["manifest"].clone()).map_err(|e| e.to_string())?,
        batches: serde_json::from_value(gi["batches"].clone()).map_err(|e| e.to_string())?,
        settlement: hex::decode(gi["settlement_hex"].as_str().ok_or("settlement_hex")?).map_err(|e| e.to_string())?,
    };
    let expected: [u8; 304] = hex::decode(gi["expected_statement_hex"].as_str().ok_or("expected_statement_hex")?).map_err(|e| e.to_string())?.try_into().map_err(|_| "statement is not 304 bytes")?;
    let vk = h(&gi["clearing_vk_sha256"])?;
    // The clearing fold's z_K: recorded big-endian in joint_statement.json (`fold::hex_z`).
    let zk: Vec<H32> = list(&joint["clearing"]["fold"]["zk"])?
        .into_iter()
        .map(|mut e| {
            e.reverse();
            e
        })
        .collect();
    let z0_recorded: Vec<H32> = list(&joint["clearing"]["fold"]["z0"])?
        .into_iter()
        .map(|mut e| {
            e.reverse();
            e
        })
        .collect();
    let (a, r) = (base.table as usize, gi["rows"].as_u64().ok_or("rows")? as usize);

    let parsed = rel::parse_tx(&base.settlement)?;
    let n = base.manifest.accounts.len();
    let mut checks = serde_json::Map::new();
    checks.insert("manifest.json equals guest_input.manifest".into(), json!(manifest_file == gi["manifest"]));
    checks.insert("batches.json equals guest_input.batches".into(), json!(batches_file == gi["batches"]));
    checks.insert("txs.json settlement equals guest_input.settlement_hex".into(), json!(txs_file[0]["signed_hex"] == gi["settlement_hex"]));
    checks.insert("joint_statement.bitvm3_statement_hex equals guest_input.expected_statement_hex".into(), json!(joint["bitvm3_statement_hex"] == gi["expected_statement_hex"]));
    checks.insert("joint_statement clearing z_0 equals guest_input.z0".into(), json!(z0_recorded == base.z0));
    let stripped = ser_tx(&parsed);
    checks.insert("probe serializer reproduces the settlement txid".into(), json!(rel::parse_tx(&stripped).map(|t| t.txid) == Ok(parsed.txid)));
    checks.insert("operator change is output N+1".into(), json!(parsed.outputs.len() == n + 2 && json!(parsed.outputs[n + 1].0) == receipt["settlement"]["operator_change"]));
    if let Some((k, _)) = checks.iter().find(|(_, v)| **v != json!(true)) {
        return Err(format!("fixture check failed: {k}"));
    }

    let honest = guest(&base, &zk, &vk);
    if honest != Ok(expected) {
        return Err(format!("honest baseline does not reproduce expected_statement_hex: {:?}", honest.map(hex::encode)));
    }
    let mut records: Vec<Value> = Vec::new();
    let mut src = Source { root, files: BTreeMap::new() };
    let run = |id: &str, mutation: &str, g: &rel::GuestIn, zk: &[H32], vk: &H32, adj: &[&str], detail: Value| executed(id, A, mutation, GUEST, "batcher", &expected, guest(g, zk, vk), adj, detail);

    // ------------------------------------------------------------------ target A
    records.push(run(
        "honest_baseline",
        "none: the recorded guest input, the clearing fold's recorded z_K (joint_statement.json clearing.fold.zk) and the recorded clearing key hash",
        &base,
        &zk,
        &vk,
        &[],
        json!({"settled": settled_json(&base), "z_k_source": "joint_statement.json clearing.fold.zk (big-endian hex, reversed to field representations)"}),
    ));

    {
        let mut g = base.clone();
        g.settlement = stripped.clone();
        records.push(run(
            "unsigned_settlement",
            "every witness stripped from the recorded settlement (non-witness serialization, same txid)",
            &g,
            &zk,
            &vk,
            &[],
            json!({"recorded_bytes": base.settlement.len(), "stripped_bytes": stripped.len(), "txid_unchanged": true,
                "relation_reads": "parse_tx skips witness items (relation lib.rs:312-319) and check_settlement compares outpoints, output values and scripts only"}),
        ));
    }
    {
        let mut g = base.clone();
        g.settlement = hex::decode(receipt["tampered_settlement_hex"].as_str().ok_or("tampered_settlement_hex")?).map_err(|e| e.to_string())?;
        records.push(run("tampered_payout", "receipt.json tampered_settlement_hex: account 3 paid 1 sat less (negative control)", &g, &zk, &vk, &[], json!({"core_verdict_recorded_in_receipt": receipt["checks"]["tampered_settlement_core"]["reject-reason"]})));
    }
    {
        let mut g = base.clone();
        let (bi, ri) = g.batches.iter().enumerate().find_map(|(i, b)| b.rows.iter().position(|x| x.net != 0).map(|j| (i, j))).ok_or("no moving row")?;
        g.batches[bi].rows[ri].net += 1;
        records.push(run("batch_net_changed", "one batch row's net raised by 1, everything else recorded (negative control for the chain binding)", &g, &zk, &vk, &[], json!({"batch_seq": g.batches[bi].seq, "row": ri})));
    }

    // A manifest field changed: first against the recorded transaction, then with output N rewritten.
    let manifest_field = |id: &str, what: &str, f: &dyn Fn(&mut rel::Manifest), records: &mut Vec<Value>| {
        let mut g = base.clone();
        f(&mut g.manifest);
        records.push(run(id, &format!("{what}; batches and the recorded settlement unchanged"), &g, &zk, &vk, &[], json!({"manifest_hash": hex::encode(g.manifest.hash())})));
        let mut tx = parsed.clone();
        remark(&mut tx, &g.manifest);
        let txid = install(&mut g, &tx);
        records.push(run(
            &format!("{id}_remarked"),
            &format!("{what}; batches unchanged; settlement output N rewritten to the new manifest hash"),
            &g,
            &zk,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE],
            json!({"manifest_hash": hex::encode(g.manifest.hash()), "txid": hex::encode(txid), "settled": settled_json(&g),
                "batch_seqs": [g.batches[0].seq, g.batches.last().unwrap().seq], "manifest_epoch_id": g.manifest.epoch_id, "manifest_event_id": g.manifest.event_id}),
        ));
    };
    manifest_field("epoch_id_changed", "manifest.epoch_id set to 999", &|m| m.epoch_id = 999, &mut records);
    manifest_field("event_id_changed", "manifest.event_id set to SHZ-BTCUSD-20270101T0000Z", &|m| m.event_id = "SHZ-BTCUSD-20270101T0000Z".into(), &mut records);
    manifest_field("network_changed", "manifest.network_code set to 1 (testnet4) for the regtest epoch", &|m| m.network_code = 1, &mut records);
    {
        let mut g = base.clone();
        g.manifest.network_code = 7;
        let mut tx = parsed.clone();
        remark(&mut tx, &g.manifest);
        install(&mut g, &tx);
        records.push(run("network_unknown", "manifest.network_code set to 7, output N rewritten (negative control)", &g, &zk, &vk, &[UNSIGNED_NOTE, TAP_NOTE], json!({})));
    }

    // carry_in: an amount the relation adds to the payout and compares with nothing.
    {
        let (i, x) = (3usize, 50_000u64);
        let mut g = base.clone();
        g.manifest.accounts[i].carry_in += x as i64;
        let mut tx = parsed.clone();
        tx.outputs[i].0 += x;
        tx.outputs[n + 1].0 -= x;
        remark(&mut tx, &g.manifest);
        install(&mut g, &tx);
        let (am, _) = g.manifest.spent();
        records.push(run(
            "carry_in_inflated",
            &format!("account {i}'s carry_in raised from 0 to {x}; output {i} raised by {x}; operator change (output N+1) lowered by {x}; output N rewritten"),
            &g,
            &zk,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE],
            json!({"account": i, "extra_sats": x, "paid_to_script": hex::encode(&g.manifest.accounts[i].payout_spk), "paid_from": "the operator's liquidity input: its change output is lower by the same amount",
                "inputs_total": am.iter().sum::<u64>(), "outputs_total": tx.outputs.iter().map(|o| o.0).sum::<u64>(), "outputs_total_recorded": parsed.outputs.iter().map(|o| o.0).sum::<u64>(),
                "settled": settled_json(&g), "fronted_recorded": receipt["settlement"]["fronted"],
                "relation_reads": "payout = collateral + carry_in + net (relation lib.rs:401); carry_in enters Manifest::hash (lib.rs:204-208) and nothing else"}),
        ));
    }

    // carried: an account moved out of the settlement, its net stated in the manifest.
    let j = n - 1;
    let net_j: i64 = base.batches.iter().flat_map(|b| &b.rows).filter(|x| (x.channel_txid, x.channel_vout) == (base.manifest.accounts[j].channel_txid, base.manifest.accounts[j].channel_vout)).map(|x| x.net).sum();
    let carried_variant = |carried_net: i64| -> (rel::GuestIn, rel::ParsedTx) {
        let mut g = base.clone();
        let acct = g.manifest.accounts.remove(j);
        g.manifest.carried.push(rel::Carry { channel_txid: acct.channel_txid, channel_vout: acct.channel_vout, owner: acct.owner, net: carried_net });
        g.m17.retain(|x| x.input as usize != n);
        let mut tx = parsed.clone();
        tx.inputs.remove(j);
        let paid = tx.outputs.remove(j).0;
        // keep the fee: the operator no longer pays this account's net
        let change = tx.outputs.last_mut().unwrap();
        change.0 = (change.0 as i64 + paid as i64 - acct.collateral as i64) as u64;
        remark(&mut tx, &g.manifest);
        install(&mut g, &tx);
        (g, tx)
    };
    {
        let (g, tx) = carried_variant(net_j);
        records.push(run(
            "carried_account_dropped",
            &format!("account {j} (net {net_j} over the epoch) moved from the accounts to `carried` with its exact net; its input and output removed; operator change raised by the net it no longer pays; output N rewritten"),
            &g,
            &zk,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE, "m17 entry of the removed operator input index dropped"],
            json!({"account": j, "carried_net": net_j, "settled": settled_json(&g), "outputs_total": tx.outputs.iter().map(|o| o.0).sum::<u64>()}),
        ));
        let (g, _) = carried_variant(net_j + 1000);
        records.push(run(
            "carried_net_inflated",
            &format!("as carried_account_dropped, with the carried channel's stated net raised from {net_j} to {} (no settlement output exists for a carried channel)", net_j + 1000),
            &g,
            &zk,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE],
            json!({"account": j, "batches_net": net_j, "stated_net": net_j + 1000, "relation_reads": "net_per_account sums the batch rows of every carried channel and compares with the stated net (relation lib.rs:363-367)"}),
        ));
    }

    // z_0: what guest_statement reads of it.
    let big = 1_000_000_000u64;
    let z0_reads = "guest_statement reads z0.len() (lib.rs:550), z0[0] as the first batch's seq (lib.rs:562) and the last two elements as a zero chain (lib.rs:558); every element enters commitment_hash through hz(z0) (lib.rs:583). Elements 1..5+4A (cash, fund, carry, book, claims, table keys) are not compared with anything";
    {
        let mut g = base.clone();
        g.z0[1] = add_small(&g.z0[1], big);
        g.z0[4] = add_small(&g.z0[4], big);
        #[allow(unused_mut)]
        let mut detail = json!({"z0_changed": {"cash (index 1)": format!("+{big}"), "book (index 4)": format!("+{big} (keeps cash - claims - fund + carry == book)")}, "z_k": "recorded", "guest_statement_reads": z0_reads,
            "component_that_would_notice": "the Nova verifier the SP1 guest runs before guest_statement (sp1/program/src/main.rs:76): z_0 is its public input, so the recorded proof does not verify for another z_0. A fresh fold from this z_0 with the recorded batches does not reach the recorded chain either, because cash_before is in each batch's digest preimage (clearing_step.rs:544)"});
        #[cfg(feature = "clearing")]
        {
            let one = cl::run(a, r, &g.z0, &base.batches[..1])?;
            let honest_first = rel::chain_next(&[0; 32], base.batches[0].seq, &base.batches[0].digest());
            let l = one.z.len();
            detail["circuit_first_step"] = json!({"log": one.log, "output_chain_equals_recorded_first_batch_chain": one.ok && one.z[l - 2..] == rel::limb_reprs(&honest_first)});
        }
        records.push(run("z0_balances_inflated", &format!("clearing z_0 cash and book raised by {big}; chain, seq, batches, settlement and z_K as recorded"), &g, &zk, &vk, &[], detail));
    }
    {
        let mut g = base.clone();
        g.z0[1] = add_small(&g.z0[1], big);
        g.z0[4] = add_small(&g.z0[4], big);
        for b in g.batches.iter_mut() {
            b.cash_before += big as i64;
            b.cash_after += big as i64;
        }
        let mut fallback = zk.clone();
        fallback[1] = add_small(&fallback[1], big);
        fallback[4] = add_small(&fallback[4], big);
        let (zk2, circuit) = derive_zk(a, r, &g.z0, &g.batches, &g.batches, &fallback);
        records.push(run(
            "z0_and_batch_cash_shifted",
            &format!("clearing z_0 cash and book raised by {big} and every batch's cash_before/cash_after raised by the same amount; rows, nets, manifest and settlement as recorded"),
            &g,
            &zk2,
            &vk,
            &["z_K recomputed for the shifted state"],
            json!({"needs_new_clearing_proof": true, "circuit": circuit, "guest_statement_reads": z0_reads,
                "colab_inputs": {"what": "fold these 8 steps (A=8, R=2) from the shifted z_0 with the target's fold::prove, then run the SP1 guest on the shifted guest input", "z0": hexes(&g.z0), "expected_zk": hexes(&zk2),
                    "batch_cash_shift": big, "not_run": "Nova fold, compression and SP1 execution"}}),
        ));
    }

    // The same venue batches under a second manifest and settlement.
    {
        let mut g = base.clone();
        g.manifest.epoch_id += 1;
        g.manifest.event_id = "SHZ-BTCUSD-20261127T1600Z".into();
        for (i, acct) in g.manifest.accounts.iter_mut().enumerate() {
            acct.outpoint_txid = rel::sha256(format!("bva-probe second deposit {i}").as_bytes());
            acct.outpoint_vout = 0;
        }
        g.manifest.operator_txid = rel::sha256(b"bva-probe second operator input");
        g.manifest.operator_vout = 0;
        let mut tx = parsed.clone();
        for (i, acct) in g.manifest.accounts.iter().enumerate() {
            tx.inputs[i].0 = acct.outpoint_txid;
            tx.inputs[i].1 = acct.outpoint_vout;
        }
        tx.inputs[n].0 = g.manifest.operator_txid;
        tx.inputs[n].1 = 0;
        remark(&mut tx, &g.manifest);
        let txid = install(&mut g, &tx);
        records.push(run(
            "same_batches_other_epoch",
            "the recorded batches 306..313, z_0 and z_K reused under a second manifest (epoch_id 314, another event id, other account and operator outpoints) and a settlement spending those outpoints with the same payouts",
            &g,
            &zk,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE],
            json!({"txid": hex::encode(txid), "settled": settled_json(&g), "batch_seqs": [g.batches[0].seq, g.batches.last().unwrap().seq], "manifest_epoch_id": g.manifest.epoch_id,
                "two_distinct_accepted_statements_for_one_batch_set": true, "same_clearing_proof_serves_both": "z_0, z_K, the step count and the key are identical, so the recorded clearing proof verifies for both",
                "relation_reads": "epoch_id and event_id enter Manifest::hash, contract_id and the statement (lib.rs:185-186, 462-467, 598); neither is compared with a batch sequence, and the chain starts from zero in every epoch (lib.rs:557-560) with no previous-epoch root"}),
        ));
    }

    // The clearing key hash is whatever the prover supplies.
    {
        let other = rel::sha256(b"bva-probe: some other verifier key");
        records.push(run(
            "vk_hash_passthrough",
            "guest_statement called with the SHA-256 of other key bytes; everything else recorded",
            &base,
            &zk,
            &other,
            &[],
            json!({"needs_new_clearing_proof": true, "vk_sha256": hex::encode(other), "note": "in the guest the hash is of the key bytes the prover supplies and the proof must verify under that key; a key for another step circuit of arity 39 needs its own proof (not produced here)",
                "colab_inputs": {"what": "a CompressedSNARK for any step circuit of arity 7+4A whose z_K carries seq_last+1 and the batch chain, with its verifier key, as the guest's first two stdin vectors", "not_run": "Nova setup, fold, compression and SP1 execution"}}),
        ));
    }

    // A batch nobody acknowledged, against a channel the settlement does not pay.
    {
        let x = 15_000u64;
        let winner = 1usize;
        let last = base.batches.last().unwrap();
        if last.carry_after != 0 || last.claims_after != 0 || last.cash_after < 0 {
            return Err("fabricated-batch probe expects a pool with no carry, no claims and non-negative cash".into());
        }
        let (mut g, mut tx) = carried_variant(net_j - x as i64);
        let ghost = base.manifest.accounts[j].clone();
        let row = |acct: &rel::Account, pnl: i64| rel::Row {
            channel_txid: acct.channel_txid,
            channel_vout: acct.channel_vout,
            pnl,
            released: if pnl < 0 { x } else { 0 },
            collected: if pnl < 0 { x } else { 0 },
            own_claim_used: 0,
            shortfall: 0,
            haircut: 0,
            claim_before: 0,
            claim_after: 0,
            paid: if pnl > 0 { x } else { 0 },
            net: pnl,
        };
        let fab = rel::Batch {
            seq: last.seq + 1,
            rows: vec![row(&ghost, -(x as i64)), row(&base.manifest.accounts[winner], x as i64)],
            claim_haircuts: vec![],
            shortfall: 0,
            fund_absorbed: 0,
            haircut: 0,
            layer: 1,
            cash_before: last.cash_after,
            cash_after: last.cash_after,
            fund_after: last.fund_after,
            carry_after: 0,
            claims_after: 0,
        };
        g.batches.push(fab.clone());
        g.steps += 1;
        tx.outputs[winner].0 += x;
        tx.outputs.last_mut().unwrap().0 -= x;
        remark(&mut tx, &g.manifest);
        let txid = install(&mut g, &tx);
        let (zk2, circuit) = derive_zk(a, r, &zk, std::slice::from_ref(&fab), &g.batches, &zk);
        let changed_outputs: Vec<usize> = (0..g.manifest.accounts.len()).filter(|&i| tx.outputs[i] != parsed.outputs[i]).collect();
        records.push(run(
            "fabricated_batch_against_carried_channel",
            &format!("a ninth batch (seq {}) appended that no lane acknowledged: channel of account {j} loses {x} (released {x}), account {winner} gains {x}; account {j} moved to `carried` with net {}; output {winner} raised by {x}, operator change lowered by {x}; output N rewritten", fab.seq, net_j - x as i64),
            &g,
            &zk2,
            &vk,
            &[UNSIGNED_NOTE, TAP_NOTE, "steps raised to 9 and z_K recomputed for the nine batches", "m17 entry of the removed operator input index dropped"],
            json!({"needs_new_clearing_proof": true, "fabricated_batch": serde_json::to_value(&fab).unwrap(), "fabricated_batch_digest": hex::encode(fab.digest()),
                "circuit": circuit, "txid": hex::encode(txid), "settled": settled_json(&g), "fronted_recorded": receipt["settlement"]["fronted"],
                "account_outputs_changed": changed_outputs, "manifest_epoch_id": g.manifest.epoch_id, "last_batch_seq": fab.seq,
                "not_checked_here": "Bitcoin's verdict on a signed version of this settlement. By the target's own description (docs/SHZ_DLC_BATCHER.md section 3) each trader's 0x83 signature covers its own input and output only, so the outputs listed in account_outputs_changed are the only trader signatures that would have to be made anew",
                "colab_inputs": {"what": "fold nine steps (A=8, R=2): the recorded eight from the recorded z_0, then the fabricated rows; run the SP1 guest on this guest input with the recorded key", "z0": hexes(&g.z0), "expected_zk": hexes(&zk2),
                    "fabricated_rows": [{"channel_of_account": j, "pnl": -(x as i64), "released": x}, {"channel_of_account": winner, "pnl": x, "released": 0}],
                    "manifest": serde_json::to_value(&g.manifest).unwrap(), "settlement_hex": hex::encode(&g.settlement), "tap_zk": hexes(&g.tap_zk), "not_run": "Nova fold, compression and SP1 execution"}}),
        ));
    }

    records.push(src.reading(
        "vk_swapped",
        A,
        "what binds the clearing verifier key in the SP1 guest",
        "The key is read from the prover's stdin, hashed, used to verify the prover's proof, and its hash is copied into the statement's verifying_key_hash. The guest compares it with no constant, and its step circuit is a placeholder of the right arity, so any Nova key and proof for a step of arity 7+4A whose z_K carries the batch chain is accepted. Only a verifier that compares verifying_key_hash with the pinned clearing key (c660c21a... for A=8, R=2) rejects such a statement.",
        &[
            Claim("research/lightninger_dlc_batcher/sp1/program/src/main.rs", 35, "Verification never synthesizes the step circuit; only its arity"),
            Claim("research/lightninger_dlc_batcher/sp1/program/src/main.rs", 48, "let vk_bytes = sp1_zkvm::io::read_vec();"),
            Claim("research/lightninger_dlc_batcher/sp1/program/src/main.rs", 54, "let vk_sha = sha256(&vk_bytes);"),
            Claim("research/lightninger_dlc_batcher/sp1/program/src/main.rs", 76, "snark.verify(&vk, g.steps as usize, &z0)"),
            Claim("research/lightninger_dlc_batcher/sp1/program/src/main.rs", 81, "guest_statement(&g, &zk, &vk_sha)"),
            Claim("research/lightninger_dlc_batcher/relation/src/lib.rs", 596, "verifying_key_hash: *vk_sha256,"),
        ],
        &[Absent("research/lightninger_dlc_batcher/sp1/program/src/main.rs", "assert_eq!(vk_sha")],
    ));
    records.push(src.reading(
        "withdraw_tag_no_network",
        A,
        "what a withdrawal request signature covers",
        "The message is tagged_hash(\"SHZ/WITHDRAW/V1\", owner || len(spk) || spk || time_us): no network, venue, batcher key or account outpoint. A request signed for one deployment verifies in any other where the same owner key holds an account. The function is private to the daemon binary, so it is read, not called.",
        &[
            Claim("research/lightninger_dlc_batcher/src/bin/shz_batcher.rs", 47, "const WITHDRAW_TAG: &[u8] = b\"SHZ/WITHDRAW/V1\";"),
            Claim("research/lightninger_dlc_batcher/src/bin/shz_batcher.rs", 397, "fn withdraw_msg(owner: &H32, spk: &[u8], time_us: u64) -> H32"),
            Claim("research/lightninger_dlc_batcher/src/bin/shz_batcher.rs", 402, "rel::tagged_hash(WITHDRAW_TAG, &m)"),
            Claim("research/lightninger_dlc_batcher/src/bin/shz_batcher.rs", 539, "bip340_verify(&owner, &withdraw_msg(&owner, &spk, t), &s)"),
        ],
        &[],
    ));

    // ------------------------------------------------------------------ target B
    #[cfg(feature = "clearing")]
    {
        const STMT: &str = "clearing_step::check_step, commitment_hash, program_hash and shz_nova_bitvm::bitvm3::UtxoRefL2SettlementStatementV0::encode, assembled as prove_clearing does (research/lightninger_bitvm3_clearing/src/main.rs:156-168)";
        let full = cl::run(a, r, &base.z0, &base.batches)?;
        let honest_b = cl::clearing_only_statement(&zk, a, r, false, &vk, [0; 32])?;
        let stmt_of = |ok: bool, z: &[H32], live: bool| -> Result<[u8; 304], String> {
            if !ok {
                return Err("a step's constraints are not satisfied".into());
            }
            cl::clearing_only_statement(z, a, r, live, &vk, [0; 32])
        };
        let matches = full.ok && full.z == zk;
        records.push(executed(
            "clearing_fixture_refold_native",
            B,
            "none: the recorded z_0 and the (slot, pnl, released) rows of batches 306..313 through the step circuit, eight constraint checks",
            STMT,
            "clearing_only",
            &honest_b,
            if matches { stmt_of(true, &full.z, false) } else { Err("the circuit's z_K differs from the recorded one".into()) },
            &[],
            json!({"circuit": full.log, "z_k_equals_recorded": matches, "table": a, "rows_capacity": r, "verifying_key_hash": "recorded (guest_input.json clearing_vk_sha256)"}),
        ));
        if !matches {
            return Err("clearing baseline: the step circuit does not reproduce the recorded z_K".into());
        }
        // (i) the statement does not say where the window started
        {
            let z1 = &full.states[0];
            let suffix = cl::run(a, r, z1, &base.batches[1..])?;
            records.push(executed(
                "clearing_window_start_free",
                B,
                "the fold started one batch later: z_0' = the state after batch 306 (chain already non-zero), seven steps 307..313",
                STMT,
                "clearing_only",
                &honest_b,
                stmt_of(suffix.ok, &suffix.z, false),
                &[],
                json!({"circuit": suffix.log, "window_a": {"z0_sha256": hex::encode(rel::hz(&base.z0)), "steps": base.batches.len()}, "window_b": {"z0_sha256": hex::encode(rel::hz(z1)), "steps": base.batches.len() - 1},
                    "z_k_equal": suffix.z == full.z, "statement_reads": "commitment_hash = SHA256(tag || z_K) (clearing_step.rs:669-675); z_0 and the step count are in no statement field"}),
            ));
            let mut st = cl::decode_state(&base.z0, a)?;
            st.chain = [0x42; 32];
            st.cash += 500_000_000;
            st.fund += 500_000_000;
            let fake = cl::run(a, r, &cl::encode_state(&st), &base.batches)?;
            records.push(executed(
                "clearing_z0_fabricated",
                B,
                "z_0 with an arbitrary starting chain (0x42 repeated) and cash and fund both raised by 500,000,000 (the identity still holds), the recorded rows, eight steps",
                STMT,
                "clearing_only",
                &honest_b,
                stmt_of(fake.ok, &fake.z, false),
                &[],
                json!({"needs_new_clearing_proof": true, "circuit": fake.log, "z0": hexes(&cl::encode_state(&st)), "expected_zk": hexes(&fake.z),
                    "colab_inputs": {"what": "fold::prove of these eight steps (A=8, R=2) from z0 to expected_zk", "not_run": "Nova fold and compression"}}),
            ));
        }
        // (ii) rows nobody signed
        {
            let x = 15_000u64;
            let acct = &base.manifest.accounts;
            let last = base.batches.last().unwrap();
            // only (channel, pnl, released) of these rows reach the step
            let mk = |c: &rel::Account, pnl: i64| rel::Row { channel_txid: c.channel_txid, channel_vout: c.channel_vout, pnl, released: if pnl < 0 { x } else { 0 }, collected: 0, own_claim_used: 0, shortfall: 0, haircut: 0, claim_before: 0, claim_after: 0, paid: 0, net: 0 };
            let fab = rel::Batch { seq: last.seq + 1, rows: vec![mk(&acct[n - 1], -(x as i64)), mk(&acct[1], x as i64)], claim_haircuts: vec![], shortfall: 0, fund_absorbed: 0, haircut: 0, layer: 0, cash_before: 0, cash_after: 0, fund_after: 0, carry_after: 0, claims_after: 0 };
            let one = cl::run(a, r, &zk, std::slice::from_ref(&fab))?;
            records.push(executed(
                "clearing_unsigned_rows",
                B,
                &format!("one more step from the recorded z_K with invented rows: account {}'s channel pnl -{x} (released {x}), account 1's channel pnl +{x}", n - 1),
                STMT,
                "clearing_only",
                &honest_b,
                stmt_of(one.ok, &one.z, false),
                &[],
                json!({"needs_new_clearing_proof": true, "circuit": one.log, "expected_zk": hexes(&one.z),
                    "step_inputs": "ClearingStep carries a, r, the pre-state, rows (slot, pnl, released) and test tampers (clearing_step.rs:65-71, 135-143): no signature, acknowledgement or key is an input",
                    "colab_inputs": {"what": "fold::prove of nine steps (A=8, R=2): the recorded eight, then these rows", "not_run": "Nova fold and compression"}}),
            ));
        }
        // (iii) the digest, the chain and the clearing-only contract_id carry no venue or network
        {
            let same = base.batches.iter().all(|b| cl::dex_digest(b) == b.digest());
            let live = stmt_of(full.ok, &full.z, true);
            records.push(executed(
                "clearing_digest_no_venue_domain",
                B,
                "the same z_K stated for the other network: prove_clearing's testnet4 form (network code, genesis, contract_id constant) over the regtest epoch's batches",
                STMT,
                "clearing_only",
                &honest_b,
                live,
                &[],
                json!({"dex_digest_equals_relation_digest_for_all_batches": same, "batch_digests": base.batches.iter().map(|b| json!({"seq": b.seq, "digest": hex::encode(cl::dex_digest(b))})).collect::<Vec<_>>(),
                    "digest_inputs": "BatchClearing::digest takes &self only: rows, claim haircuts, totals, layer, cash, fund, carry, claims under the constant tag SHZ/HFT/CLEARING/V1 (crates/shz-dex/src/routing/clearing.rs:160-169); the chain tag LIGHTNINGER/V3CLEAR/CHAIN/V1 is constant too (clearing_step.rs:47, 126-132)",
                    "contract_id": "sha256 of the constant lightninger/venue/testnet4 or lightninger/venue/regtest-drill (research/lightninger_bitvm3_clearing/src/main.rs:159): one value per network, whatever the venue"}),
            ));
        }
    }
    #[cfg(not(feature = "clearing"))]
    for id in ["clearing_fixture_refold_native", "clearing_window_start_free", "clearing_z0_fabricated", "clearing_unsigned_rows", "clearing_digest_no_venue_domain"] {
        let _ = (a, r);
        records.push(json!({"id": id, "target": B, "kind": "not_executed", "mutation": "built without the `clearing` feature", "target_function": Value::Null, "accepted": Value::Null, "error": Value::Null,
            "statement_hex": Value::Null, "statement_sha256": Value::Null, "honest_ref": Value::Null, "statement_equals_honest": Value::Null, "fields_changed": []}));
    }

    records.push(src.reading(
        "lane_acks_never_verified",
        B,
        "which code checks the lanes' V3 acknowledgements of a batch digest",
        "None of the prover, verifier, relation or guest sources calls an acknowledgement message or a BIP-340 verification. The chain a proof ends in is compared only with digests recomputed from prover-supplied batches. The acknowledgements exist in the venue (durable.rs ack_message binds the router configuration and the batch digest) and are checked there at resolve; they are not an input to any proof.",
        &[Claim("crates/shz-dex/src/routing/durable.rs", 184, "SHZ/HFT/CHANNEL-ACK/V3"), Claim("crates/shz-dex/src/routing/durable.rs", 203, "c.put_row(&ack.channel,&mut b)")],
        &[
            Absent("research/lightninger_bitvm3_clearing/src/clearing_step.rs", "bip340_verify"),
            Absent("research/lightninger_bitvm3_clearing/src/clearing_step.rs", "ack_"),
            Absent("research/lightninger_bitvm3_clearing/src/fold.rs", "ack_"),
            Absent("research/lightninger_bitvm3_clearing/src/fold.rs", "bip340_verify"),
            Absent("research/lightninger_dlc_batcher/relation/src/lib.rs", "ack_"),
            Absent("research/lightninger_dlc_batcher/relation/src/lib.rs", "bip340_verify"),
            Absent("research/lightninger_dlc_batcher/sp1/program/src/main.rs", "ack_"),
            Absent("research/lightninger_dlc_batcher/sp1/program/src/main.rs", "bip340_verify"),
            Absent("research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs", "ack_message"),
            Absent("research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs", "CHANNEL-ACK"),
        ],
    ));
    records.push(src.reading(
        "clearing_settlement_txid_free",
        B,
        "where settlement_txid of the clearing-only statement comes from",
        "From the command line or from label cet of a txs.json beside the journal, else zero. It is written into the statement and related to the clearing by nothing.",
        &[
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 139, "(Some(x), _) => (x, \"command line\".to_string()),"),
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 142, "match cet_txid_in(&f)"),
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 159, "b\"lightninger/venue/testnet4\""),
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 160, "commitment_hash: commitment_hash(&zk.to_z()),"),
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 162, "settlement_txid,"),
        ],
        &[],
    ));
    records.push(src.reading(
        "joint_vk_hash_clearing_only",
        B,
        "which verifier keys the joint statements' verifying_key_hash covers",
        "Only the clearing fold's key: prove-cet hashes the clearing key hash alone, and the batcher statement carries the SHA-256 of the clearing key bytes. The TapSighash, Secq and M17 keys are in no statement field (program_hash names the relations and the M17 commit as text).",
        &[
            Claim("research/lightninger_bitvm3_clearing/src/main.rs", 582, "verifying_key_hash: sha256_native(&[hex::decode(&clear.vk_sha256).unwrap()].concat()),"),
            Claim("research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs", 303, "verifying_key_hash: rel::sha256(&vk_bytes),"),
        ],
        &[],
    ));

    Ok(json!({
        "schema": 1,
        "probe": {"name": env!("CARGO_PKG_NAME"), "version": env!("CARGO_PKG_VERSION"), "rustc": env!("PROBE_RUSTC"), "build_target": env!("PROBE_TARGET"),
            "cargo_lock_sha256": sha_hex(LOCK), "features": {"clearing": cfg!(feature = "clearing")}},
        "target": {"repository": TARGET_REPO, "rev": TARGET_REV},
        "ran": {"proving": false, "note": "relation functions and single-step constraint checks only: no Nova fold or compression, no SP1 execution, no garbling"},
        "fixtures": fixtures, "fixture_checks": checks,
        "source": {"root_given": src.root.is_some(), "files_sha256": src.files},
        "honest": {"batcher": {"statement_hex": hex::encode(expected), "statement_sha256": sha_hex(&expected), "fields": fields_json(&expected)},
            "clearing_only": clearing_honest(&records)},
        "records": records,
    }))
}

/// The clearing-only baseline statement, as the refold record computed it (absent without target B).
fn clearing_honest(records: &[Value]) -> Value {
    records.iter().find(|r| r["id"] == "clearing_fixture_refold_native" && r["accepted"] == json!(true)).map_or(Value::Null, |r| {
        let s: [u8; 304] = hex::decode(r["statement_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        json!({"statement_hex": r["statement_hex"], "statement_sha256": r["statement_sha256"], "fields": fields_json(&s)})
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(dir) = args.get(1).map(PathBuf::from) else {
        eprintln!("usage: shz-statement-probe <artifacts/regtest dir> [SatsHedgeZero checkout] > probe.json");
        std::process::exit(2);
    };
    // <root>/research/lightninger_dlc_batcher/artifacts/regtest
    let root = args.get(2).map(PathBuf::from).or_else(|| dir.ancestors().nth(4).map(Path::to_path_buf)).filter(|p| p.join("research/lightninger_dlc_batcher/relation/src/lib.rs").is_file());
    panic::set_hook(Box::new(|_| {}));
    // the step circuit's synthesis is run off the main thread, with room to recurse
    let out = std::thread::Builder::new().stack_size(256 << 20).spawn(move || probe(&dir, root)).unwrap().join();
    match out {
        Ok(Ok(v)) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
        Ok(Err(e)) => {
            eprintln!("shz-statement-probe: {e}");
            std::process::exit(1);
        }
        Err(p) => {
            eprintln!("shz-statement-probe panicked: {}", panic_text(p));
            std::process::exit(1);
        }
    }
}

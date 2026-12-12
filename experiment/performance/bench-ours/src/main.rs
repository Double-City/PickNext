//! Real Prepare/Open/Exchange/Close measurements: each role pays only for its
//! own calls. Existing CRS and already-published data commitments are offline.
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs::{self, File, OpenOptions},
    hint::black_box,
    io::{BufWriter, Write},
    path::PathBuf,
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use work_fde_core::{
    batch_proof::CommittedDataset,
    channel::{ChannelContract, ChannelDescriptor},
    pairing::{G1Point, G2Point, Scalar},
    parameters::{self, PublicParameters},
    protocol::{BuyerSession, SellerSession},
    schnorr::SchnorrKeypair,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Public experiment controls; no cryptographic algorithm is reimplemented.
struct Config {
    srs: PathBuf,
    data: PathBuf,
    output: PathBuf,
    samples: usize,
    warmups: usize,
    threads: usize,
    seed: u64,
    quick: bool,
}
impl Config {
    /// Defaults match the shared whole/single workloads. --quick is a
    /// correctness smoke run, not a substitute for the formal workload.
    fn parse() -> Result<Self> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut out = Self {
            srs: here.join("../../atomic-fde/artifacts/powers-4096.bin"),
            data: here.join("../inputs/data/blocks.bin"),
            output: here.join("../inputs/ours-raw"),
            samples: 3,
            warmups: 1,
            threads: 8,
            seed: 20261201,
            quick: false,
        };
        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            if arg == "--help" {
                println!(
                    "bench-ours [--srs FILE] [--data FILE] [--output NEW_DIR] [--samples 3] [--warmups 1] [--threads 8] [--seed 20261201] [--quick]"
                );
                std::process::exit(0);
            }
            if arg == "--quick" {
                out.quick = true;
                continue;
            }
            let value = args.next().ok_or("missing option value")?;
            match arg.as_str() {
                "--srs" => out.srs = value.into(),
                "--data" => out.data = value.into(),
                "--output" => out.output = value.into(),
                "--samples" => out.samples = value.parse()?,
                "--warmups" => out.warmups = value.parse()?,
                "--threads" => out.threads = value.parse()?,
                "--seed" => out.seed = value.parse()?,
                _ => return Err(format!("unknown option {arg}").into()),
            }
        }
        if out.samples == 0 || out.samples > 100 || out.warmups > 10 || out.threads == 0 {
            return Err("require 1..100 samples, <=10 warmups and positive threads".into());
        }
        Ok(out)
    }
}

/// One purchased workload; m is the actual number of distinct purchased data.
#[derive(Clone, Copy)]
struct Case {
    scope: &'static str,
    n: usize,
    k: usize,
    m: usize,
}
impl Case {
    /// Stable identifier used to group repeats without pooling individual items.
    fn id(self) -> String {
        format!("{}-n{}-k{}-m{}", self.scope, self.n, self.k, self.m)
    }
}

/// Cryptographic file digest for provenance, never a secret-bearing transcript.
fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Record the exact protocol source and dependency lockfiles used by the run.
/// This includes new registration/interpolation code, not only the driver.
fn source_hashes() -> Result<BTreeMap<String, String>> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let core = here.join("../../work-fde-core");
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(core.join("src"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "rs") {
            result.insert(
                format!(
                    "work-fde-core/src/{}",
                    path.file_name().unwrap().to_string_lossy()
                ),
                sha256(&fs::read(path)?),
            );
        }
    }
    result.insert(
        "work-fde-core/Cargo.toml".into(),
        sha256(&fs::read(core.join("Cargo.toml"))?),
    );
    result.insert(
        "bench-ours/Cargo.lock".into(),
        sha256(&fs::read(here.join("Cargo.lock"))?),
    );
    Ok(result)
}

/// Capture installed compiler/platform information without assuming a machine.
fn output(command: &str, args: &[&str]) -> String {
    Command::new(command)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "unavailable".into())
}

/// Import and validate the existing bounded compressed two-vector Arkworks CRS;
/// all costs, including fixed-base cache construction, remain offline.
fn import_srs(bytes: &[u8]) -> Result<PublicParameters> {
    if bytes.len() < 16 || bytes.len() > 16 * 1024 * 1024 {
        return Err("invalid SRS size".into());
    }
    let n1 = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
    if !(2..=65537).contains(&n1) {
        return Err("invalid G1 count".into());
    }
    let second = 8 + 48 * n1;
    if second + 8 > bytes.len() {
        return Err("truncated G1 powers".into());
    }
    let n2 = usize::try_from(u64::from_le_bytes(bytes[second..second + 8].try_into()?))?;
    if !(2..=65537).contains(&n2) || second + 8 + 96 * n2 != bytes.len() {
        return Err("invalid G2 count or trailing bytes".into());
    }
    let mut input = bytes;
    let g1 = Vec::<G1Point>::deserialize_compressed(&mut input)?;
    let g2 = Vec::<G2Point>::deserialize_compressed(&mut input)?;
    Ok(parameters::from_public_powers(g1, [g2[0], g2[1]])?)
}

/// Interpret every block as the same canonical scalar used by other protocols;
/// reject lossy modular reduction, rather than treating values as coefficients.
fn read_data(bytes: &[u8]) -> Result<Vec<Scalar>> {
    if bytes.len() != 4096 * 32 {
        return Err("expected 4096 canonical 32-byte field elements".into());
    }
    bytes
        .chunks_exact(32)
        .map(|block| {
            let value = Scalar::from_le_bytes_mod_order(block);
            if value.into_bigint().to_bytes_le() != block {
                return Err("noncanonical scalar block".into());
            }
            Ok(value)
        })
        .collect()
}

/// Time one real API call, including its checks and allocations but not harness
/// logging or independent correctness assertions. The result stays live.
fn timed<T>(call: impl FnOnce() -> Result<T>) -> Result<(T, f64)> {
    let started = Instant::now();
    let result = black_box(call()?);
    Ok((result, started.elapsed().as_secs_f64() * 1000.0))
}

/// Flush every observation immediately, so interrupted runs retain honest raw
/// records; only a complete record certifies that the whole run succeeded.
fn emit(out: &mut BufWriter<File>, row: &Value) -> Result<()> {
    serde_json::to_writer(&mut *out, row)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

/// One honest, complete exchange. A single global proof is generated/verified
/// even when only m<n values are bought. Every purchase executes real stateful
/// PreSign, seller PreVerify+Adapt, buyer Extract+mask check, then one settlement.
fn measurement(
    pp: &PublicParameters,
    dataset: &CommittedDataset<'_>,
    values: &[Scalar],
    case: Case,
    rng: &mut StdRng,
    sample: usize,
    kind: &str,
) -> Result<Value> {
    let (prepared, puzzle_ms) = timed(|| Ok(dataset.prepare(rng)?))?;
    let (proof, prove_ms) = timed(|| Ok(prepared.prove(rng)?))?;
    if prepared.statement().commitment != dataset.commitment() {
        return Err("published commitment changed".into());
    }
    let proof_bytes = proof.compressed_size();
    let statement_bytes = prepared.statement().compressed_size();
    let (key, buyer_keygen_ms) = timed(|| Ok(SchnorrKeypair::generate(&pp.generator(), rng)))?;
    let mut session_id = [0; 32];
    let mut channel_id = [0; 32];
    rng.fill_bytes(&mut session_id);
    rng.fill_bytes(&mut channel_id);
    let eta = ChannelDescriptor {
        session_id,
        channel_id,
        buyer: [3; 32],
        seller: [4; 32],
        initial_balance: case.n as u64,
        deposit: case.n as u64,
        buyer_public_key: key.public,
        challenge_window: 5,
    };
    // Transfer/deserialization is not timed. This is a local honest-point
    // benchmark, not a network stack or a claim of free untrusted decoding.
    let statement = prepared.statement().clone();
    let (mut buyer, verify_ms) = timed(|| Ok(BuyerSession::new(pp, statement, &proof, key)?))?;
    let (mut seller, seller_session_ms) = timed(|| Ok(SellerSession::new(prepared)))?;
    let mut buyer_funds = case.n as u64;
    let (mut contract, contract_open_ms) = timed(|| {
        Ok(ChannelContract::open(
            eta.clone(),
            eta.buyer,
            &mut buyer_funds,
        )?)
    })?;
    let (_, buyer_open_ms) = timed(|| Ok(buyer.opened(eta.clone(), 1)?))?;
    let (_, seller_open_ms) = timed(|| Ok(seller.opened(eta.clone(), 1)?))?;
    let mut buyer_presign_ms = 0.0;
    let mut seller_release_ms = 0.0;
    let mut buyer_recover_ms = 0.0;
    let mut indices = Vec::with_capacity(case.m);
    for round in 0..case.m {
        let index = if case.scope == "single" {
            round * case.n / case.m
        } else {
            round
        };
        let (pre, elapsed) = timed(|| Ok(buyer.presign(pp, index as u64, rng)?))?;
        buyer_presign_ms += elapsed;
        let (release, elapsed) = timed(|| Ok(seller.accept_preauthorization(pp, &pre)?))?;
        seller_release_ms += elapsed;
        let (recovered, elapsed) = timed(|| Ok(buyer.accept_release(pp, &release)?))?;
        buyer_recover_ms += elapsed;
        if recovered != values[index] {
            return Err(format!("wrong recovered value at {index}").into());
        }
        indices.push(index);
    }
    let (claim, seller_close_ms) = timed(|| Ok(seller.begin_close()?))?;
    let (_, contract_close_ms) = timed(|| Ok(contract.close(pp, eta.seller, claim, 1)?))?;
    let settlement = contract.settlement().ok_or("no settlement")?;
    if settlement.seller_balance != case.m as u64
        || settlement.buyer_balance != (case.n - case.m) as u64
        || buyer_funds != 0
    {
        return Err("wrong final balances".into());
    }
    let (_, seller_observe_ms) = timed(|| Ok(seller.observe_closed(settlement)?))?;
    let (unexpected, buyer_observe_ms) = timed(|| Ok(buyer.observe_closed(pp, settlement)?))?;
    if unexpected.is_some() {
        return Err("unexpected duplicate recovery at close".into());
    }
    let seller_ms = puzzle_ms
        + prove_ms
        + seller_session_ms
        + seller_open_ms
        + seller_release_ms
        + seller_close_ms
        + seller_observe_ms;
    let buyer_ms = buyer_keygen_ms
        + verify_ms
        + buyer_open_ms
        + buyer_presign_ms
        + buyer_recover_ms
        + buyer_observe_ms;
    let contract_ms = contract_open_ms + contract_close_ms;
    Ok(
        json!({"kind":kind,"protocol":"ours","case_id":case.id(),"scope":case.scope,"n":case.n,"k":case.k,"m":case.m,
        "sample":sample,"seller_ms":seller_ms,"buyer_ms":buyer_ms,"contract_ms":contract_ms,
        "puzzle_ms":puzzle_ms,"prove_ms":prove_ms,"verify_ms":verify_ms,"buyer_init_ms":verify_ms,
        "buyer_keygen_ms":buyer_keygen_ms,"seller_session_ms":seller_session_ms,"buyer_open_ms":buyer_open_ms,
        "seller_open_ms":seller_open_ms,"buyer_presign_ms":buyer_presign_ms,"seller_release_ms":seller_release_ms,
        "buyer_recover_ms":buyer_recover_ms,"seller_close_ms":seller_close_ms,
        "seller_observe_ms":seller_observe_ms,"buyer_observe_ms":buyer_observe_ms,
        "contract_open_ms":contract_open_ms,"contract_close_ms":contract_close_ms,
        "proof_bytes":proof_bytes,"statement_bytes":statement_bytes,"global_proofs":1,"global_verifications":1,
        "presign_calls":case.m,"preverify_calls":case.m,"adapt_calls":case.m,"extract_calls":case.m,
        "indices":indices,"correct":true,"settlement_correct":true,
        "seller_final_balance":settlement.seller_balance,"buyer_final_balance":settlement.buyer_balance}),
    )
}

/// Whole and single observations each correspond to an independently executed
/// transaction. Adaptive totals are modeled later from these measured stages;
/// no extra adaptive transactions or decision-policy timings are run.
fn cases(quick: bool) -> Vec<Case> {
    if quick {
        return vec![
            Case {
                scope: "whole",
                n: 16,
                k: 16,
                m: 16,
            },
            Case {
                scope: "single",
                n: 16,
                k: 4,
                m: 4,
            },
        ];
    }
    let mut result: Vec<_> = [16, 64, 256, 1024, 4096]
        .into_iter()
        .map(|n| Case {
            scope: "whole",
            n,
            k: n,
            m: n,
        })
        .collect();
    result.extend([4, 16, 64, 256, 1024].into_iter().map(|k| Case {
        scope: "single",
        n: 4096,
        k,
        m: k,
    }));
    result
}

/// Arithmetic mean and sample SD across independent complete transaction runs,
/// never across the correlated purchases within one run.
fn summarize(raw: &[Value]) -> Vec<Value> {
    let mut groups: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for row in raw {
        groups
            .entry(row["case_id"].as_str().unwrap().into())
            .or_default()
            .push(row);
    }
    groups.values().map(|rows| {
        let first = rows[0];
        let mut result = json!({"protocol":"ours","scope":first["scope"],"n":first["n"],"k":first["k"],"m":first["m"],
            "case_id":first["case_id"],"samples":rows.len(),"correct":true,"measurement":"fresh_actual_stateful_transaction",
            "proof_bytes":first["proof_bytes"],"statement_bytes":first["statement_bytes"],"global_proofs":1,"global_verifications":1});
        for (key, value) in first.as_object().unwrap() {
            if !key.ends_with("_ms") || !value.is_number() { continue; }
            let mean = rows.iter().map(|r| r[key].as_f64().unwrap()).sum::<f64>() / rows.len() as f64;
            let sd = if rows.len() > 1 { (rows.iter().map(|r| (r[key].as_f64().unwrap()-mean).powi(2)).sum::<f64>() / (rows.len()-1) as f64).sqrt() } else { 0.0 };
            result[key] = json!(mean); result[format!("{key}_sd")] = json!(sd);
        }
        result
    }).collect()
}

/// Build fresh evidence in a new directory. This program never invokes setup,
/// never overwrites an earlier run and never exports private keys or masks.
fn main() -> Result<()> {
    let config = Config::parse()?;
    rayon::ThreadPoolBuilder::new()
        .num_threads(config.threads)
        .build_global()?;
    fs::create_dir(&config.output)?;
    let srs_bytes = fs::read(&config.srs)?;
    let data_bytes = fs::read(&config.data)?;
    let values = read_data(&data_bytes)?;
    let source_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
    let metadata = json!({"kind":"metadata","protocol":"ours","schema_version":1,
        "timestamp_unix":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        "threads":config.threads,"samples":config.samples,"warmups":config.warmups,"seed":config.seed,"quick":config.quick,
        "arch":env::consts::ARCH,"os":env::consts::OS,"rustc":output("rustc", &["--version"]),
        "hardware":output("sysctl", &["-n","machdep.cpu.brand_string"]),"memory_bytes":output("sysctl", &["-n","hw.memsize"]),
        "available_parallelism":std::thread::available_parallelism().map(|v|v.get()).unwrap_or(0),
        "data_sha256":sha256(&data_bytes),"srs_sha256":sha256(&srs_bytes),"driver_sha256":sha256(&fs::read(source_path)?),"source_sha256":source_hashes()?,
        "data_encoding":"4096 shared canonical little-endian 32-byte Fr values; actual phi(i), not coefficients",
        "security":"BLS12-381; SHA3-256/Merlin; existing public CRS; no new setup",
        "point_policy":if cfg!(feature="honest-point-benchmark") {"benchmark-unchecked-points: honest local typed inputs, all protocol equations retained; wire/SRS/channel checks retained"} else {"default checked protocol APIs"},
        "verify_boundary":"BuyerSession::new: exactly one batch verification plus buyer-key consistency/session construction",
        "seller_boundary":"puzzle + prove + seller session/open + m*(PreVerify+Adapt via accept_preauthorization) + close/observe",
        "buyer_boundary":"keygen + one verify/init + open + m*PreSign + m*(Extract+mask-check via accept_release) + observe",
        "contract_boundary":"open plus one seller-initiated close/ValidClaim; separate third-party compute, not in seller/buyer totals",
        "offline_boundary":"existing CRS load/check/cache; integer-point interpolation and published C_phi; recorded, not online",
        "excluded":"network/disk/chain consensus waits, gas, external account authentication; no invented signing transactions",
        "adaptive":"not executed: later modeled as N4096 fixed stages + M times measured per-block stages; excludes business/decision logic"});
    let raw_path = config.output.join("measurements.jsonl");
    let mut out = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&raw_path)?,
    );
    emit(&mut out, &metadata)?;
    let (pp, load_ms) = timed(|| import_srs(&srs_bytes))?;
    emit(
        &mut out,
        &json!({"kind":"offline_crs","load_validate_cache_ms":load_ms,"capacity":pp.capacity()}),
    )?;
    let cases = cases(config.quick);
    let mut datasets = BTreeMap::new();
    for case in &cases {
        if datasets.contains_key(&case.n) {
            continue;
        }
        let (dataset, registration_ms) =
            timed(|| Ok(CommittedDataset::new(&pp, values[..case.n].to_vec())?))?;
        emit(
            &mut out,
            &json!({"kind":"offline_dataset","n":case.n,"integer_interpolation_commit_ms":registration_ms}),
        )?;
        datasets.insert(case.n, dataset);
    }
    let mut rng = StdRng::seed_from_u64(config.seed);
    let mut raw = Vec::new();
    for case in cases {
        for round in 0..config.warmups + config.samples {
            let kind = if round < config.warmups {
                "warmup"
            } else {
                "sample"
            };
            let sample = if kind == "warmup" {
                round
            } else {
                round - config.warmups
            };
            let row = measurement(
                &pp,
                &datasets[&case.n],
                &values[..case.n],
                case,
                &mut rng,
                sample,
                kind,
            )?;
            emit(&mut out, &row)?;
            println!(
                "{}",
                json!({"case":case.id(),"kind":kind,"sample":sample,"seller_ms":row["seller_ms"],"buyer_ms":row["buyer_ms"],"correct":true})
            );
            if kind == "sample" {
                raw.push(row);
            }
        }
    }
    emit(
        &mut out,
        &json!({"kind":"complete","correct":true,"samples":raw.len()}),
    )?;
    let summary = json!({"metadata":metadata,"raw":"measurements.jsonl","raw_sha256":sha256(&fs::read(raw_path)?),"rows":summarize(&raw)});
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(config.output.join("summary.json"))?;
    serde_json::to_writer_pretty(file, &summary)?;
    Ok(())
}

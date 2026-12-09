//! Arena-authored public fixture measurement overlay. Serialization helper adapted from the owner's pinned TRACE-08E test module (c2060240); upstream circuit APIs unchanged.
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{BufWriter,Read,Write},path::{Path,PathBuf},time::Instant};
use garbled_snark_verifier::{AesCcrGateHasher,GarbleMode,GarbledWire,S,WireId,circuit::{CiphertextHandler,CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use crossbeam::channel;
use rand::{rngs::OsRng,RngCore};
use whir_bitvm::bitvm3::{ActiveWireInput,BitLenInput,CiphertextCommitResult,GateTraceEvaluateMode,StreamingCiphertextCommitter,TracedEvaluatedOutput};
const CAP:usize=1<<20;
const MAX_BYTES:usize=64*1024*1024;
use sha2::{Digest,Sha256};
use whir_bitvm::{
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{CapturePolicyV2,StepWitnessV2,verify_step_v2_native},
    trace_step_circuits_v2::{encode_step_witness_v2_bits,run_step_circuit_v2_by_kind,PinnedV2RomInstruction,step_circuit_v2_mem_pinned_local},
};

fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}
struct Bits(Vec<bool>);
impl CircuitInput for Bits{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl EncodeInput<ExecuteMode> for Bits{
    fn encode(&self,w:&Vec<WireId>,m:&mut ExecuteMode){for (id,&b) in w.iter().zip(&self.0){m.feed_wire(*id,b);}}
}

fn evaluate(w:&StepWitnessV2,pin:Option<&PinnedV2RomInstruction>)->(bool,u64){
    let bits=encode_step_witness_v2_bits(&w.prev.state_hash(),&w.next.state_hash(),w);
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(
        Bits(bits),ExecuteMode::with_capacity(1<<20),
        |c,v|match pin {
            Some(p)=>step_circuit_v2_mem_pinned_local(p,c,v),
            None=>run_step_circuit_v2_by_kind(w.kind,c,v),
        });
    (r.output_value,r.gate_count.nonfree_gate_count())
}

#[derive(Default)]
struct SerializedResult{
    commitments:CiphertextCommitResult,
    sha256:[u8;32],
    bytes:u64,
}
struct SerializedHandler{
    writer:BufWriter<File>,hash:Sha256,inner:StreamingCiphertextCommitter,bytes:u64,
}
impl CiphertextHandler for SerializedHandler{
    type Result=SerializedResult;
    fn handle(&mut self,ct:S){
        let raw=ct.to_bytes();
        self.writer.write_all(&raw).expect("write serialized ciphertext");
        self.hash.update(raw);
        self.inner.handle(ct);
        self.bytes+=raw.len() as u64;
        assert!(self.bytes<=MAX_BYTES as u64);
    }
    fn finalize(mut self)->SerializedResult{
        self.writer.flush().expect("flush serialized ciphertext");
        SerializedResult{commitments:self.inner.finalize(),sha256:self.hash.finalize().into(),bytes:self.bytes}
    }
}

fn garble_replay(w:&StepWitnessV2,pin:Option<&PinnedV2RomInstruction>,bits:&[bool],expected:bool,scratch:&Path)->Value{
    let t=Instant::now();
    let mut seed=[0u8;32];OsRng.fill_bytes(&mut seed);
    let file=scratch.join("ciphertext.bin");
    let mode=GarbleMode::<AesCcrGateHasher,SerializedHandler>::new_with_seed(CAP,seed,
        SerializedHandler{writer:BufWriter::with_capacity(1<<20,OpenOptions::new().write(true).create_new(true).open(&file).unwrap()),
            hash:Sha256::new(),inner:StreamingCiphertextCommitter::new(&[],None),bytes:0});
    let salt=*mode.gate_hasher_seed();
    let tc=mode.true_value().label1;let fc=mode.false_value().label0;
    let result:StreamingResult<_,_,GarbledWire>=CircuitBuilder::run_streaming(
        BitLenInput{num_bits:bits.len()},mode,|c,v|match pin { Some(p)=>step_circuit_v2_mem_pinned_local(p,c,v), None=>run_step_circuit_v2_by_kind(w.kind,c,v) });
    let garble_seconds=t.elapsed().as_secs_f64();
    let serialized=&result.ciphertext_handler_result;
    assert_eq!(serialized.bytes,serialized.commitments.count*16);
    assert_eq!(fs::metadata(&file).unwrap().len(),serialized.bytes);
    let nbytes=serialized.bytes;
    let count=serialized.commitments.count;
    let digest=serialized.sha256;
    let b3=serialized.commitments.blake3_hash;
    let root=serialized.commitments.sha256_merkle_root;
    let accepted:[u8;32]=Sha256::digest(result.output_value.label1.to_bytes()).into();
    let rejected:[u8;32]=Sha256::digest(result.output_value.label0.to_bytes()).into();
    assert_ne!(accepted,rejected);
    let active=ActiveWireInput::from_garbled_and_bits(&result.input_wire_values,bits);
    drop(result);

    let mut data=Vec::new();
    File::open(&file).unwrap().take((MAX_BYTES+1) as u64).read_to_end(&mut data).unwrap();
    assert_eq!(data.len() as u64,nbytes);
    assert!(data.len()<=MAX_BYTES);
    let actual:[u8;32]=Sha256::digest(&data).into();
    assert_eq!(actual,digest);
    let mut inner=StreamingCiphertextCommitter::new(&[],None);
    for raw in data.chunks_exact(16){inner.handle(S::from_bytes(raw.try_into().unwrap()));}
    let committed=inner.finalize();
    assert_eq!(committed.count,count);
    assert_eq!(committed.blake3_hash,b3);
    assert_eq!(committed.sha256_merkle_root,root);
    drop(committed);
    fs::remove_file(&file).unwrap();

    let eval_timer=Instant::now();
    let (tx,rx)=channel::bounded::<S>(16384);
    let producer=std::thread::spawn(move||{
        for raw in data.chunks_exact(16){tx.send(S::from_bytes(raw.try_into().unwrap())).unwrap();}
    });
    let out:StreamingResult<_,_,TracedEvaluatedOutput>=CircuitBuilder::run_streaming(
        active,GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt),CAP,tc,fc,rx,&[]),
        |c,v|match pin { Some(p)=>step_circuit_v2_mem_pinned_local(p,c,v), None=>run_step_circuit_v2_by_kind(w.kind,c,v) });
    producer.join().unwrap();
    assert_eq!(out.ciphertext_handler_result.total_nonfree_gates,count);
    let value=out.output_value.0.value;
    let actual_label_digest:[u8;32]=Sha256::digest(out.output_value.0.active_label.to_bytes()).into();
    assert!(actual_label_digest==if value{accepted}else{rejected},"output commitment mismatch");
    assert_eq!(value,expected);
    json!({"expected":expected,"verdict":value,"ciphertext_count":count,
        "ciphertext_bytes":nbytes,"ciphertext_sha256":hex(&digest),"ciphertext_merkle_root":hex(&root),
        "verified_full_ciphertext":true,"actual_output_commitment_match":true,
        "same_process_fixture":true,"garble_seconds":garble_seconds,
        "evaluate_seconds":eval_timer.elapsed().as_secs_f64(),"seconds":t.elapsed().as_secs_f64()})
}

#[test]
fn zoo_garbling01(){
    let timer=Instant::now();
    let fixture="shard1_cpu";
    let scratch=PathBuf::from(std::env::var_os("ZOO_GARBLE_SCRATCH").expect("scratch directory"));
    assert!(scratch.is_dir());
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir=root.join("fixtures/trace05a_gpu_cpu_parity");
    let manifest:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace06b_terminal_manifest.json")).unwrap()).unwrap();
    let label=format!("{fixture}-0");
    let expected=manifest["windows"].as_array().unwrap().iter().find(|r|r["case_id"]==label.as_str()).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(dir.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_id=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id),expected["vk_sha256"].as_str().unwrap());
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_id,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),expected["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),expected["code_root"].as_str().unwrap());
    let shard=fixture.split('_').next().unwrap();
    let proof=fs::read(dir.join(format!("{fixture}_proof.bin"))).unwrap();
    let pi=fs::read(dir.join(format!("{shard}_public_inputs.bin"))).unwrap();
    let proof_digest=hex(&Sha256::digest(&proof));
    let pi_digest=hex(&Sha256::digest(&pi));
    assert_eq!(proof_digest,expected["proof_sha256"].as_str().unwrap());
    assert_eq!(pi_digest,expected["public_inputs_sha256"].as_str().unwrap());

    // First pass: pick the earliest observed witness for each coverage unit.
    let run=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,CapturePolicyV2::FirstOfEachOpcodeSignature).unwrap();
    let total=run.summary.total_steps;
    let trace_root=hex(&run.summary.checkpoint_merkle_root);
    assert!(run.summary.accepted);
    assert_eq!(run.summary.native_self_check_failures,0);
    assert_eq!(total as u64,expected["reference_total_steps"].as_u64().unwrap());
    assert_eq!(trace_root,expected["reference_trace_root"].as_str().unwrap());
    let mut selected:BTreeMap<(u8,u8),StepWitnessV2>=BTreeMap::new();
    for w in run.captured_witnesses{
        let kind=w.kind as u8;
        let key=(kind,if kind==5{w.inst.sub_op}else{0});
        assert_eq!(w.prev.state_hash(),run.checkpoint_hashes[w.prev.step_index as usize]);
        assert_eq!(w.next.state_hash(),run.checkpoint_hashes[w.prev.step_index as usize+1]);
        match selected.get(&key){
            Some(old) if old.prev.step_index<=w.prev.step_index=>{},
            _=>{selected.insert(key,w);}
        }
    }
    drop(run.checkpoint_hashes);
    drop(run.step_kinds);
    let expected_keys:BTreeSet<_>=(0u8..5).map(|k|(k,0)).chain((0u8..15).map(|op|(5,op))).collect();
    assert_eq!(selected.keys().copied().collect::<BTreeSet<_>>(),expected_keys);
    let cases=selected.into_values();
    let mut rows=Vec::new();
    for w in cases{
        let pin=if w.kind==StepKind::MemAndTranscript{
            Some(PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap())
        }else{None};
        let mut bad_step=w.clone();
        bad_step.next.step_index^=1;
        let variants=[("honest",&w,true),("successor_step",&bad_step,false)];
        let mut arms=Vec::new();
        for (mode,selected_pin) in [("generic",None),("rom_pinned",pin.as_ref())]{
            if mode=="rom_pinned" && selected_pin.is_none(){continue;}
            let mut gate_count=None;
            let mut controls=Vec::new();
            for (name,v,valid) in variants{
                let native=verify_step_v2_native(&v.prev.state_hash(),&v.next.state_hash(),v);
                assert_eq!(native,valid,"native {} {}",w.prev.step_index,name);
                let (verdict,count)=evaluate(v,selected_pin);
                assert_eq!(verdict,valid,"{} {} {}",mode,w.prev.step_index,name);
                if let Some(old)=gate_count{assert_eq!(old,count,"gate invariance");}
                else{gate_count=Some(count);}
                let bits=encode_step_witness_v2_bits(&v.prev.state_hash(),&v.next.state_hash(),v);
                let mut measured=garble_replay(v,selected_pin,&bits,valid,&scratch);
                measured["name"]=json!(name);
                measured["native"]=json!(native);
                measured["plain_verdict"]=json!(verdict);
                controls.push(measured);
            }
            let count=gate_count.unwrap();
            assert!(count>0);
            assert_eq!(controls[0]["ciphertext_bytes"],controls[1]["ciphertext_bytes"]);
            arms.push(json!({"mode":mode,"nonfree":count,"estimated_bytes":16*count,"controls":controls}));
        }
        rows.push(json!({"step":w.prev.step_index,"pc":w.prev.pc,
            "kind":w.kind as u8,"opcode":w.inst.sub_op,"arms":arms}));
    }
    println!("ZOO_GARBLING01_RECEIPT {}",json!({
        "schema":"bitvm-arena/zoo-garbling01-native/v1","fixture":fixture,
        "program_id":hex(&prog.program_id),"code_root":hex(&prog.descriptor.code_root),
        "vk_sha256":hex(&vk_id),"proof_sha256":proof_digest,"public_inputs_sha256":pi_digest,
        "trace_root":trace_root,"reference_steps":total,"reference_accepted":true,
        "rows":rows,
        "actual_ciphertext_measured":true,"new_proof_roots":false,"production_relation_changed":false,
        "funded_verdict_binding":false,"seconds":timer.elapsed().as_secs_f64()}));
}

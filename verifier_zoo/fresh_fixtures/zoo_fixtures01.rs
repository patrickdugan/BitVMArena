//! Arena-authored test-only overlay. Uses unchanged upstream public circuit APIs.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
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

#[test]
fn zoo_fixtures01(){
    let timer=Instant::now();
    let fixture=std::env::var("ZOO_FIXTURE").expect("explicit fixture");
    assert!(["shard0_gpu","shard1_cpu"].contains(&fixture.as_str()));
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
    let captured_sites: BTreeSet<u32>=run.captured_witnesses.iter().map(|w|w.prev.step_index).collect();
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
    let mut cases:Vec<(&str,StepWitnessV2)>=selected.into_values().map(|w|("coverage",w)).collect();

    // Fixed late-index selection is independent of opcode or circuit cost.
    let late:BTreeSet<u32>=(1usize..=8).map(|k|(total*k/9) as u32).collect();
    assert_eq!(late.len(),8);
    for idx in &late{
        assert!(!captured_sites.contains(idx));
        assert!(*idx>=40);
    }
    let tail=verify_pinned_spark_proof_v2(&prog,&spec,&proof,&pi,CapturePolicyV2::CaptureSteps(late.clone())).unwrap();
    assert!(tail.summary.accepted);
    assert_eq!(tail.summary.total_steps,total);
    assert_eq!(hex(&tail.summary.checkpoint_merkle_root),trace_root);
    assert_eq!(tail.captured_witnesses.iter().map(|w|w.prev.step_index).collect::<BTreeSet<_>>(),late);
    for w in tail.captured_witnesses{
        assert_eq!(w.prev.state_hash(),tail.checkpoint_hashes[w.prev.step_index as usize]);
        assert_eq!(w.next.state_hash(),tail.checkpoint_hashes[w.prev.step_index as usize+1]);
        cases.push(("late",w));
    }
    drop(tail.checkpoint_hashes);
    drop(tail.step_kinds);
    assert_eq!(cases.len(),28);

    let mut rows=Vec::new();
    for (selection,w) in cases{
        let pin=if w.kind==StepKind::MemAndTranscript{
            Some(PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap())
        }else{None};
        let mut bad_step=w.clone();
        bad_step.next.step_index^=1;
        let mut bad_path=w.clone();
        bad_path.code_path[0][0]^=1;
        let variants=[("honest",&w,true),("successor_step",&bad_step,false),("code_path",&bad_path,false)];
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
                controls.push(json!({"name":name,"expected":valid,"native":native,"verdict":verdict}));
            }
            let count=gate_count.unwrap();
            assert!(count>0);
            arms.push(json!({"mode":mode,"nonfree":count,"estimated_bytes":16*count,"controls":controls}));
        }
        rows.push(json!({"selection":selection,"step":w.prev.step_index,"pc":w.prev.pc,
            "kind":w.kind as u8,"opcode":w.inst.sub_op,"arms":arms}));
    }
    println!("ZOO_FIXTURES01_RECEIPT {}",json!({
        "schema":"bitvm-arena/zoo-fixtures01-native/v1","fixture":fixture,
        "program_id":hex(&prog.program_id),"code_root":hex(&prog.descriptor.code_root),
        "vk_sha256":hex(&vk_id),"proof_sha256":proof_digest,"public_inputs_sha256":pi_digest,
        "trace_root":trace_root,"reference_steps":total,"reference_accepted":true,
        "first_signature_site_count":captured_sites.len(),"late_indices":late,"rows":rows,
        "actual_ciphertext_measured":false,"new_proof_roots":false,"production_relation_changed":false,
        "funded_verdict_binding":false,"seconds":timer.elapsed().as_secs_f64()}));
}

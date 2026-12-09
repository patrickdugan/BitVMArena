# ZOO-GARBLING-01 measured local verifier costs

[Hosted run 48227378334](https://github.com/patrickdugan/BitVMArena/actions/runs/48227378334) passed at Arena source `de6d0a976bc751cd6efc88f74b82216a21fedb81`, upstream `c206024010dd04d505f89e2802d5b4b87a0e8574`. [Full audited receipt](../evidence/garbling01_hosted.json). One historical public proof root (shard1_cpu). Two fresh ordinary same-process garblings per arm, one honest and one rehashed incorrect successor step. Timings are means of these two observations, in seconds, excluding build. Byte counts are exact per invocation, with no transfer, whole-proof or funded setup inference. Opcode coverage rows may share the same implementation. This is a cost ordering across local relations of differing semantics.

| Local case | Arm | Step | PC | Counted gates | Estimated B | Actual B | Garble s | Evaluate s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BRANCH | rom_pinned | 28 | 28 | 492849 | 7885584 | 7885584 | 0.112 | 0.167 |
| R_ALU | rom_pinned | 27 | 27 | 493160 | 7890560 | 7890560 | 0.113 | 0.178 |
| REG_ROUTE | rom_pinned | 0 | 0 | 498366 | 7973856 | 7973840 | 0.113 | 0.194 |
| WHIR folding | generic | 1013772 | 10658 | 1229907 | 19678512 | 19678512 | 0.255 | 0.390 |
| Quintic arithmetic | generic | 1006553 | 6821 | 1467800 | 23484800 | 23484800 | 0.298 | 0.456 |
| Poseidon2 W16 | generic | 1003729 | 4547 | 1582469 | 25319504 | 25319504 | 0.337 | 0.550 |
| Merkle opening | generic | 1673519 | 53011 | 2212211 | 35395376 | 35395376 | 0.456 | 0.733 |
| ASSERT_U_EQ_MEM | rom_pinned | 30 | 30 | 2489380 | 39830080 | 39830032 | 0.500 | 0.855 |
| ASSERT_U0_EQ_IMM | rom_pinned | 18 | 18 | 2489380 | 39830080 | 39830032 | 0.498 | 0.800 |
| HALT | rom_pinned | 7170962 | 96601 | 2489380 | 39830080 | 39830032 | 0.499 | 0.809 |
| MEM_LOAD | rom_pinned | 25957 | 2161 | 2489380 | 39830080 | 39830032 | 0.499 | 0.901 |
| MEM_STORE | rom_pinned | 16 | 16 | 2489380 | 39830080 | 39830032 | 0.498 | 0.857 |
| PROOF_READ_AT | rom_pinned | 1436505 | 52599 | 2489380 | 39830080 | 39830032 | 0.499 | 0.771 |
| PROOF_READ_WORD | rom_pinned | 17 | 17 | 2489380 | 39830080 | 39830032 | 0.499 | 0.832 |
| SET_CONST_U0 | rom_pinned | 1 | 1 | 2489380 | 39830080 | 39830032 | 0.498 | 0.798 |
| TR_OBSERVE_U0 | rom_pinned | 1003699 | 4509 | 2489380 | 39830080 | 39830032 | 0.499 | 0.843 |
| TR_POW_CHECK | rom_pinned | 1094316 | 51832 | 2489380 | 39830080 | 39830032 | 0.499 | 0.892 |
| TR_SLOT_IO | rom_pinned | 1087549 | 43546 | 2489380 | 39830080 | 39830032 | 0.498 | 0.874 |
| TR_SQUEEZE_U0 | rom_pinned | 1006533 | 6797 | 2489380 | 39830080 | 39830032 | 0.500 | 0.819 |
| Poseidon2 W24 | generic | 1436558 | 52652 | 3153192 | 50451072 | 50451056 | 0.652 | 1.030 |
| ASSERT_U_EQ_MEM | generic | 30 | 30 | 3244813 | 51917008 | 51916960 | 0.643 | 1.086 |
| ASSERT_U0_EQ_IMM | generic | 18 | 18 | 3244813 | 51917008 | 51916960 | 0.644 | 1.122 |
| BRANCH | generic | 28 | 28 | 3244813 | 51917008 | 51916960 | 0.648 | 1.085 |
| HALT | generic | 7170962 | 96601 | 3244813 | 51917008 | 51916960 | 0.644 | 1.081 |
| MEM_LOAD | generic | 25957 | 2161 | 3244813 | 51917008 | 51916960 | 0.645 | 0.996 |
| MEM_STORE | generic | 16 | 16 | 3244813 | 51917008 | 51916960 | 0.645 | 1.007 |
| PROOF_READ_AT | generic | 1436505 | 52599 | 3244813 | 51917008 | 51916960 | 0.644 | 1.053 |
| PROOF_READ_WORD | generic | 17 | 17 | 3244813 | 51917008 | 51916960 | 0.643 | 1.054 |
| R_ALU | generic | 27 | 27 | 3244813 | 51917008 | 51916960 | 0.647 | 1.165 |
| REG_ROUTE | generic | 0 | 0 | 3244813 | 51917008 | 51916960 | 0.644 | 1.085 |
| SET_CONST_U0 | generic | 1 | 1 | 3244813 | 51917008 | 51916960 | 0.645 | 1.053 |
| TR_OBSERVE_U0 | generic | 1003699 | 4509 | 3244813 | 51917008 | 51916960 | 0.644 | 0.999 |
| TR_POW_CHECK | generic | 1094316 | 51832 | 3244813 | 51917008 | 51916960 | 0.645 | 1.046 |
| TR_SLOT_IO | generic | 1087549 | 43546 | 3244813 | 51917008 | 51916960 | 0.644 | 1.231 |
| TR_SQUEEZE_U0 | generic | 1006533 | 6797 | 3244813 | 51917008 | 51916960 | 0.647 | 1.154 |

All 35 positive and 35 negative garblings matched their expected verdicts and passed full ciphertext readback and output commitment checks. Across 70 separate runs, measured bytes totaled 2,869,588,032 versus 2,869,590,688 estimated (2,656 B difference). Panel time 123.642 s; peak process RSS 595,296 KiB. The overlay was removed and the upstream checkout returned clean. No new proofs or protocol qualification. The receipt is log-derived; original artifact ZIP verification remains outstanding.

The specialized SET_CONST_U0 and PROOF_READ_WORD test-only local candidates were previously counted at 492,002 and 1,209,706 non-free gates respectively. They are outside this measured table because this run used existing generic and ROM-pinned dispatch. Their standalone actual ciphertext measurements remain open.

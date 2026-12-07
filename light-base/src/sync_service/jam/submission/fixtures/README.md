# CE 133 routing fixtures

Source [jam-conformance/jam-test-vectors at af667627ba4bb26baf214d1ac049ba4d202ba2c8](https://github.com/jam-conformance/jam-test-vectors/tree/af667627ba4bb26baf214d1ac049ba4d202ba2c8). Covered by the upstream CC0 license retained in the engine's GP 0.8.1 fixture directory.

The Tiny and Full files use the matching `stf/reports/{tiny,full}/banned_validator_guarantee-1.json` cases. The validator files encode the pre-state's ordered `curr_validators` with GP Appendix D's count prefix and unchanged fixed-size validator fields. The JSON files preserve the cases' entropy, offenders, and claimed credential indexes. The original cases exercise a credential rejected for banning. The expected indexes here identify core assignments before offender filtering.

The two work-package files are unchanged `codec/{tiny,full}/work_package.bin` bytes. Their context offsets are checked against the matching JSON. The shuffle file is unchanged `shuffle/shuffle_tests.json`.

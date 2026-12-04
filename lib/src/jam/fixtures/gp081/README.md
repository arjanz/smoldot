# Gray Paper 0.8.1 conformance fixtures

Source [jam-conformance/jam-test-vectors at af667627ba4bb26baf214d1ac049ba4d202ba2c8](https://github.com/jam-conformance/jam-test-vectors/tree/af667627ba4bb26baf214d1ac049ba4d202ba2c8). Covered by the upstream CC0 license, retained alongside these fixtures.

`tiny` and `full` contain unchanged `codec/{tiny,full}/{block,extrinsic}.bin`.
The two trace files contain each canonical signed header cut from `traces/{fallback,safrole}/*.bin` after its encoded pre-state (or at offset zero for genesis). They retain the posterior state root and C(6) entropy from the corresponding JSON. Genesis, the first 36 Safrole steps and epoch-tail checkpoints also retain C(4), C(6), C(8) and C(11) verbatim. The fixture extractor checked each cut against the trace JSON seal and the following header's parent hash.

`safrole-genesis-spec.json` combines the unchanged complete Safrole genesis state with the Tiny `protocol_parameters` exported by PolkaJAM v0.2.0.

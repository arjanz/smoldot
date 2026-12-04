# Synthetic signed chain

The Tiny chain for the scripted sync tests is generated once per test binary by
`synthetic_corpus`. It uses the geometry of the legacy PolkaJAM capture, six
fixed validator entries, 600 draft-35 Thin VRF-sealed headers, and signed
GRANDPA justifications. It also contains a valid sibling at slot 4 to test fork
repair. The previous synthetic capture used GP 0.8.0 seals.

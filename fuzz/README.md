# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for Bello's decoders. This crate is outside the main workspace because libFuzzer needs a nightly toolchain; CI does not run it.

| Target | What it checks |
| --- | --- |
| `cbor_decode` | The CBOR profile decoder never panics, and anything it accepts re-encodes to the input. |
| `envelope_decode` | Envelope decoding never panics, anything it accepts re-encodes to the input, and the decoded header re-encodes to `header_bytes`. |
| `envelope_open` | Opening never panics, at a receiver that matches `docs/design/vectors/envelope.json`, so seeding with those envelopes reaches every check. |

```sh
cargo install cargo-fuzz
cd fuzz
# Seed the envelope corpora from the test vectors (optional).
mkdir -p corpus/envelope_open corpus/envelope_decode
python3 -I -c 'import json; d = json.load(open("../docs/design/vectors/envelope.json"))
for i, c in enumerate(d["cases"]):
    h = c.get("outputs", {}).get("envelope_hex") or c.get("inputs", {}).get("envelope_hex")
    if h:
        for t in ("envelope_open", "envelope_decode"):
            open("corpus/%s/vector-%02d" % (t, i), "wb").write(bytes.fromhex(h))'
cargo +nightly fuzz run envelope_open -- -max_total_time=300
```

Corpora, crash artifacts and the lock file stay local (`.gitignore`).

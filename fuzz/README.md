# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for Bello's decoders. This crate is outside the main workspace because libFuzzer needs a nightly toolchain; CI does not run it.

| Target | What it checks |
| --- | --- |
| `cbor_decode` | The CBOR profile decoder never panics, and anything it accepts re-encodes to the input. |
| `envelope_decode` | Envelope decoding never panics, anything it accepts re-encodes to the input, and the decoded header re-encodes to `header_bytes`. |
| `log_entry_decode` | Log entry and header decoding (shared by the sync server and clients) never panics, and anything it accepts re-encodes to the input. |
| `log_body_decode` | Log body decoding never panics, and anything it accepts re-encodes to the input. |
| `log_append` | Appending a hostile entry to a small verified log (genesis and an added device) never panics, and a refused entry never advances the log. Seed it with `BELLO_FUZZ_SEED=corpus/log_append cargo +nightly fuzz run log_append -- -runs=1`, which writes a valid next entry, plus the log entry seeds. |
| `envelope_open` | Opening never panics, at a receiver that matches `docs/design/vectors/envelope.json`, so seeding with those envelopes reaches every check. |
| `media_strip` | Image and audio metadata stripping, and SVG cleaning, never panic, and whatever they accept strips again to the same bytes with nothing removed. Seed it with small images and audio files of each format. |
| `svg_clean` | The SVG cleaner never panics, whatever it accepts cleans again to the same bytes, and its output holds no script, `foreignObject`, animation or `iframe` element. Each input is also tried inside an `svg` root. Seed it with small drawings. |

```sh
cargo install cargo-fuzz
python3 -I fuzz/seed_corpus.py   # seeds from the test vectors, plus two hostile inputs
cd fuzz
cargo +nightly fuzz run envelope_open -- -max_len=4194304 -max_total_time=300
```

`seed_corpus.py` writes every envelope, log entry and CBOR encoding from `docs/design/vectors`, and two inputs that once made decoding allocate far beyond their size (a 4 MiB array of zeros, and 16 nested arrays each claiming the remaining length), into `corpus/` for each target.

Corpora, crash artifacts and the lock file stay local (`.gitignore`).

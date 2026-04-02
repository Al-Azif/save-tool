# TODO

## Bugs/Improvements

- Disable stuff if we don't have enough keys to do it
- `BuffersOverlap` function to common
- Tooltip display tweaks
- Better/consistent struct naming, and static asserts for structs (look at sealed_key for example)
- Better magic constants?
- Match order in header and source file
- Better memory management (Specifically for encrypt option)
  - PFS functions are a clusterfuck (It works but it's probably bug filled)

## Input validation & security

- Set a max number of blocks, max copy counter, etc (Client side and server side limits must match)
  - Maybe add a limits API and move the key amounts there?
- Add rate-limiting and size limits on uploads, JSON overrides, and log messages to mitigate abuse

## ZIP handling

- Finish the ZIP APIs in common functions (What I want them to be vs "at least it works")

## User interface

- More progress/log information during the encryption/decryption process on the web UI
- Logic out all the display stuff better

## Crypto

- Change `RsaPublicEncrypt` signature to take `size_t &p_OutputLen` so the caller receives the actual output size; update callers and tests accordingly (Do we need to even pass output size? Make sure this works for "other things" as well)
- In `RsaPkcs1V15Verify` explicitly set the RSA padding mode and digest algorithm on both `EVP_MD_CTX` and `EVP_PKEY_CTX` before verifying
- Build the `EVP_PKEY` with **only** the public components (`n` and `e`); do not push a `d` parameter with a `nullptr` value (Will this work?)

## Build & infrastructure

- `Scratch` Docker container, doing this requires full static build of the application
- Expand the unit-test suite to cover error paths in all modules; many test only are only "happy-path" tests
  - Tests are basically all AI generated so they are messy and not optimal/don't test thoroughly or may even test for output that is actually incorrect

## Style & housekeeping

- No `auto` except for templates or similar
- Prefer brace initialization (`{}`) over `=` for default construction
- Vector swap trick rather than `= {};` or `.clear()` and `.shrink_to_fit()`
  - `std::vector<unsigned char>().swap(p_Output);` to zero, clear, and shrink size of p_Output
- Address stray `// TODO:` comments spread through the source
- No `using` namespace
- Encapsulate single directive control statements with curly braces

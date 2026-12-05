# Extracting a new Roblox build's login keys

The game server checks that the login packets belong to a Roblox client build it
still supports. The build-dependent values are a stored key plus a handful of
32-bit words; when the server has retired a build it closes the session with
`class 256, code 280` ("your version of Roblox may be out of date") about 30-200
ms after the connection opens, before the `0x9B` challenge is ever answered.
A retired-build session never reaches the place, so this is the first thing to
re-derive after a Roblox release.

Everything here was taken from `RobloxPlayer` 0.749.0.7491426 (macOS arm64,
`version-b1d67a8b6a484cff`) by running the client's own functions in an
emulator.

## The values that change per build

| Value | Meaning | Visible as |
|---|---|---|
| `key_rot13` | the build's key, stored ROT13-encoded | first 40 chars of the build identifier |
| `a` | stored word `A` | first word of the packet-144 tail, first word of the identifier |
| `b` | stored word `B` | last word of the packet-144 tail |
| `c8` | stored word `C8` | identifier + packet-144 tail |
| `mix_seed` | `mix(C0 * K)` | identifier, packet-144 tail, packet-146 constant |
| `mix_both` | `mix(C0 * C4 * K)` | identifier |
| `mix_both_second` | `mix(C0 * C4 * K2)` | packet-144 tail, packet-146 constant |
| `multiplier` `K` | key multiplier | only the ticket checksum's flag word |
| `a_byte_mask` | per-byte mask on `A` in the identifier (`0xfe` for 0.749) | identifier formatting |

These are all the outputs of two client routines:

- the **identifier builder**: `rot13(key) + '!' + 16 hex bytes + '.'`, where the
  16 bytes are the four bytes of `A` (masked by `a_byte_mask`), `C8`,
  `mix_seed`, and `mix_both`, each emitted most-significant byte first;
- the **packet-144 tail**: `A`, then `C8`, `mix_seed`, `mix_both_second`, `B`,
  with `A` repeated before one of those words when the matching bits of `A` are
  clear (`0xc` for `C8`, `0x50` for `mix_seed`, `0xa0` for `mix_both_second`,
  `0x900` for `B`). 0.749's `A` (`0x6cb6c89c`) has all four masks set, so it
  sends five words; 0.747's `A` (`0x85cb1f5e`) has `0xa0` clear, so it repeats
  `A` before `mix_both_second` and sends six.

Two words have been stable across recent builds: `BUILD_SEED` (`C0`,
`0x752fab0b`) and `CHECKSUM_CONSTANT` (`C4`, `0x557bb5d7`). Re-derive them
anyway — they are cheap to check and everything else depends on them.

`VERSION` (the protocol version word, `36`) only moves when the wire protocol
changes, not on every release. `ClientRobloxVersion` in the join description
(the `0x90` body) is the app version string and should be updated to the
currently published one.

## Procedure

### 1. Get the build and record its identity

Take the matching `RobloxPlayer` binary and note the `version-<hash>` directory
name; it belongs in the reference fixture (`client_build.version` /
`client_build.upload`) so the next person knows which build the values match.

### 2. Locate the stored key

Scan the binary's printable strings for 40-character `[a-z0-9]` runs and ROT13
each one. The identifier's first half is the ROT13-decoded key, so exactly one
candidate decodes to the identifier shape (hex-looking for current builds). The
key never appears in the clear; only its ROT13 form does.

Confirm with the identifier builder (step 5): its first 40 chars must equal
`rot13(key)`.

### 3. Locate the packet-144 tail words

Anchor on the join-description JSON field names (`__joinTicket`,
`ClientRobloxVersion`, `CharacterAppearanceId`) to reach the `0x90` writer. The
last five 32-bit stores before the stream is flushed are, in order, `A`, `C8`,
`mix_seed`, `mix_both_second`, `B` — with the conditional repeat of `A` described
above. Their order in the decompiled listing is the wire order, so no guessing is
needed: write them down as they appear.

Cross-check: the tail must reproduce the captured `0x90` trailer. 0.749's tail is
`9cc8b66c 5a07d269 ab3981ac 76d01ef1 8962465b` (little-endian `A`, `C8`,
`mix_seed`, `mix_both_second`, `B`), which is what a native capture of that build
contains.

### 4. Locate `C0`, `C4`, `K`, and the mix function

The ticket checksum for packet `0x8A` starts with

```
flags = C0 * (C4 + K) & 0xffff
```

and then runs a fixed chain of conditional `ror`/add/xor steps that pick `C0` or
`C4` according to the bits of `flags`. The decompiled checksum function names two
module-wide constants and one multiplier; `K` is the one that appears in no other
computation, which is how it is told apart from `C0` and `C4`. If the assignment
of the three is not obvious from the code, try the permutations — step 5 rules
out wrong ones.

`mix_seed`, `mix_both` and `mix_both_second` are outputs of the client's
bit-mixing routine, not stores you can read directly. Call that routine (step 5)
on `C0*K`, `C0*C4*K` and `C0*C4*K2`; the results must equal the words recorded in
step 3. If they do not, `C0`/`C4`/`K` were misread.

### 5. Run the client's functions

Either use Binary Ninja's emulator or map the image with Unicorn and call the
function directly. An ARM64 skeleton (Apple/Mach-O, System V register
convention):

```python
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_PC, UC_ARM64_REG_LR

uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
uc.mem_map(BASE, SIZE)          # map the __TEXT/__DATA regions
uc.mem_write(BASE, image)       # raw image at its preferred base
uc.reg_write(UC_ARM64_REG_X0, arg)   # the function's argument
uc.reg_write(UC_ARM64_REG_LR, RETURN_ADDRESS)
uc.emu_start(FUNCTION_ADDRESS, RETURN_ADDRESS)
print(hex(uc.reg_read(UC_ARM64_REG_X0)))
```

Run the checksum for a spread of inputs (`0`, `1`, `0x12345678`, `0x7fffffff`,
`0x80000000`, `0xffffffff`, …) and the identifier builder with no arguments.
Keep 64 checksum vectors: the commit that introduced these values was accepted
only because the port matched the client for 64 of 64 inputs.

### 6. Prove it offline before touching a live place

Three checks, all doable without a session:

1. `build_identifier()` equals the client's own output for the new build.
2. the packet-144 tail equals the five (or six) words read in step 3;
3. `verification_with_nonce` derives
   `((A << 16) | (mix_seed & 0xffff)) ^ mix_both_second` — for 0.749 this is
   `0x3982e9dd` — and the `0x8A` checksum matches the client's function.

### 7. Prove it live

Start a headless session against a public place and watch the close code:

- stale keys: `application_close.reason_code = 280` within a few hundred ms;
- wrong checksum: `257`;
- wrong ticket key: `258`;
- correct: the session survives the `0x9B` challenge and spawns the player.

## Where these values live in this tree

Today they are spread over four places in `rust-client/src/login.rs` (and one
asset), which is why a build update means editing all of them:

| Value | Location |
|---|---|
| `C0` (`BUILD_SEED`) | `const BUILD_SEED` |
| identifier | `fn build_identifier` — currently a hardcoded 74-byte string from the previous build's capture |
| `C4`, `K`-derived flags | `pub fn ticket_checksum` (constant `C`, flag multiplier) |
| packet-146 constant | `fn verification_with_nonce` |
| packet-144 tail | `rust-client/src/assets/join_144_trailer.bin` |
| app version | `fn client_roblox_version` |

Upstream groups all of them into one `BuildKeys` block so a release touches a
single struct. Until this tree is migrated, update the six rows above together —
updating only some of them produces `258` instead of `280` and looks like a
different bug.

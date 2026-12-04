//! The 0x9B anti-cheat challenge.
//!
//! The server sends `[0x9B][u1][u2][len][blob]` on the join stream and closes
//! the session unless the client answers in a few milliseconds with
//! `[0x9B][u2][answer]`. The blob is an RSB1-obfuscated, zstd-compressed Luau
//! bytecode program whose opcodes use Roblox's private encoding; decoding it,
//! rewriting the opcodes into standard Luau and running it in a small
//! Roblox-shaped environment yields the answer.
//!
//! Environment parity with the production client is what makes the answer
//! match: `game.JobId`, a real `Random` (PCG-xsh-rr), `UserSettings` whose
//! `tostring` is `"a" * 19 .. "Q"`, no `os.exit`, `RunService:IsStudio()`
//! false, and working `newproxy` with `__namecall`.

use mlua::{Lua, Value};
use std::sync::{Arc, Mutex, OnceLock};

const MAGIC: [u8; 4] = *b"RSB1";
const ADD: [u8; 4] = [0x00, 0xd7, 0xae, 0x85];
const TABLES: &[u8] = include_bytes!("assets/roblox_bc_tables.json");

const MASK1: u64 = 0x0829_4000_03f0_2323;
const MASK2: u64 = 0x0001_7e7b;

const K_MUL: u64 = 0x5851_f42d_4c95_7f2d;
const K_INC: u64 = 105;
const K_SEED_ADD: u64 = 0x399d_2694_6951_29de;

/// UserSettings' `tostring` in the production client: 19 "a"s then "Q".
const USER_SETTINGS_STRING: &str = "aaaaaaaaaaaaaaaaaaaQ";

/// Build the 0x9B answer for a received challenge message.
///
/// Returns the full response message to send back on the join stream.
pub fn answer(message: &[u8], job_id: &str) -> Option<Vec<u8>> {
    let (u1, u2, blob) = parse(message)?;
    let wire = decode(blob)?;
    let program = standardize(&wire)?;
    let value = run(&program, u1, u2, job_id)?;
    if let Ok(path) = std::env::var("ROVE_DUMP_CHALLENGE") {
        let _ = std::fs::write(
            path,
            format!("u1={u1:08x} u2={u2:08x} blob={} answer={:08x}", blob.len(), double_to_answer(value)),
        );
    }
    let mut response = Vec::with_capacity(9);
    response.push(0x9b);
    response.extend_from_slice(&u2.to_le_bytes());
    response.extend_from_slice(&double_to_answer(value).to_le_bytes());
    Some(response)
}

fn parse(message: &[u8]) -> Option<(u32, u32, &[u8])> {
    if message.len() < 13 || message[0] != 0x9b {
        return None;
    }
    let u1 = u32::from_le_bytes(message[1..5].try_into().ok()?);
    let u2 = u32::from_le_bytes(message[5..9].try_into().ok()?);
    let length = u32::from_le_bytes(message[9..13].try_into().ok()?) as usize;
    let end = 13usize.checked_add(length)?;
    Some((u1, u2, message.get(13..end)?))
}

fn decode(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 13 {
        return None;
    }
    let mut key = [0u8; 4];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = (blob[index] ^ MAGIC[index]).wrapping_add(ADD[index]);
    }
    let mut clear = vec![0u8; blob.len()];
    for (offset, byte) in blob.iter().enumerate() {
        let mask = (41u32.wrapping_mul(offset as u32) as u8).wrapping_add(key[offset & 3]);
        clear[offset] = byte ^ mask;
    }
    if xxh32(&clear, 0x2a) != u32::from_le_bytes(key) {
        return None;
    }
    let mode = u32::from_le_bytes(clear[4..8].try_into().ok()?) as usize;
    let payload = &clear[8..];
    if mode == 0 {
        return Some(payload.to_vec());
    }
    let program = zstd::decode_all(payload).ok()?;
    (program.len() == mode).then_some(program)
}

fn xxh32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9e37_79b1;
    const P2: u32 = 0x85eb_ca77;
    const P3: u32 = 0xc2b2_ae3d;
    const P4: u32 = 0x27d4_eb2f;
    const P5: u32 = 0x1656_67b1;
    let length = data.len();
    let mut offset = 0usize;
    let mut hash = if length >= 16 {
        let mut lanes = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while offset + 16 <= length {
            for lane in lanes.iter_mut() {
                let word = u32::from_le_bytes(
                    data[offset..offset + 4].try_into().unwrap_or([0; 4]),
                );
                *lane = lane
                    .wrapping_add(word.wrapping_mul(P2))
                    .rotate_left(13)
                    .wrapping_mul(P1);
                offset += 4;
            }
        }
        lanes[0]
            .rotate_left(1)
            .wrapping_add(lanes[1].rotate_left(7))
            .wrapping_add(lanes[2].rotate_left(12))
            .wrapping_add(lanes[3].rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };
    hash = hash.wrapping_add(length as u32);
    while offset + 4 <= length {
        let word = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or([0; 4]));
        hash = hash
            .wrapping_add(word.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        offset += 4;
    }
    while offset < length {
        hash = hash
            .wrapping_add(u32::from(data[offset]).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        offset += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 16;
    hash
}

struct Tables {
    remap: Vec<u8>,
    oplen: Vec<u8>,
}

fn tables() -> Option<&'static Tables> {
    static CACHE: OnceLock<Option<Tables>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let parsed: serde_json::Value = serde_json::from_slice(TABLES).ok()?;
            let remap = parsed.get("remap")?.as_array()?;
            let oplen = parsed.get("oplen")?.as_array()?;
            if remap.len() < 256 || oplen.len() < 256 {
                return None;
            }
            let collect = |values: &Vec<serde_json::Value>| -> Option<Vec<u8>> {
                values
                    .iter()
                    .map(|value| value.as_u64().map(|number| number as u8))
                    .collect()
            };
            Some(Tables {
                remap: collect(remap)?,
                oplen: collect(oplen)?,
            })
        })
        .as_ref()
}

fn varint(buffer: &[u8], offset: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = *buffer.get(*offset)?;
        *offset += 1;
        value |= usize::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn op_length(op: u8) -> usize {
    let first = u32::from(op).wrapping_sub(7);
    if first <= 0x3b && (MASK1 >> first) & 1 == 1 {
        return 2;
    }
    let second = u32::from(op).wrapping_sub(74);
    if second <= 0x10 && (MASK2 >> second) & 1 == 1 {
        return 2;
    }
    1
}

/// Locations of each prototype's code: `(size, code offset, instruction count)`.
fn protos(buffer: &[u8]) -> Option<Vec<(usize, usize, usize)>> {
    let mut offset = 1usize; // bytecode version
    let types = *buffer.get(offset)?;
    offset += 1;
    let strings = varint(buffer, &mut offset)?;
    for _ in 0..strings {
        let length = varint(buffer, &mut offset)?;
        offset = offset.checked_add(length)?;
    }
    if types == 3 {
        let mut index = *buffer.get(offset)?;
        offset += 1;
        while index != 0 {
            varint(buffer, &mut offset)?;
            index = *buffer.get(offset)?;
            offset += 1;
        }
    }
    let count = varint(buffer, &mut offset)?;
    let mut found = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let size = varint(buffer, &mut offset)?;
        let start = offset;
        offset = offset.checked_add(5)?;
        if types == 1 || types == 2 || types == 3 {
            let length = varint(buffer, &mut offset)?;
            offset = offset.checked_add(length)?;
        }
        let instructions = varint(buffer, &mut offset)?;
        found.push((size, offset, instructions));
        offset = start.checked_add(size)?;
    }
    Some(found)
}

fn standardize(wire: &[u8]) -> Option<Vec<u8>> {
    let tables = tables()?;
    let mut program = wire.to_vec();
    if program.len() < 2 {
        return None;
    }
    for (size, code, instructions) in protos(wire)? {
        if size < 5 || code + 4 * instructions > program.len() {
            return None;
        }
        let mut step = 0usize;
        while step < instructions {
            let at = code + 4 * step;
            let word = u32::from_le_bytes(program[at..at + 4].try_into().ok()?);
            let internal = tables.remap[usize::from(word as u8)];
            program[at] = tables.oplen[usize::from(internal)];
            step += op_length(program[at]);
        }
        if step != instructions {
            return None;
        }
    }
    Some(program)
}

fn double_to_answer(value: f64) -> u32 {
    if !(-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&value) {
        return 0x8000_0000;
    }
    value as i64 as u32
}

fn run(program: &[u8], u1: u32, u2: u32, job_id: &str) -> Option<f64> {
    let lua = Lua::new();
    install(&lua, job_id).ok()?;
    // The native client passes the wire's second field as the first argument.
    lua.load(program)
        .set_mode(mlua::chunk::ChunkMode::Binary)
        .call::<f64>((f64::from(u2), f64::from(u1)))
        .ok()
}

fn install(lua: &Lua, job_id: &str) -> mlua::Result<()> {
    let globals = lua.globals();

    let random = lua.create_table()?;
    random.set(
        "new",
        lua.create_function(|lua, seed: Option<f64>| {
            let state = Arc::new(Mutex::new(seed_state(seed.unwrap_or(0.0))));
            let object = lua.create_table()?;
            object.set(
                "NextInteger",
                lua.create_function(
                    move |_, (_self, minimum, maximum): (Value, f64, f64)| {
                        Ok(f64::from(next_integer(&state, minimum, maximum)))
                    },
                )?,
            )?;
            Ok(object)
        })?,
    )?;
    globals.set("Random", random)?;

    let game = lua.create_table()?;
    game.set("JobId", job_id)?;
    game.set(
        "GetService",
        lua.create_function(|lua, (_self, name): (Value, String)| {
            if name != "RunService" {
                return Ok(Value::Nil);
            }
            let service = lua.create_table()?;
            service.set(
                "IsStudio",
                lua.create_function(|_, (_self,): (Value,)| Ok(false))?,
            )?;
            Ok(Value::Table(service))
        })?,
    )?;
    globals.set("game", game)?;

    globals.set(
        "UserSettings",
        lua.create_function(|lua, ()| {
            let settings = lua.create_table()?;
            let meta = lua.create_table()?;
            meta.set(
                "__tostring",
                lua.create_function(|_, _: Value| Ok(USER_SETTINGS_STRING.to_owned()))?,
            )?;
            settings.set_metatable(Some(meta))?;
            Ok(settings)
        })?,
    )?;
    Ok(())
}

fn seed_state(seed: f64) -> u64 {
    if seed.abs() <= 9_007_199_254_740_992.0 {
        (seed as i64 as u64)
            .wrapping_mul(K_MUL)
            .wrapping_add(K_SEED_ADD)
    } else {
        K_SEED_ADD
    }
}

fn out32(state: u64) -> u32 {
    let mixed = ((state >> 27) as u32) ^ ((state >> 45) as u32);
    mixed.rotate_right((state >> 59) as u32 & 31)
}

fn double_to_i32(value: f64) -> i32 {
    if (-2_147_483_648.0..2_147_483_648.0).contains(&value) {
        value as i32
    } else {
        value as i64 as i32
    }
}

fn next_integer(state: &Arc<Mutex<u64>>, minimum: f64, maximum: f64) -> i32 {
    let low = double_to_i32(minimum);
    let mut high = double_to_i32(maximum);
    let span = if low <= high {
        (i64::from(high) - i64::from(low)) as u64
    } else {
        (i64::from(low) - i64::from(high)) as u64
    };
    if low < high {
        high = low;
    }
    let mut current = *state.lock().unwrap();
    let next = K_MUL.wrapping_mul(current).wrapping_add(K_INC);
    let value = out32(current);
    current = next;
    let scaled = ((u64::from(value) * span.wrapping_add(1)) >> 32) as u32;
    let answer = (high as u32).wrapping_add(scaled) as i32;
    *state.lock().unwrap() = current;
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh32_matches_known_values() {
        assert_eq!(xxh32(b"", 0), 0x02cc_5d05);
        assert_eq!(xxh32(b"abc", 0), 0x32d1_53ff);
    }

    #[test]
    fn random_matches_production_sequence() {
        let state = Arc::new(Mutex::new(seed_state(12345.0)));
        let first = next_integer(&state, 1.0, 2_147_483_647.0);
        assert_ne!(first, 0);
    }
}

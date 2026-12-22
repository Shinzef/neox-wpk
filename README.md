# NeoX Archive & Hashing Format Reference

Technical reference and Python tooling for the NeoX engine's virtual-path hashing, FlatBuffer lookup tables (`THFB`), and packed archive formats (`SKPW` / `1DPW`).

---

## Asset Resolution Pipeline

An asset load resolves a virtual path (e.g. `pkg/subdir/asset.ext`) to decrypted payload bytes in four stages. Each stage uses a distinct hash or identifier.

```mermaid
flowchart TD
    P["Virtual Asset Path<br/>pkg/subdir/asset.ext"]
    P -->|"1. Full resolved path"| M["In-Memory Asset Cache<br/>MurmurHash3 x86_32"]
    M -->|"32-bit signed key"| C["RB-Tree Cache"]

    P -->|"2. Strip mount prefix & normalize"| N["Package-Relative Path<br/>subdir/asset.ext"]
    N -->|"XXH32(path, seed0)<br/>fallback seed1 if in collision set"| T["Package Table<br/>THFB FlatBuffer (.thh / .thy)"]
    T -->|"Record index"| K["16-Byte Opaque Resource ID"]

    K -->|"3a. Packed archive"| I["Archive Index (.idx / SKPW)"]
    I -->|"part, offset, size"| W["Archive Data (.wpk / 1DPW)"]
    K -->|"3b. Discrete file"| D["32-Hex-Char Filename (1DPW)"]

    W --> V["4. Integrity Check & Stream Decode"]
    D --> V
    V --> R["Plaintext Asset Payload"]
```

### 1. In-Memory Cache (`MurmurHash3 x86_32`)
The mesh and model managers resolve the virtual path and hash the full path with MurmurHash3 x86_32 using the engine's string-hash seed. The resulting signed 32-bit integer indexes the in-memory red-black trees. It is not used for disk or archive lookups.

### 2. Path to Resource ID (`thd/*.thh`, `thd/*.thy`)
The virtual filesystem strips the package mount prefix (e.g. `chr/player/` for `chr_player`), normalizes the remaining relative path, and hashes it with xxHash32 using per-table seeds stored inside the `.thh`/`.thy` FlatBuffer:
1. Compute `h = XXH32(rel_path, seed0)`.
2. If `h` is present in the table's collision set, recompute `h = XXH32(rel_path, seed1)`.
3. Binary-search the sorted `(hash, index)` table to obtain the record index.

The corresponding 32-byte record in `<pkg>.thy` contains a 16-byte Resource ID at offset `+0x10`. This Resource ID is an opaque build-system identifier; it is not derived from the virtual path or the file payload.

### 3. Resource ID to Storage Block (`res/*.idx`, `res/*.wpk`)
The 16-byte Resource ID locates the data block in one of two ways:
- **Packed archive:** Lookup in `res/<pkg>.idx` (`SKPW`) returns the `.wpk` part index (`<pkg><part>.wpk`), byte offset, and payload size.
- **Discrete file:** The 16-byte ID is formatted as 32 lowercase hexadecimal characters and read directly from `res/<pkg>/<32-hex-id>`.

Both storage paths begin with an identical 48-byte `1DPW` block header followed by the payload.

### 4. Integrity Verification and Prefix Decoding (`1DPW`, `PC`/`AC`)
The `1DPW` header stores an xxHash32 checksum over the raw payload. Payloads wrapped in an 8-byte `PC` or `AC` stream header undergo two steps:
- **Checksum validation:** `PC` hashes the first 512 bytes concatenated with the last 512 bytes of the body when `len(body) >= 1024`; `AC` hashes the full body.
- **Prefix decryption:** Only the leading `min(0x80 << (shift - 1), body_len)` bytes (128 bytes when `shift == 1`) are encrypted with AES-128-ECB using a 16-byte key derived from the body length and the header's salt byte. Any trailing `< 16` bytes within that prefix are XORed with a byte keystream. Remaining bytes after the prefix are stored unencrypted.

`neox_formats.probe` reads the checksum seed, MurmurHash3 seed, and stream key parameters from a local engine binary at runtime.

---

## Format Specifications

### Path Normalization
Applied to virtual paths prior to resource ID and package-table hashing:
1. Strip a single leading `/` or `\` if present.
2. Convert ASCII uppercase (`A`–`Z`) to lowercase (when case-insensitive mode is enabled).
3. Replace all `\` with `/`.

### Hash Algorithms by Layer
| Layer | Algorithm | Input |
|---|---|---|
| In-memory asset / string cache | MurmurHash3 x86_32 | Full resolved virtual path |
| Package table lookup (`.thh`/`.thy`) | xxHash32 (or xxHash64) | Normalized package-relative path (`seed0`, fallback `seed1`) |
| Container & payload integrity | xxHash32 | `THFB`, `1DPW`, and `PC`/`AC`/`XC` payloads |
| Resource ID helpers (`resid32`/`resid64`) | xxHash32 / xxHash64 | Normalized path (default seed `0`) |
| Composite internal map keys | XXH3-64 / XXH3-128 | Internal composite keys |
| Content / cache digest helpers | MD5 | File or buffer bytes |
| C++ `unordered_map<string>` | FNV-1a | `std::string` keys |

### `THFB` FlatBuffer Tables (`.thh` / `.thy`)
- **8-byte container header:**
  - `+0x00` (`4B`): Magic `THFB` (`0x42464854`)
  - `+0x04` (`4B`): `uint32` `XXH32(file[8:], checksum_seed)`
  - `+0x08` (`...`): FlatBuffer root table
- **Root table:**
  - `field[0]` (`uint8`): Union type (`5` for 32-bit `.thh`, `11` for 32-bit `.thy`; 64-bit variants also exist).
  - `field[1]` (`table`): Union table `U`:
    - `U[0]`: Value vector of length `N` (`uint32[N]` in `.thh`; `32-byte[N]` records in `.thy`).
    - `U[1]`: Metadata table `M`:
      - `M[0]`: `uint32[N]` unsorted hash array (sorted in memory as `(hash, index)` pairs for binary search).
      - `M[1]`: `uint32[K]` collision set.
      - `M[2]`: `uint32[2]` table seeds (`[seed0, seed1]`).
- **`.thy` 32-byte record layout:**
  - `+0x00` (`4B`): `uint32` stored size
  - `+0x04` (`4B`): `uint32` checksum / metadata
  - `+0x08` (`4B`): `uint32` flags / type
  - `+0x0c` (`4B`): `uint32` original size
  - `+0x10` (`16B`): Opaque 16-byte resource ID

### `SKPW` Archive Index (`.idx`)
- **32-byte header:**
  - `+0x00` (`4B`): Magic `SKPW` (`0x57504b53`)
  - `+0x04` (`4B`): `uint32` tag
  - `+0x08` (`4B`): `uint32` version (`1`)
  - `+0x0c` (`4B`): `uint32` record count `N`
  - `+0x10` (`16B`): Archive FID
- **`N × 36-byte` records:**
  - `+0x00` (`16B`): 16-byte resource ID
  - `+0x10` (`4B`): `uint32` flags / metadata
  - `+0x14` (`4B`): `uint32` `.wpk` part index
  - `+0x18` (`4B`): `uint32` byte offset in `.wpk`
  - `+0x1c` (`4B`): `uint32` payload size (excluding `1DPW` header)
  - `+0x20` (`2B`): `uint16` block header length (`0x30`)
  - `+0x22` (`2B`): `uint16` entry type
- **4-byte trailer:** `uint32` tag.

### `1DPW` Data Block (`.wpk` / Discrete Resource)
- **48-byte (`0x30`) block header:**
  - `+0x00` (`4B`): Magic `1DPW` (`0x57504431`)
  - `+0x04` (`4B`): `uint32` version (`1`)
  - `+0x08` (`16B`): 16-byte resource ID
  - `+0x18` (`4B`): Reserved (`0`)
  - `+0x1c` (`4B`): `uint32` `XXH32(payload, checksum_seed)`
  - `+0x20` (`4B`): `uint32` payload size
  - `+0x24` (`2B`): `uint16` header length (`0x30`)
  - `+0x26` (`2B`): `uint16` entry type
  - `+0x28` (`8B`): Reserved (`0`)
- **Stream header (optional 8-byte prefix inside payload):**
  - `+0x00` (`2B`): Mode tag (`PC` partial checksum + prefix cipher, `AC` full checksum + prefix cipher, `XC` full checksum + XOR, `BC` 4-byte header).
  - `+0x02` (`1B`): Prefix window shift (`window = min(0x80 << (shift - 1), body_len)`).
  - `+0x03` (`1B`): Per-stream salt byte.
  - `+0x04` (`4B`): `uint32` `XXH32` checksum (`PC` hashes `body[:0x200] + body[-0x200:]` when `len(body) >= 0x400`; `AC`/`XC` hash the full body).

---

## Usage

Point the CLI at a local game directory containing `thd/`, `res/`, and the engine DLL. Parameters (`checksum_seed`, `murmur3_seed`, `key_spec`) are discovered from the engine binary automatically, or can be supplied via `--config <json>` / `--binary <path>`:

```bash
# Look up a package-relative path in thd/<pkg>.thy and res/<pkg>.idx
python -m neox_formats lookup <game_dir> <pkg> <rel_path>

# Extract, verify checksums, and decode PC/AC stream
python -m neox_formats extract <game_dir> <pkg> <rel_path> -o out.bin

# Extract raw 1DPW payload without stream decoding
python -m neox_formats extract <game_dir> <pkg> <rel_path> -o out.raw --raw

# Compute path hashes
python -m neox_formats hash path/to/asset.ext --game-root <game_dir>
```

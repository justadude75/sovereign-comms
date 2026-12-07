# Tier-0 Edge SDK Guide (`mesh-edge`)

`mesh-edge` provides a minimal, zero-bloat cryptographic wire emitter for microcontrollers, LoRaWAN sensors, industrial gateways, and cross-language applications via **Rust**, **C99/C11 FFI**, and **Python `ctypes`**.

---

## 1. Wire Profiles

| Profile | Wire Size | Cryptography | Target Link |
| --- | --- | --- | --- |
| **Track 2 (`PastaEdgePacket`)** | **48 B fixed** | 4-round pure-symmetric PASTA-3 (`F_65537`, 512-bit state) + 16 B BLAKE3 MAC | Single worst-case **LoRaWAN SF12 (`51 B` MTU)** packet |
| **Track 1 (`SourcePacket`)** | **`<= 124 B`** | NIST SP 800-232 `Ascon-AEAD128` + Ed25519 signature + Poseidon2 keytag | Single **LoRaWAN SF7 (`222 B`)** packet, or `<= 51 B` **RFC 9011 SCHC** tiles |

---

## 2. Building the Native Library (`cdylib` + `staticlib`)

```bash
cargo build --release -p mesh-edge
```

Outputs under `target/release/`:
- **Windows:** `mesh_edge.dll`, `mesh_edge.dll.lib`, `mesh_edge.lib`
- **Linux:** `libmesh_edge.so`, `libmesh_edge.a`
- **macOS:** `libmesh_edge.dylib`, `libmesh_edge.a`
- **Header:** [`crates/mesh-edge/include/sovereign_mesh_edge.h`](../crates/mesh-edge/include/sovereign_mesh_edge.h)

---

## 3. C99 / C11 Integration (`CMake` / `pkg-config`)

```c
#include "sovereign_mesh_edge.h"

uint8_t wire48[48];
int rc = smesh_emit_pasta_48b(
    deployment_tag, epoch, source_id, counter, reading,
    key_l_16, key_r_16, auth_key_32, nonce_16, wire48
);
```

See [`bindings/c/example_edge_sensor.c`](../bindings/c/example_edge_sensor.c) and [`bindings/c/CMakeLists.txt`](../bindings/c/CMakeLists.txt) for a complete buildable C11 example.

---

## 4. Python `ctypes` Usage (Zero External Dependencies)

```bash
pip install ./bindings/python
```

```python
from sovereign_mesh import EdgeLib

edge = EdgeLib("./target/release/mesh_edge.dll")  # or libmesh_edge.so / .dylib
pkt48 = edge.emit_pasta_48b(
    deployment_tag=1, epoch=1, source_id=42, counter=1, reading=150,
    key_l=[3]*16, key_r=[5]*16, auth_key=bytes([0x11]*32), nonce=bytes([0x99]*16),
)
assert len(pkt48) == 48
```

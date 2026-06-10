# GoodNet consumer demo

Minimal end-to-end demo that exercises the full operator-facing pipeline:
Noise XX handshake → app-layer gatekeeper → capability TLV exchange →
business-logic message routing. Uses `gn::sdk::Core` (C++23, header
`sdk/cpp/core.hpp`, CMake target `GoodNet::sdk_dx`).

## Quick start (Nix)

```sh
nix develop
cmake -B build -G Ninja && cmake --build build
./build/gn_demo server &
./build/gn_demo client tcp://127.0.0.1:9000 "hello"
```

## What it demonstrates

### Connection lifecycle (two layers)

```
[Link]     TCP connect
[Kernel]   Noise XX handshake
           ↓ GN_CONN_EVENT_TRUST_UPGRADED
[App L1]   Gatekeeper — inspect remote_pk (device key), disconnect if banned
           ↓ present_capability_blob  (msg_id 0x13, kernel-reserved)
[App L2]   Capability TLV exchange — negotiate roles (USER / PREMIUM)
           ↓ GN_MSG_HELLO (0xCAFE)
[App L3]   Business logic — check role flag before processing message
```

#### Layer 1 — Gatekeeper

```cpp
gn::sdk::Subscription::on_conn_state(core.host_api(),
    [](const gn_conn_event_t& ev) {
        if (ev.kind == GN_CONN_EVENT_TRUST_UPGRADED) {
            // ev.remote_pk = device public key, kernel-verified via Noise XX.
            // ACL check here; kick on failure:
            if (is_banned(ev.remote_pk))
                gn_core_disconnect(core.raw(), ev.conn);
        }
    });
```

> **Note:** `ev.remote_pk` is the session device key, not the long-term
> `user_pk`. A `gn_core_get_pinned_user_pk(core, conn, out)` API is
> tracked as a future kernel issue for ACL systems keyed on user identity.

#### Layer 2 — Capability TLV

```cpp
// Send role bitmask immediately after Noise XX:
const auto blob = encode_role(ROLE_USER | ROLE_PREMIUM);
core.present_capability_blob(conn, std::span{blob});

// Receive peer's capabilities:
gn::sdk::Subscription::on_capability_blob(core.host_api(),
    [](const gn::sdk::Subscription::CapabilityBlob& b) {
        const uint8_t role = decode_role(b.bytes);
        conn_roles[b.from_conn] = role;
    });
```

TLV format: `[type:u16 BE][length:u16 BE][value…]` per
`docs/contracts/capability-tlv.en.md`. Unknown types are skipped —
extend the bitmask without breaking older nodes.

#### Layer 2b — Hot-reload ACL

```cpp
gn::sdk::Subscription::on_config_reload(core.host_api(), [&] {
    // Reload acl.json here.
    // Then walk live connections and kick newly-banned peers:
    core.for_each_connection(
        [&](gn_conn_id_t conn, gn_trust_class_t,
            std::span<const uint8_t> pk, std::string_view) {
            if (is_banned(pk))
                gn_core_disconnect(core.raw(), conn);
            return true;
        });
});
```

`on_config_reload` fires on SIGHUP or `gn_core_reload_config_json`.
No restart required.

#### Layer 3 — Business logic

```cpp
core.subscribe(GN_INVALID_ID, kMsgHello,
    [&](gn_conn_id_t conn, std::span<const uint8_t> payload) {
        if (!(conn_roles[conn] & ROLE_USER)) return;  // no role → drop
        process(payload);
    });
```

By the time a message reaches this handler, the kernel has verified the
transport (Noise XX done) and the gatekeeper has already run. Business
logic only checks application-level policy.

### gn_core_dial vs connect_to

| | `gn_core_dial` / `Core::dial()` | `connect_to()` |
|-|-|--|
| Path | kernel link registry → `notify_connect` → security handshake | compositor extension (bypasses `notify_connect`) |
| Noise XX | **fires** | does not fire |
| Use for | production TCP/QUIC connections | WebRTC ICE, in-process testing |

Always use `dial()` / `listen()` for real transports. `connect_to()` is
for the compositor extension API.

### gn_gnet_register_protocol timing

`gn_gnet_register_protocol` must be called before the first
`notify_connect`. The `Core::Options::pre_start_fn` hook fires between
`gn_core_init` and `gn_core_start`:

```cpp
gn::sdk::Core core{gn::sdk::Core::Options{
    .plugins = {{NOISE_PATH, {}}, {TCP_PATH, {}}},
    .pre_start_fn = [](gn_core_t* c) {
        gn_gnet_register_protocol(c);
    },
}};
```

## SDK layers reference

| Header | CMake target | For whom |
|--------|-------------|---------|
| `sdk/core.h` | `GoodNet::sdk` | Everyone — C ABI |
| `sdk/cpp/core.hpp` | `GoodNet::sdk_dx` | **Apps** — `gn::sdk::Core` |
| `sdk/cpp/subscription.hpp` | `GoodNet::sdk_dx` | **Apps** — event subscriptions |
| `sdk/cpp/capability_tlv.hpp` | `GoodNet::sdk_dx` | **Apps** — TLV encode/decode |
| `sdk/cpp/handler.hpp`, `link.hpp`… | `GoodNet::sdk_dx` | Plugins — base classes |
| `bridges/cpp/core.hpp` | `GoodNet::cpp` | Apps — alternative wrapper `gn::cpp::Core` |

`goodnet_app()` links `GoodNet::sdk_dx` automatically.

## Known kernel gaps (tracked as issues)

- **No `user_pk` at trust upgrade** — `ev.remote_pk` is the session device
  key. A `gn_core_get_pinned_user_pk()` API for long-term identity ACL is
  pending.
- **`GN_PROPAGATION_REJECT` is plugin-only** — operator gatekeeper kicks via
  `gn_core_disconnect`, not via propagation return values.

## Flake inputs

```nix
inputs = {
    goodnet.url       = "github:GoodNet-io/goodnet/dev";
    nixpkgs.follows   = "goodnet/nixpkgs";
    protocol-gnet.url = "github:GoodNet-io/protocol-gnet";
    link-tcp.url      = "github:GoodNet-io/link-tcp";
    security-noise.url= "github:GoodNet-io/security-noise";
};
```

No local paths required — fully autonomous consumer project.

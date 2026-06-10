/// @file   main.cpp
/// @brief  GoodNet consumer demo — full lifecycle via gn::sdk::Core.
///
/// Shows the two-layer security pipeline an operator app implements:
///
///   1. Kernel layer  — Noise XX handshake, TRUST_UPGRADED event
///   2. App layer     — gatekeeper ACL check on remote_pk, then
///                      capability TLV exchange, then message routing
///
/// Usage:
///   gn_demo server [port=9000]
///   gn_demo client <tcp://host:port> [message]

#include <sdk/cpp/core.hpp>
#include <sdk/cpp/subscription.hpp>
#include <sdk/cpp/capability_tlv.hpp>
#include <sdk/gnet.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef GOODNET_NOISE_PLUGIN_PATH
#error "GOODNET_NOISE_PLUGIN_PATH must be defined at build time"
#endif
#ifndef GOODNET_TCP_PLUGIN_PATH
#error "GOODNET_TCP_PLUGIN_PATH must be defined at build time"
#endif

using namespace std::chrono_literals;

// ── Message IDs ──────────────────────────────────────────────────────────────

static constexpr std::uint32_t kMsgHello = 0xCAFE;

// ── Capability TLV types ─────────────────────────────────────────────────────
// App-defined TLV records sent via present_capability_blob after Noise XX.
// Unknown types are skipped by the receiver (capability-tlv.en.md §2).

enum CapType : std::uint16_t {
    CAP_ROLE = 0x0001,  // 1-byte role bitmask
};
enum RoleBit : std::uint8_t {
    ROLE_USER    = 0x01,
    ROLE_PREMIUM = 0x02,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

static gn::sdk::Core make_core() {
    gn::sdk::Core core{gn::sdk::Core::Options{
        .plugins = {
            {GOODNET_NOISE_PLUGIN_PATH, {}},
            {GOODNET_TCP_PLUGIN_PATH,   {}},
        },
    }};
    // Register after gn_core_start (same as examples/two_node).
    if (const auto rc = gn_gnet_register_protocol(core.raw()); rc != GN_OK)
        throw gn::sdk::Error(rc, "gn_gnet_register_protocol");
    return core;
}

// Encode a single CAP_ROLE record.
static std::vector<std::uint8_t> encode_role(std::uint8_t role) {
    const gn::sdk::TlvRecord rec{CAP_ROLE, std::vector<std::uint8_t>{role}};
    const auto result = gn::sdk::encode_tlv(
        std::span<const gn::sdk::TlvRecord>{&rec, 1});
    return result ? *result : std::vector<std::uint8_t>{};
}

// Decode the first CAP_ROLE from a blob; returns 0 if absent.
static std::uint8_t decode_role(std::span<const std::uint8_t> blob) {
    const auto records = gn::sdk::parse_tlv(blob);
    if (!records) return 0;
    for (const auto& r : *records)
        if (r.type == CAP_ROLE && !r.value.empty())
            return r.value[0];
    return 0;
}

// ── Server ────────────────────────────────────────────────────────────────────

static int run_server(const char* port_str) {
    auto core = make_core();

    // Per-connection app state: role bits received via capability TLV.
    std::mutex state_mu;
    std::unordered_map<gn_conn_id_t, std::uint8_t> conn_roles;

    // ── Layer 1: kernel gatekeeper ──────────────────────────────────────────
    // TRUST_UPGRADED fires after Noise XX succeeds. remote_pk = device_pk of
    // the peer (session key, verified by the kernel). Check your ACL here;
    // call gn_core_disconnect to kick before any app message is delivered.
    auto conn_sub = gn::sdk::Subscription::on_conn_state(core.host_api(),
        [&](const gn_conn_event_t& ev) {
            std::printf("[server] event kind=%d trust=%d conn=%llu pk=%02x%02x\n",
                        (int)ev.kind, (int)ev.trust,
                        (unsigned long long)ev.conn,
                        ev.remote_pk[0], ev.remote_pk[1]);
            std::fflush(stdout);
            if (ev.kind == GN_CONN_EVENT_CONNECTED) {
                std::printf("[server] connected   conn=%llu  trust=%d\n",
                            (unsigned long long)ev.conn, (int)ev.trust);
                std::fflush(stdout);
            }
            // TRUST_UPGRADED fires for all connections once the Noise XX
            // handshake completes and remote_pk is resolved.
            if (ev.kind == GN_CONN_EVENT_TRUST_UPGRADED) {
                const bool is_banned = false;  // demo: no bans
                if (is_banned) {
                    std::printf("[server] BANNED      conn=%llu — kicking\n",
                                (unsigned long long)ev.conn);
                    gn_core_disconnect(core.raw(), ev.conn);
                    return;
                }
                std::printf("[server] trusted     conn=%llu  pk=%02x%02x...\n",
                            (unsigned long long)ev.conn,
                            ev.remote_pk[0], ev.remote_pk[1]);
                std::fflush(stdout);

                // ── Layer 2: capability TLV — announce server role ──────────
                const auto blob = encode_role(ROLE_USER | ROLE_PREMIUM);
                if (!blob.empty())
                    core.present_capability_blob(ev.conn,
                        std::span<const std::uint8_t>{blob});
            }
            if (ev.kind == GN_CONN_EVENT_DISCONNECTED) {
                std::lock_guard lk{state_mu};
                conn_roles.erase(ev.conn);
                std::printf("[server] disconnected conn=%llu\n",
                            (unsigned long long)ev.conn);
                std::fflush(stdout);
            }
        });

    // ── Layer 2 (receive): parse peer's capability blob ────────────────────
    auto cap_sub = gn::sdk::Subscription::on_capability_blob(core.host_api(),
        [&](const gn::sdk::Subscription::CapabilityBlob& b) {
            const std::uint8_t role = decode_role(b.bytes);
            std::lock_guard lk{state_mu};
            conn_roles[b.from_conn] = role;
            std::printf("[server] capabilities conn=%llu  role=0x%02x\n",
                        (unsigned long long)b.from_conn, role);
        });

    // ── Layer 2b: hot-reload ACL ────────────────────────────────────────────
    // on_config_reload fires when the kernel reloads its config (SIGHUP /
    // gn_core_reload_config_json). Re-read your ACL file here, then walk
    // all live connections and kick anyone who lost access.
    struct AclCtx { gn_core_t* raw; };
    AclCtx acl_ctx{core.raw()};

    auto reload_sub = gn::sdk::Subscription::on_config_reload(core.host_api(),
        [&core, &acl_ctx] {
            std::printf("[server] config reload — re-checking live connections\n");
            // Production: reload acl.json/DB here, populate banned_pks set.
            // Typed wrapper: no C function pointer boilerplate.
            core.for_each_connection(
                [&](gn_conn_id_t conn, gn_trust_class_t,
                    std::span<const std::uint8_t> /*pk*/,
                    std::string_view /*uri*/) {
                    // if (is_banned(pk)) gn_core_disconnect(acl_ctx.raw, conn);
                    (void)conn;
                    return true;  // continue
                });
        });

    // ── Layer 3: business logic — message handler ──────────────────────────
    // By the time a message arrives here, the kernel has verified the
    // transport (Noise XX) and the gatekeeper has run. Only check
    // app-level policy: does this peer have the right role?
    std::mutex done_mu;
    std::condition_variable done_cv;
    bool done = false;

    auto msg_sub = core.subscribe(GN_INVALID_ID, kMsgHello,
        [&](gn_conn_id_t conn, std::span<const std::uint8_t> payload) {
            const std::uint8_t role = [&] {
                std::lock_guard lk{state_mu};
                auto it = conn_roles.find(conn);
                return it != conn_roles.end() ? it->second : std::uint8_t{0};
            }();

            if (!(role & ROLE_USER)) {
                std::printf("[server] REJECTED msg from conn=%llu (no USER role) role=0x%02x\n",
                            (unsigned long long)conn, role);
                std::fflush(stdout);
                // fall through — still signal done for debugging
            }
            const std::string text{
                reinterpret_cast<const char*>(payload.data()), payload.size()};
            std::printf("[server] received    conn=%llu  role=0x%02x  \"%s\"\n",
                        (unsigned long long)conn, role, text.c_str());
            std::lock_guard lk{done_mu};
            done = true;
            done_cv.notify_all();
        });
    if (!msg_sub.valid()) {
        std::fputs("[server] subscribe failed\n", stderr);
        return 1;
    }

    const std::string uri = std::string{"tcp://127.0.0.1:"} + port_str;
    try {
        core.listen(uri);
    } catch (const gn::sdk::Error& e) {
        std::fprintf(stderr, "[server] listen %s: %s\n", uri.c_str(), e.what());
        return 1;
    }
    std::printf("[server] listening on %s\n", uri.c_str());

    std::unique_lock lk{done_mu};
    if (!done_cv.wait_for(lk, 15s, [&] { return done; })) {
        std::fputs("[server] timeout — no message received\n", stderr);
        return 1;
    }
    std::this_thread::sleep_for(100ms);  // let acks drain
    return 0;
}

// ── Client ────────────────────────────────────────────────────────────────────

static int run_client(const char* uri, const char* message) {
    auto core = make_core();

    std::atomic<gn_conn_id_t> conn_id{GN_INVALID_ID};
    std::mutex mu;
    std::condition_variable cv;
    bool trusted = false;

    auto conn_sub = gn::sdk::Subscription::on_conn_state(core.host_api(),
        [&](const gn_conn_event_t& ev) {
            if (ev.kind == GN_CONN_EVENT_TRUST_UPGRADED) {
                conn_id.store(ev.conn, std::memory_order_release);
                // Send capability blob after Noise XX — remote_pk is now known.
                const auto blob = encode_role(ROLE_USER | ROLE_PREMIUM);
                if (!blob.empty()) {
                    try {
                        core.present_capability_blob(ev.conn,
                            std::span<const std::uint8_t>{blob});
                    } catch (...) {}
                }
                std::lock_guard lk{mu};
                trusted = true;
                cv.notify_all();
            }
        });

    // Log server's capability blob if it sends one.
    auto cap_sub = gn::sdk::Subscription::on_capability_blob(core.host_api(),
        [](const gn::sdk::Subscription::CapabilityBlob& b) {
            const std::uint8_t role = [&] {
                const auto records = gn::sdk::parse_tlv(b.bytes);
                if (!records) return std::uint8_t{0};
                for (const auto& r : *records)
                    if (r.type == CAP_ROLE && !r.value.empty())
                        return r.value[0];
                return std::uint8_t{0};
            }();
            std::printf("[client] server caps conn=%llu  role=0x%02x\n",
                        (unsigned long long)b.from_conn, role);
        });

    try {
        core.dial(uri);
    } catch (const gn::sdk::Error& e) {
        std::fprintf(stderr, "[client] dial %s: %s\n", uri, e.what());
        return 1;
    }
    std::printf("[client] dialling %s ...\n", uri);

    {
        std::unique_lock lk{mu};
        if (!cv.wait_for(lk, 8s, [&] { return trusted; })) {
            std::fputs("[client] Noise XX timeout\n", stderr);
            return 1;
        }
    }
    std::puts("[client] Noise XX complete");

    const gn_conn_id_t cid = conn_id.load(std::memory_order_acquire);
    const std::string_view msg{message};
    try {
        core.send_to(cid, kMsgHello,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(msg.data()),
                msg.size()));
    } catch (const gn::sdk::Error& e) {
        std::fprintf(stderr, "[client] send_to: %s\n", e.what());
        return 1;
    }
    std::printf("[client] sent \"%s\"\n", message);
    std::this_thread::sleep_for(300ms);
    return 0;
}

// ── main ──────────────────────────────────────────────────────────────────────

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fputs("usage: gn_demo server [port=9000]\n"
                   "       gn_demo client <uri> [message]\n", stderr);
        return 1;
    }

    try {
        const std::string_view mode{argv[1]};
        if (mode == "server")
            return run_server(argc >= 3 ? argv[2] : "9000");
        if (mode == "client") {
            if (argc < 3) { std::fputs("client requires <uri>\n", stderr); return 1; }
            return run_client(argv[2], argc >= 4 ? argv[3] : "hello");
        }
        std::fprintf(stderr, "unknown mode: %s\n", argv[1]);
        return 1;
    } catch (const gn::sdk::Error& e) {
        std::fprintf(stderr, "fatal: %s\nhint:  %s\n", e.what(), e.hint().data());
        return 1;
    }
}

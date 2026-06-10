cmake_minimum_required(VERSION 3.22)
project(gn_demo LANGUAGES CXX VERSION 0.1.0)

# goodnet_app() = add_executable + GoodNet::sdk + GoodNet::sdk_dx
#               + GoodNet::kernel_shared + PkgConfig::SODIUM + C++23 + RPATH.
find_package(GoodNet REQUIRED)

# gn_gnet_register_protocol() — from github:GoodNet-io/protocol-gnet.
find_package(GoodNetProtocolGnet QUIET)

goodnet_app(gn_demo main.cpp)

if(TARGET GoodNet::protocol_gnet)
    target_link_libraries(gn_demo PRIVATE GoodNet::protocol_gnet)
else()
    message(WARNING "GoodNet::protocol_gnet not found — gnet framing unavailable")
endif()

# Plugin .so paths baked in at compile time.
if(DEFINED ENV{GOODNET_NOISE_PLUGIN_PATH} AND DEFINED ENV{GOODNET_TCP_PLUGIN_PATH})
    target_compile_definitions(gn_demo PRIVATE
        "GOODNET_NOISE_PLUGIN_PATH=\"$ENV{GOODNET_NOISE_PLUGIN_PATH}\""
        "GOODNET_TCP_PLUGIN_PATH=\"$ENV{GOODNET_TCP_PLUGIN_PATH}\"")
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(GOODNET_NOISE REQUIRED goodnet-security-noise)
    pkg_check_modules(GOODNET_TCP   REQUIRED goodnet-link-tcp)
    target_compile_definitions(gn_demo PRIVATE
        "GOODNET_NOISE_PLUGIN_PATH=\"${GOODNET_NOISE_LIBDIR}/libgoodnet_security_noise.so\""
        "GOODNET_TCP_PLUGIN_PATH=\"${GOODNET_TCP_LIBDIR}/libgoodnet_link_tcp.so\"")
endif()

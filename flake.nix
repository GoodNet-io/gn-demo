{
  description = "GoodNet hello — minimal client/server, sdk::Core edition.";

  inputs = {
    goodnet.url        = "github:GoodNet-io/goodnet/dev";
    nixpkgs.follows    = "goodnet/nixpkgs";
    protocol-gnet.url  = "github:GoodNet-io/protocol-gnet";
    link-tcp.url       = "github:GoodNet-io/link-tcp";
    security-noise.url = "github:GoodNet-io/security-noise";
  };

  outputs = { self, nixpkgs, goodnet, protocol-gnet, link-tcp, security-noise }:
    let
      system = "x86_64-linux";
      pkgs   = import nixpkgs { inherit system; };

      kernel = goodnet.packages.${system}.goodnet-core;
      gnet   = protocol-gnet.packages.${system}.default;
      noise  = security-noise.packages.${system}.default;
      tcp    = link-tcp.packages.${system}.default;
    in {
      devShells.${system}.default =
        (pkgs.mkShell.override { stdenv = pkgs.gcc15Stdenv; }) {
          # kernel's transitive deps (asio, spdlog, fmt, libsodium …) +
          # kernel cmake config → find_package(GoodNet REQUIRED) works.
          inputsFrom = [ kernel ];

          # gnet, noise, tcp land in CMAKE_PREFIX_PATH so
          # find_package(GoodNetProtocolGnet) etc. resolve without manual wiring.
          buildInputs = [ gnet noise tcp pkgs.libsodium pkgs.openssl ];

          nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];

          shellHook = ''
            export GOODNET_NOISE_PLUGIN_PATH="${noise}/lib/libgoodnet_security_noise.so"
            export GOODNET_TCP_PLUGIN_PATH="${tcp}/lib/libgoodnet_link_tcp.so"
            export LD_LIBRARY_PATH="${kernel}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            echo "GoodNet sdk demo devShell"
            echo "  cmake -B build && cmake --build build"
            echo "  ./build/gn_demo server &  ./build/gn_demo client tcp://127.0.0.1:9000"
          '';
        };
    };
}

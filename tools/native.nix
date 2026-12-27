# Linux x86_64 build inputs. Pin the headers and shared libraries together.
{ compiler ? true }:
let
  pkgs = import (builtins.fetchTarball {
    url = "https://releases.nixos.org/nixpkgs/nixpkgs-27.05pre1152040.dc6ea0273c33/nixexprs.tar.zst";
    sha256 = "sha256-9Dq2kXFTMP0NRAIMPKDtOyJBb7jVfp2XY1SnJJqWc7g=";
  }) {};
  inherit (pkgs) lib ngtcp2 openssl curl libssh2;
  libs = [ ngtcp2 openssl curl libssh2 ];
  flags = lib.concatMapStringsSep " " (p: "-L${lib.getLib p}/lib -rpath ${lib.getLib p}/lib -rpath-link ${lib.getLib p}/lib") libs;
  includes = lib.concatMapStringsSep " " (p: "-isystem ${lib.getDev p}/include") libs;
  suffix = lib.replaceStrings [ "-" ] [ "_" ] pkgs.stdenv.hostPlatform.config;
in pkgs.writeText "veriprox-build-env" ''
  ${lib.optionalString compiler "export BLOOD_CC=${pkgs.clang_21}/bin/clang"}
  export NIX_CFLAGS_COMPILE_${suffix}="${includes}"
  export NIX_LDFLAGS_BEFORE_${suffix}="${flags}"
  export NIX_LDFLAGS_${suffix}="${flags}"
  export VERIPROX_CURL="${lib.getBin curl}/bin/curl"
''

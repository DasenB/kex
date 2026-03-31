{
  description = "kex for macOS with repo-local database discovery and a session daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        py = pkgs.python313Packages;

        kex = py.buildPythonApplication {
          pname = "kex";
          version = "2.0.0";
          pyproject = true;
          src = ./.;
          build-system = with py; [ setuptools wheel ];
          propagatedBuildInputs = with py; [ pykeepass ];
        };

        tests = pkgs.writeShellApplication {
          name = "kex-tests";
          runtimeInputs = [ kex pkgs.python313 pkgs.coreutils pkgs.diffutils pkgs.gnugrep ];
          text = ''
            export KEX_BIN="${kex}/bin/kex"
            exec python3 "${./tests.py}" "$@"
          '';
        };
      in {
        packages = {
          inherit kex tests;
          default = kex;
        };

        apps = {
          kex = {
            type = "app";
            program = "${kex}/bin/kex";
          };
          tests = {
            type = "app";
            program = "${tests}/bin/kex-tests";
          };
          default = self.apps.${system}.kex;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            kex
            tests
            pkgs.python313
            py.pip
            py.setuptools
            py.wheel
            py.pykeepass
          ];
          shellHook = ''
            export KEX_CONFIG_PATH="''${KEX_CONFIG_PATH:-$HOME/.config/kex/config.toml}"
            echo "kex dev shell ready"
            echo "Config: $KEX_CONFIG_PATH"
            echo "Run: kex --help"
            echo "Tests: nix run .#tests"
          '';
        };
      });
}

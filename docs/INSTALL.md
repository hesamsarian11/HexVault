# Install on Linux

HexVault is developed and tested on Linux. The supported way to build it on Debian, Fedora, and Arch is the same Rust toolchain. Distro packages of `rustc` are often older than 1.89, which is the minimum this tree claims (`File::try_lock_exclusive` and the workspace `rust-version`).

This workspace was compiled and tested with `rustc 1.99.0` on the build host. Separate Debian, Arch, and Fedora container builds were **not** executed here. The commands below are the supported path. If a distro package is too old, use rustup.

## Every distribution

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup default stable
cargo build --release -p hexvault-cli
install -Dm755 target/release/hexvault "$HOME/.local/bin/hexvault"
```

Optional clipboard tools, used only by `password show --copy`:

- Wayland: `wl-clipboard` (`wl-copy`)
- X11: `xclip`

The clipboard is not a secure boundary. The command says so.

## Debian and Debian-based

```sh
sudo apt update
sudo apt install build-essential curl ca-certificates pkg-config
# then the rustup steps above
```

## Fedora

```sh
sudo dnf install gcc make curl ca-certificates pkgconf-pkg-config
# then the rustup steps above
```

## Arch Linux

```sh
sudo pacman -S --needed base-devel curl ca-certificates
# then the rustup steps above
```

Arch’s `rust` package may already be new enough. Check `rustc --version`. If it is older than 1.89, use rustup instead of mixing the two.

## Web interface

```sh
cd web && npm install && npm run build && cd ..
hexvault web --data-dir ~/HexVault --ui-dir web/dist
```

Then open <http://127.0.0.1:7878>. Without `--ui-dir` only the API is served. `HEXVAULT_UI_DIR` can replace the flag. Do not publish the port. Pass `--allow-remote` only when you mean that every client on the new address is trusted.

Release archives built by the `release` workflow contain the binary and a ready-made `ui/` folder: `hexvault web --data-dir ~/HexVault --ui-dir ./ui`.

## Tests

```sh
cargo test --workspace
```

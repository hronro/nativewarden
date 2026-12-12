# Contributing

Contributions are welcome. See [AGENTS.md](AGENTS.md) for the project's architecture, build commands, and design principles.

NativeWarden is free to download from GitHub Releases and is also intended to be sold on the Mac App Store and the Microsoft Store for users who want to support the project—the exact same app either way. App stores distribute software under their own terms, which the GPL does not allow adding on top of GPL-licensed code unless every copyright holder agrees. That is the sole purpose of the [Contributor License Agreement](CLA.md): you retain your copyright, your contribution remains under the GPL like everything else, and you grant permission to distribute it in app stores as part of NativeWarden. Every pull request includes a checkbox to confirm this.

Nothing shipped to end users contains third-party copyleft code: the Rust core, desktop apps, and `nw` are our own code built on permissively licensed dependencies, and a test verifies this remains true. Two parts of the repository come from Bitwarden and are never shipped: the test vectors in `core/crates/nw-core/tests/vectors/bitwarden` (see the README there), and the comparison test helper in `core/reference`, which links Bitwarden's [`bitwarden-crypto`](https://crates.io/crates/bitwarden-crypto) crate under GPLv3.

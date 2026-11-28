#!/bin/bash
# Builds the Rust core as a static library for the app, and works out what else the app has to
# link because of it. Xcode runs this before it compiles the app; it is not meant to be run by
# hand.
#
# It leaves two files in Xcode's directory for derived files:
#   libnativewarden.a              the core, for every architecture being built
#   nativewarden-system-libs.txt   the system libraries the core needs, as linker arguments
set -euo pipefail

# Xcode runs scripts with a bare PATH, and cargo lives in the user's home directory.
PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo was not found. Install Rust from https://rustup.rs and build again." >&2
  exit 1
fi

core="$SRCROOT/../core"
out="$DERIVED_FILE_DIR"
mkdir -p "$out"

# Xcode says through MACOSX_DEPLOYMENT_TARGET which system the app must still run on, and the
# compilers build for that. Cargo does not notice when it changes: it would go on handing out
# what it had built for the old one, and the app would be linked from objects that expect a
# newer system than it promises to run on. So each deployment target gets a build directory
# of its own.
build="$core/target/xcode/macos-$MACOSX_DEPLOYMENT_TARGET"

if [ "$CONFIGURATION" = "Release" ]; then
  profile=release
  profile_flag=(--release)
else
  profile=debug
  profile_flag=()
fi

libraries=()
for arch in $ARCHS; do
  case "$arch" in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *)
      echo "error: there is no Rust target for the architecture '$arch'." >&2
      exit 1
      ;;
  esac

  # `--print native-static-libs` makes the compiler say which system libraries a program that
  # links the static library needs. Its answer is kept, so that the list the app links with
  # can never fall behind the core's dependencies.
  log="$out/cargo-$arch.log"
  (
    cd "$core"
    CARGO_TERM_COLOR=never cargo rustc --package nw-ffi --lib --locked \
      --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"} \
      -- --print native-static-libs
  ) 2>&1 | tee "$log" >&2

  libraries+=("$build/$target/$profile/libnativewarden.a")
done

system_libs=$(sed -n 's/^.*native-static-libs: //p' "$out"/cargo-*.log | tail -n 1)
if [ -z "$system_libs" ]; then
  echo "error: cargo did not say which system libraries the core needs." >&2
  exit 1
fi

# Xcode links libSystem into every program by itself, and some versions of its linker warn
# when it is asked for a second time.
wanted=""
for flag in $system_libs; do
  if [ "$flag" != "-lSystem" ]; then
    wanted="$wanted $flag"
  fi
done
system_libs=${wanted# }

# Both files are replaced only when they differ, so that an unchanged core does not make
# Xcode link the app again.
replace_if_changed() {
  if ! cmp -s "$1" "$2"; then
    mv -f "$1" "$2"
  else
    rm -f "$1"
  fi
}

printf '%s\n' "$system_libs" > "$out/nativewarden-system-libs.txt.new"
replace_if_changed "$out/nativewarden-system-libs.txt.new" "$out/nativewarden-system-libs.txt"

if [ "${#libraries[@]}" -eq 1 ]; then
  cp "${libraries[0]}" "$out/libnativewarden.a.new"
else
  lipo -create "${libraries[@]}" -output "$out/libnativewarden.a.new"
fi
replace_if_changed "$out/libnativewarden.a.new" "$out/libnativewarden.a"

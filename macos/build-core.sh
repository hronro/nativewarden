#!/bin/bash
# Builds the Rust core as a static library for the app, and works out what else the app has to
# link because of it. Xcode runs this before it compiles the app; it is not meant to be run by
# hand.
#
# It leaves three files in Xcode's directory for derived files:
#   libnativewarden.a              the core, for every architecture being built
#   nativewarden-system-libs.txt   the system libraries the core needs, as linker arguments
#   nw                             the command line, which the app is handed out with
#
# `nw` is a client of the same core, built by the same cargo for the same architectures and
# the same oldest system, so it is built here, beside the core, and shares what the core's
# build already made. embed-cli.sh puts it into the app.
#
# With NW_CORE_PREBUILT=YES it runs no cargo at all, and only puts together what an earlier
# run of this script built. That is for a build that is signed: cargo runs the build scripts
# and macros of every dependency, so the build that signs is told that this was done before
# there was a certificate to sign with. See `.github/workflows/build.yml`.
set -euo pipefail

prebuilt=${NW_CORE_PREBUILT:-NO}

# Xcode runs scripts with a bare PATH, and cargo lives in the user's home directory.
PATH="$HOME/.cargo/bin:$PATH"
if [ "$prebuilt" != YES ] && ! command -v cargo >/dev/null 2>&1; then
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
programs=()
system_libs=""
for arch in $ARCHS; do
  case "$arch" in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *)
      echo "error: there is no Rust target for the architecture '$arch'." >&2
      exit 1
      ;;
  esac

  library="$build/$target/$profile/libnativewarden.a"
  # Which system libraries the library needs is kept beside it, as the compiler said it.
  needs="$build/$target/$profile/libnativewarden.system-libs"

  if [ "$prebuilt" = YES ]; then
    if [ ! -f "$library" ] || [ ! -s "$needs" ]; then
      echo "error: the core was to have been built for $arch already, and is not at $library." >&2
      exit 1
    fi
  else
    # `--print native-static-libs` makes the compiler say which system libraries a program
    # that links the static library needs. Its answer is kept, so that the list the app
    # links with can never fall behind the core's dependencies.
    log="$out/cargo-$arch.log"
    (
      cd "$core"
      CARGO_TERM_COLOR=never cargo rustc --package nw-ffi --lib --locked \
        --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"} \
        -- --print native-static-libs
    ) 2>&1 | tee "$log" >&2
    said=$(sed -n 's/^.*native-static-libs: //p' "$log" | tail -n 1)
    if [ -z "$said" ]; then
      echo "error: cargo did not say which system libraries the core needs." >&2
      exit 1
    fi
    printf '%s\n' "$said" > "$needs"
  fi

  # The command line, for the same architecture, from the same place.
  program="$build/$target/$profile/nw"
  if [ "$prebuilt" = YES ]; then
    if [ ! -f "$program" ]; then
      echo "error: nw was to have been built for $arch already, and is not at $program." >&2
      exit 1
    fi
  else
    (
      cd "$core"
      CARGO_TERM_COLOR=never cargo build --package nw-cli --bin nw --locked \
        --target "$target" --target-dir "$build" ${profile_flag[@]+"${profile_flag[@]}"}
    ) >&2
  fi

  libraries+=("$library")
  programs+=("$program")
  system_libs=$(cat "$needs")
done

if [ -z "$system_libs" ]; then
  echo "error: nothing says which system libraries the core needs." >&2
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

if [ "${#programs[@]}" -eq 1 ]; then
  cp "${programs[0]}" "$out/nw.new"
else
  lipo -create "${programs[@]}" -output "$out/nw.new"
fi
replace_if_changed "$out/nw.new" "$out/nw"

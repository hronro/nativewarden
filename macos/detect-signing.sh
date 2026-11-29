#!/bin/bash
# Finds out how this Mac can sign the app, and writes it down for Xcode to read.
#
# The scheme runs this before every build. It can be run by hand as well, and then it says what
# it decided. It writes Signing.detected.xcconfig next to itself, which Signing.xcconfig reads:
#
# - If the keychain has a valid Apple Development certificate, the app is signed with it, for
#   the team the certificate says it belongs to.
# - If it has such certificates from more than one team, one has to be named: as
#   DEVELOPMENT_TEAM in Signing.local.xcconfig, or in the environment as NW_SIGNING_TEAM, which
#   is how a build machine would say it.
# - Otherwise the app is signed ad hoc, which is enough to run it on the Mac that built it.
#
# It only reads the keychain: it lists the certificates there and reads what they say about
# themselves. It uses no key and asks for no password.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
detected="$here/Signing.detected.xcconfig"
local_settings="$here/Signing.local.xcconfig"

# The team that was asked for, if any.
wanted=${NW_SIGNING_TEAM:-}
if [ -z "$wanted" ] && [ -f "$local_settings" ]; then
  wanted=$(sed -n 's/^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*\([A-Za-z0-9]\{1,\}\).*$/\1/p' \
    "$local_settings" | tail -1)
fi

# The team a certificate belongs to is the organisational unit in its subject.
team_of() {
  security find-certificate -a -Z -p 2>/dev/null |
    awk -v wanted="$1" '
      /^SHA-1 hash:/ { found = ($3 == wanted) }
      found && /-----BEGIN CERTIFICATE-----/ { printing = 1 }
      printing { print }
      printing && /-----END CERTIFICATE-----/ { exit }
    ' |
    openssl x509 -noout -subject -nameopt multiline 2>/dev/null |
    sed -n 's/^[[:space:]]*organizationalUnitName[[:space:]]*=[[:space:]]*//p' | head -1
}

# Every valid certificate for development, as "<fingerprint> <team>". "Mac Developer" is what
# these were called before they were called "Apple Development".
certificates=""
while read -r fingerprint; do
  [ -n "$fingerprint" ] || continue
  team=$(team_of "$fingerprint")
  [ -n "$team" ] && certificates="$certificates$fingerprint $team"$'\n'
done < <(security find-identity -v -p codesigning 2>/dev/null |
  sed -nE 's/^ *[0-9]+\) ([0-9A-F]{40}) "(Apple Development|Mac Developer): .*$/\1/p')
teams=$(printf '%s' "$certificates" | awk 'NF { print $2 }' | sort -u)
how_many=$(printf '%s' "$teams" | grep -c .)

identity=""
team=""
if [ -n "$wanted" ]; then
  identity=$(printf '%s' "$certificates" | awk -v team="$wanted" '$2 == team { print $1; exit }')
  if [ -n "$identity" ]; then
    team=$wanted
    said="signing with the development certificate of team $team, as asked"
  else
    said="signing ad hoc: there is no valid development certificate of team $wanted in the keychain"
  fi
elif [ "$how_many" -eq 1 ]; then
  identity=$(printf '%s' "$certificates" | awk 'NF { print $1; exit }')
  team=$teams
  said="signing with the development certificate of team $team"
elif [ "$how_many" -gt 1 ]; then
  said="signing ad hoc: the keychain has development certificates of $how_many teams ($(echo $teams)). Name one as DEVELOPMENT_TEAM in Signing.local.xcconfig"
else
  said="signing ad hoc: there is no valid development certificate in the keychain"
fi

# The certificate is named by its fingerprint, which names exactly one.
settings="// Written by detect-signing.sh before each build, from what is in this Mac's keychain.
// Not to be committed, and not worth editing: say what you want in Signing.local.xcconfig.
CODE_SIGN_STYLE = Manual
CODE_SIGN_IDENTITY = ${identity:--}
DEVELOPMENT_TEAM =${team:+ $team}"

# Left alone if it already says this, so that a build with nothing new to sign stays one.
if [ "$(cat "$detected" 2>/dev/null)" != "$settings" ]; then
  printf '%s\n' "$settings" > "$detected.new" && mv "$detected.new" "$detected"
fi
echo "$said"

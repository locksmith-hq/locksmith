#!/usr/bin/env bash
# Builds the desktop app's packages for this computer: a .deb and an .rpm on Linux, Locksmith.app and a .dmg on macOS.
#   scripts/desktop-package.sh [--debug] [--bundles deb,rpm|app,dmg] [--program <file>]... [--helper <folder>.app]...
#
# `smith` and `locksmith-mcp` go in beside the app, which sets the agents up with them
# (apps/desktop/src-tauri/src/agents/programs.rs). There is no AppImage: it cannot install the polkit files that approving
# on Linux needs (src/presence). On macOS the app is signed ad hoc; APPLE_SIGNING_IDENTITY names a real certificate.
#
# `--program` puts one more program beside the app, already built for this computer. Agent Audit's recorder goes
# in that way (Recordings, apps/desktop/README.md). `--helper` puts a signed app in Contents/Helpers of
# Locksmith.app, for a program that macOS should show with a name and an icon.
set -euo pipefail
from=$PWD # a relative --program is from here
cd "$(dirname "$0")/.."

profile=release
[[ $(uname) == Darwin ]] && bundles=app,dmg || bundles=deb,rpm
extra=() helpers=()
while (($#)); do
  case "$1" in
    --debug) profile=debug ;;
    --bundles) bundles="${2:?--bundles needs a list}"; shift ;;
    --program)
      file=${2:?--program needs a file}; [[ $file == /* ]] || file=$from/$file
      [[ -f $file && -x $file ]] || { echo "not a program that is built: $file" >&2; exit 2; }
      extra+=("$file"); shift ;;
    --helper)
      dir=${2:?--helper needs an app}; [[ $dir == /* ]] || dir=$from/$dir
      [[ $dir == *.app && -d $dir/Contents/MacOS && $(uname) == Darwin ]] || { echo "not an app of macOS: $dir" >&2; exit 2; }
      codesign --verify --strict "$dir"
      helpers+=("$dir"); shift ;;
    *) echo "usage: $0 [--debug] [--bundles <list>] [--program <file>]... [--helper <folder>.app]..." >&2; exit 2 ;;
  esac
  shift
done
[[ ",$bundles," != *,rpm,* ]] || command -v rpm >/dev/null || { echo "install rpm: it reads the .rpm to check it" >&2; exit 1; }

app=apps/desktop/src-tauri
flags=(); [[ $profile == release ]] && flags=(--release)
cargo build --locked ${flags[@]+"${flags[@]}"} -p smith-cli -p locksmith-mcp
triple=$(rustc -vV | sed -n 's/^host: //p')
mkdir -p "$app/binaries"
for b in smith locksmith-mcp; do
  cp "${CARGO_TARGET_DIR:-target}/$profile/$b" "$app/binaries/$b-$triple"
done
programs=(smith locksmith-mcp)
for file in ${extra[@]+"${extra[@]}"}; do
  cp "$file" "$app/binaries/${file##*/}-$triple"
  programs+=("${file##*/}")
done
# A later --config replaces the whole list of the one before.
list=$(printf '"binaries/%s",' "${programs[@]}")
files=$(for h in ${helpers[@]+"${helpers[@]}"}; do printf '"Helpers/%s":"%s",' "${h##*/}" "$h"; done)

out="${CARGO_TARGET_DIR:-$app/target}/$profile/bundle"
rm -rf "$out" # an older version's packages would pass for this one's
flags=(); [[ $profile == debug ]] && flags=(--debug)
(cd apps/desktop && npm exec -- tauri build ${flags[@]+"${flags[@]}"} --bundles "$bundles" --config src-tauri/tauri.bundle.conf.json \
  --config "{\"bundle\":{\"externalBin\":[${list%,}],\"macOS\":{\"files\":{${files%,}}}}}")

# Updates the installed Agent Audit with the app (src/recordings/after-install.sh).
after="$app/src/recordings/after-install.sh"
# Ends all of it before the app is removed.
before="$app/src/recordings/before-remove.sh"
# What the app looks for once installed: `has_all <package>`, with "<mode> <path>" lines on stdin.
has_all() {
  local list want
  list=$(cat)
  for want in "${programs[@]/#/-rwxr-xr-x /usr/bin/}" \
    '-rwxr-xr-x /usr/bin/locksmith-desktop' \
    '-rwxr-xr-x /usr/lib/locksmith/approve' \
    '-rw-r--r-- /usr/share/polkit-1/actions/dev.locksmith.desktop.policy'; do
    grep -qxF -- "$want" <<<"$list" || { echo "not in the $1: $want" >&2; return 1; }
  done
}
if [[ ",$bundles," == *,deb,* ]]; then
  dpkg-deb -c "$out"/deb/*.deb | awk '{sub(/^\.?\/?/, "/", $6); print $1, $6}' | has_all .deb
  dpkg-deb -I "$out"/deb/*.deb postinst | cmp - "$after"
  dpkg-deb -I "$out"/deb/*.deb prerm | cmp - "$before"
fi
if [[ ",$bundles," == *,rpm,* ]]; then
  rpm -qplv "$out"/rpm/*.rpm | awk '{print $1, $NF}' | has_all .rpm
  scripts=$(rpm -qp --scripts "$out"/rpm/*.rpm)
  [[ $scripts == *"$(<"$after")"* && $scripts == *"$(<"$before")"* ]] || { echo "not in the .rpm: its scripts" >&2; exit 1; }
fi
if [[ ",$bundles," == *,app,* ]]; then
  for b in locksmith-desktop "${programs[@]}"; do
    [[ -x "$out/macos/Locksmith.app/Contents/MacOS/$b" ]] || { echo "not in Locksmith.app: $b" >&2; exit 1; }
  done
  for h in ${helpers[@]+"${helpers[@]}"}; do
    [[ -d "$out/macos/Locksmith.app/Contents/Helpers/${h##*/}" ]] || { echo "not in Locksmith.app: ${h##*/}" >&2; exit 1; }
  done
  codesign --verify --deep --strict "$out/macos/Locksmith.app"
fi
find "$out" -maxdepth 2 \( -name '*.deb' -o -name '*.rpm' -o -name '*.dmg' -o -name '*.app' \) -print

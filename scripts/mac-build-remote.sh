# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# mac-build-remote.sh - runs on the Mac, sent over SSH by mac-build.ps1.
#
#   sh -s -- REPO_PATH COMMIT PRESET... < mac-build-remote.sh
#
# Checks out COMMIT in a detached worktree at REPO_PATH/build/pc-worktree,
# then configures, builds, and tests each preset there and runs a short
# wgtscan smoke test with the first one.

set -eu

if [ $# -lt 3 ]; then
    echo "usage: sh -s -- REPO_PATH COMMIT PRESET..." >&2
    exit 2
fi
repo=$1
commit=$2
shift 2

# A non-interactive SSH shell gets only the system PATH; CMake and Ninja
# live in Homebrew's prefix (Intel or Apple silicon) or the CMake app.
PATH=/usr/local/bin:/opt/homebrew/bin:/Applications/CMake.app/Contents/bin:$PATH
export PATH

cd "$repo"
wt=build/pc-worktree
git worktree prune
if [ -e "$wt/.git" ]; then
    git -C "$wt" checkout --quiet --detach --force "$commit"
else
    git worktree add --quiet --detach "$wt" "$commit"
fi
cd "$wt"

echo "== $(git log -1 --oneline)"
echo "== macOS $(sw_vers -productVersion) $(uname -m), $(cc --version | head -n 1)"

for p in "$@"; do
    echo "== preset $p"
    cmake --preset "$p" >/dev/null
    cmake --build --preset "$p"
    ctest --preset "$p"
done

# Exit status 1 only means some paths could not be read (for example
# /usr/bin/sudo is mode 4511 without root); list them but do not fail.
# Anything higher is a crash or sanitizer abort.
echo "== wgtscan /bin /usr/bin ($1)"
out=$(mktemp)
status=0
"build/$1/wgtscan" /bin /usr/bin >"$out" || status=$?
grep '"error"' "$out" || true
rm -f "$out"
if [ "$status" -gt 1 ]; then
    echo "wgtscan failed with status $status" >&2
    exit "$status"
fi
exit 0

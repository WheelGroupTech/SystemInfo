# SPDX-License-Identifier: MIT OR GPL-2.0-only
<#
.SYNOPSIS
Builds and tests the current commit on a Mac over SSH.

.DESCRIPTION
Pushes HEAD to the scratch branch pc-build on the git remote named by
-Remote, then runs scripts/mac-build-remote.sh on that host. The Mac builds
in a separate detached worktree (build/pc-worktree), so its own checkout and
any work in progress there are never touched.

Only committed changes are built unless -Uncommitted is given. That snapshots
the working tree, new files included (minus .gitignore), as a commit object
no branch points to, built with a temporary index, so the local branch,
index, and files stay as they are.

The remote must be an scp-style SSH URL, for example
    git remote add mac user@host:dev/WheelGroupTech/SystemInfo
and SSH must log in without a prompt (key in ssh-agent).

.EXAMPLE
./scripts/mac-build.ps1
./scripts/mac-build.ps1 -Preset clang
./scripts/mac-build.ps1 -Uncommitted
#>
param(
    [string[]] $Preset = @('clang', 'asan'),
    [string] $Remote = 'mac',
    [switch] $Uncommitted
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$url = git -C $root remote get-url $Remote 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "No git remote named '$Remote'. Add one with: git remote add $Remote user@host:path/to/SystemInfo"
}
if ($url -notmatch '^(?<host>[^:/]+):(?<path>[^/].*)$') {
    throw "Remote '$Remote' must be an scp-style SSH URL (user@host:path), not '$url'."
}
$sshHost = $Matches.host
$path = $Matches.path

$commit = git -C $root rev-parse HEAD
if ($Uncommitted) {
    $index = Join-Path ([IO.Path]::GetTempPath()) "wgt-mac-build-index-$PID"
    $env:GIT_INDEX_FILE = $index
    try {
        git -C $root read-tree HEAD
        git -C $root add -A
        $tree = git -C $root write-tree
        if ($LASTEXITCODE -ne 0) { throw 'Could not snapshot the working tree.' }
    } finally {
        Remove-Item Env:GIT_INDEX_FILE
        Remove-Item $index -ErrorAction SilentlyContinue
    }
    $commit = git -C $root commit-tree $tree -p HEAD -m 'mac-build: snapshot of uncommitted changes'
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the snapshot commit.' }
} elseif (git -C $root status --porcelain) {
    Write-Warning 'Uncommitted changes are not sent to the Mac; building the last commit (use -Uncommitted to include them).'
}

git -C $root push --force --quiet $Remote "${commit}:refs/heads/pc-build"
if ($LASTEXITCODE -ne 0) { throw "git push to '$Remote' failed." }

Get-Content -Raw (Join-Path $PSScriptRoot 'mac-build-remote.sh') |
    ssh -o BatchMode=yes $sshHost sh -s -- $path $commit @Preset
exit $LASTEXITCODE

# SPDX-License-Identifier: MIT OR GPL-2.0-only
<#
.SYNOPSIS
Builds and tests the current commit on a Mac over SSH.

.DESCRIPTION
Pushes HEAD to the scratch branch pc-build on the git remote named by
-Remote, then runs scripts/mac-build-remote.sh on that host. The Mac builds
in a separate detached worktree (build/pc-worktree), so its own checkout and
any work in progress there are never touched. Only committed changes are
built.

The remote must be an scp-style SSH URL, for example
    git remote add mac user@host:dev/WheelGroupTech/SystemInfo
and SSH must log in without a prompt (key in ssh-agent).

.EXAMPLE
./scripts/mac-build.ps1
./scripts/mac-build.ps1 -Preset clang
#>
param(
    [string[]] $Preset = @('clang', 'asan'),
    [string] $Remote = 'mac'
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
if (git -C $root status --porcelain --untracked-files=no) {
    Write-Warning 'Uncommitted changes are not sent to the Mac; building the last commit.'
}

git -C $root push --force --quiet $Remote HEAD:refs/heads/pc-build
if ($LASTEXITCODE -ne 0) { throw "git push to '$Remote' failed." }

Get-Content -Raw (Join-Path $PSScriptRoot 'mac-build-remote.sh') |
    ssh -o BatchMode=yes $sshHost sh -s -- $path $commit @Preset
exit $LASTEXITCODE

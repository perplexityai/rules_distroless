# Runs the rules, and the prebuilt distroless-tool on its own, on Windows.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Checked {
    param([string] $Program, [string[]] $Arguments)
    Write-Host "> $Program $Arguments"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

function Assert-Equal {
    param($Actual, $Expected, [string] $What)
    if ($Actual -cne $Expected) { throw "${What}: expected '$Expected', got '$Actual'" }
}

# The rules, including layers of real Debian packages.
Invoke-Checked bazel @('test', '--keep_going', '--test_output=errors', '//...')

# The toolchain must be the pinned release, and not another build of the tool.
$target = '//distroless/toolchain:distroless-tool'
Invoke-Checked bazel @('build', $target)
$tool = Invoke-Checked bazel @('cquery', '--output=files', $target)
$tool = (Resolve-Path -LiteralPath $tool).Path
$versions = Get-Content -Raw -LiteralPath 'distroless/toolchain/private/versions.bzl'
if ($versions -cnotmatch '(?m)^VERSION = "([^"]+)"') { throw 'versions.bzl has no version' }
$version = $Matches[1]
if ($versions -cnotmatch '"windows_amd64": "([0-9a-f]{64})"') { throw 'versions.bzl has no checksum for Windows' }
Assert-Equal (Get-FileHash -Algorithm SHA256 -LiteralPath $tool).Hash.ToLowerInvariant() $Matches[1] 'checksum of the tool'
Assert-Equal (Invoke-Checked $tool @('--version')) $version 'version of the tool'

# The target that updates a lockfile must start, which needs no network with `--help`.
Invoke-Checked bazel @('run', '@apt_test//:lock', '--', '--help')

# Make, merge, list and extract layers without Bazel. The path has a space on purpose.
$work = Join-Path $env:RUNNER_TEMP "distroless smoke $([Guid]::NewGuid())"
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $passwd = Join-Path $work 'passwd.tar'
    $osRelease = Join-Path $work 'os-release.tar.gz'
    $rootfs = Join-Path $work 'rootfs.tar.zst'
    $root = Join-Path $work 'root'
    [IO.File]::WriteAllText("$passwd.json", '[{"username": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash"}]')
    [IO.File]::WriteAllText("$osRelease.json", '{"ID": "smoke"}')
    Invoke-Checked $tool @('passwd', "--spec=$passwd.json", "--out=$passwd")
    Invoke-Checked $tool @('os-release', "--spec=$osRelease.json", "--out=$osRelease")
    Invoke-Checked $tool @('rootfs', "--out=$rootfs", $passwd, $osRelease)

    $entries = (Invoke-Checked $tool @('contents', $rootfs)) -join "`n" | ConvertFrom-Json
    $listing = ($entries | ForEach-Object { "$($_.type) $($_.mode) $($_.path)" }) -join "`n"
    $expected = @(
        'directory 0755 etc'
        'symlink 0777 etc/os-release'
        'file 0644 etc/passwd'
        'directory 0755 usr'
        'directory 0755 usr/lib'
        'file 0644 usr/lib/os-release'
    ) -join "`n"
    Assert-Equal $listing $expected 'entries of the layer'

    Invoke-Checked $tool @('extract', "--out-dir=$root", $rootfs)
    Assert-Equal ([IO.File]::ReadAllText("$root/etc/passwd")) "root:!:0:0::/root:/bin/bash`n" '/etc/passwd'
    $link = Get-Item -LiteralPath "$root/etc/os-release"
    Assert-Equal $link.LinkType 'SymbolicLink' 'type of /etc/os-release'
    Assert-Equal $link.Target.Replace('\', '/') '../usr/lib/os-release' 'target of /etc/os-release'
    # Windows follows the link only if its target has no `/`.
    Assert-Equal ([IO.File]::ReadAllText("$root/etc/os-release")) "ID=smoke`n" '/etc/os-release'
    Assert-Equal ([IO.File]::ReadAllText("$root/usr/lib/os-release")) "ID=smoke`n" '/usr/lib/os-release'
} finally {
    Remove-Item -Recurse -Force -LiteralPath $work
}
Write-Host 'The Windows smoke test passed'

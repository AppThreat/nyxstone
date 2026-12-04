# Builds the static LLVM 20 libraries for the Windows wheels into $env:NYXSTONE_LLVM_PREFIX (default C:\llvm), with the
# MSVC compiler and the DLL runtime that CPython uses. ci/build-llvm.sh does the work, in Git Bash; this script sets up
# the Visual Studio environment first.
#
# The official Windows archive is not used: it mixes libraries built against the static and the DLL runtime, which the
# linker rejects (see build-llvm.sh).
#
# Environment:
#   NYXSTONE_LLVM_PREFIX  install prefix, default C:\llvm
#   NYXSTONE_LLVM_CACHE   directory that keeps the finished build between runs (optional)
$ErrorActionPreference = "Stop"
$prefix = if ($env:NYXSTONE_LLVM_PREFIX) { $env:NYXSTONE_LLVM_PREFIX } else { "C:\llvm" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "no Visual Studio with the C++ x64 tools" }
$vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
# Take over the environment that vcvars64.bat sets up.
cmd /c "`"$vcvars`" >nul && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) }
}

$env:NYXSTONE_LLVM_PREFIX = $prefix
$env:NYXSTONE_LLVM_TAG = "windows-x64"
$script = (Join-Path $PSScriptRoot "build-llvm.sh") -replace '\\', '/'
$bash = "C:\Program Files\Git\bin\bash.exe"
& $bash -c "sh '$script'"
if ($LASTEXITCODE -ne 0) { throw "build-llvm.sh failed" }
Get-Content (Join-Path $prefix "VERSION")

# Downloads the official LLVM 18 release for Windows (MSVC, Release, /MD) and unpacks the headers and
# the static libraries into $env:NYXSTONE_LLVM_PREFIX (default C:\llvm).
$ErrorActionPreference = "Stop"
$version = "18.1.8"
$name = "clang+llvm-$version-x86_64-pc-windows-msvc"
$sha256 = "22c5907db053026cc2a8ff96d21c0f642a90d24d66c23c6d28ee7b1d572b82e8"
$prefix = if ($env:NYXSTONE_LLVM_PREFIX) { $env:NYXSTONE_LLVM_PREFIX } else { "C:\llvm" }
$cache = if ($env:NYXSTONE_LLVM_CACHE) { $env:NYXSTONE_LLVM_CACHE } else { "" }

$archive = Join-Path $env:TEMP "$name.tar.xz"
if ($cache -and (Test-Path (Join-Path $cache "$name.tar.xz"))) {
    $archive = Join-Path $cache "$name.tar.xz"
} else {
    $url = "https://github.com/llvm/llvm-project/releases/download/llvmorg-$version/$name.tar.xz"
    curl.exe -fsSL --retry 5 --retry-delay 5 -o $archive $url
    if ($LASTEXITCODE -ne 0) { throw "download failed" }
}
$actual = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLower()
if ($actual -ne $sha256) { throw "SHA-256 mismatch: $actual" }

New-Item -ItemType Directory -Force -Path $prefix | Out-Null
# bsdtar ships with Windows 10 and later (C:\Windows\System32\tar.exe) and reads .tar.xz
tar.exe -xf $archive -C $prefix --strip-components=1 `
    "$name/include/llvm" "$name/include/llvm-c" "$name/lib"
if ($LASTEXITCODE -ne 0) { throw "extraction failed" }
Get-ChildItem (Join-Path $prefix "lib") -Filter "LLVM*.lib" | Measure-Object | ForEach-Object { "$($_.Count) LLVM libraries in $prefix\lib" }

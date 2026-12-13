# Author: Roger Jørgensen <rogerj@gmail.com>
# Co-Authored-By: Antigravity (agy) <antigravity@google.com>
#
# Builds the pure-Rust MTC JNI library (libmtc_android.so) for Android arm64-v8a
# and copies it into android-test/app/src/main/jniLibs/arm64-v8a/.

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rustDir = Join-Path $scriptDir "rust-core"
$outDir = Join-Path $scriptDir "app\src\main\jniLibs\arm64-v8a"

$sdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { throw "ANDROID_HOME or ANDROID_SDK_ROOT must be set" }
$ndkRoot = Join-Path $sdkDir "ndk"
if (-not (Test-Path $ndkRoot)) {
    throw "Android NDK not found under $ndkRoot"
}
$ndkVersion = Get-ChildItem $ndkRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
if (-not $ndkVersion) {
    throw "No NDK version directory found under $ndkRoot"
}

$clangBin = Join-Path $ndkVersion.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android26-clang.cmd"
if (-not (Test-Path $clangBin)) {
    throw "NDK clang linker not found at $clangBin"
}

Write-Host "Using NDK linker: $clangBin"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $clangBin
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS = "-C link-arg=-Wl,-z,max-page-size=16384"

$manifest = Join-Path $rustDir "Cargo.toml"
$toolchains = (& rustup toolchain list) -join "`n"
if ($toolchains -match "stable-x86_64-pc-windows-gnu") {
    & cargo +stable-x86_64-pc-windows-gnu build --manifest-path $manifest --target aarch64-linux-android --release
} else {
    & cargo build --manifest-path $manifest --target aarch64-linux-android --release
}
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$soSrc = Join-Path $rustDir "target\aarch64-linux-android\release\libmtc_android.so"
$soDst = Join-Path $outDir "libmtc_android.so"
Copy-Item -Path $soSrc -Destination $soDst -Force
$sizeKB = [math]::Round((Get-Item $soDst).Length / 1KB, 1)
Write-Host "Built $soDst ($sizeKB KB)"

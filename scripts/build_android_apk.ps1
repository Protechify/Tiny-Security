$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$AndroidProject = Join-Path $ProjectRoot 'mobile\android'
$Wrapper = Join-Path $AndroidProject 'gradlew.bat'
$Java = Get-Command java.exe -ErrorAction SilentlyContinue
if (-not $Java) {
    $JavaCandidates = @(
        $(if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\java.exe' }),
        $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'Android\Android Studio\jbr\bin\java.exe' }),
        $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Programs\Android Studio\jbr\bin\java.exe' })
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    if ($JavaCandidates.Count -gt 0) {
        $env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $JavaCandidates[0])
        $env:PATH = (Join-Path $env:JAVA_HOME 'bin') + ';' + $env:PATH
        $Java = Get-Command java.exe -ErrorAction SilentlyContinue
    }
}
$Sdk = $env:ANDROID_HOME
if (-not $Sdk) { $Sdk = $env:ANDROID_SDK_ROOT }
if (-not $Sdk -and $env:LOCALAPPDATA) { $Sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
if ($Sdk -and (Test-Path -LiteralPath $Sdk)) {
    $env:ANDROID_HOME = $Sdk
    $env:ANDROID_SDK_ROOT = $Sdk
}
$Gradle = if (Test-Path -LiteralPath $Wrapper) { $Wrapper } else { (Get-Command gradle -ErrorAction SilentlyContinue).Source }

if (-not $Java) { throw 'JDK 17 or newer is required. Install Android Studio with its JDK, or install a JDK and add java.exe to PATH.' }
if (-not $Gradle) { throw 'Gradle 8.13 is required. Generate the project wrapper in Android Studio or install Gradle 8.13 and add it to PATH.' }
if (-not ($env:ANDROID_HOME -or $env:ANDROID_SDK_ROOT)) { throw 'Android SDK was not found. Install Android SDK 36 in Android Studio or set ANDROID_HOME or ANDROID_SDK_ROOT.' }

Push-Location $AndroidProject
try {
    if ($Gradle -eq $Wrapper) {
        & $Gradle :app:assembleDebug
    } else {
        & $Gradle -p $AndroidProject :app:assembleDebug
    }
    if ($LASTEXITCODE -ne 0) { throw "Android build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$BuiltApk = Join-Path $AndroidProject 'app\build\outputs\apk\debug\app-debug.apk'
if (-not (Test-Path -LiteralPath $BuiltApk)) { throw "Build completed but the APK was not found at $BuiltApk" }
$ReleaseDirectory = Join-Path $AndroidProject 'releases'
New-Item -ItemType Directory -Force -Path $ReleaseDirectory | Out-Null
$Destination = Join-Path $ReleaseDirectory 'TinyMagiqSecurityCheck-android-debug.apk'
Copy-Item -LiteralPath $BuiltApk -Destination $Destination -Force
Write-Host "Built test APK: $Destination"

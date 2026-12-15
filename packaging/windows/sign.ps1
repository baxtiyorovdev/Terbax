param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,
    [Parameter(Mandatory = $true)]
    [string]$PfxPath,
    [Parameter(Mandatory = $true)]
    [string]$Password,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$FallbackTimestampUrl = "http://timestamp.sectigo.com",
    [string]$Description = "Terbax",
    [string]$DescriptionUrl = "https://github.com/baxtiyorovdev/Terbax"
)

$ErrorActionPreference = "Stop"

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $kitRoots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )

    foreach ($root in $kitRoots) {
        if (-not (Test-Path -LiteralPath $root)) {
            continue
        }
        $candidates = Get-ChildItem -Path $root -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object {
                @(
                    (Join-Path $_.FullName "x64\signtool.exe"),
                    (Join-Path $_.FullName "arm64\signtool.exe"),
                    (Join-Path $_.FullName "x86\signtool.exe")
                )
            } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }

        if ($candidates) {
            return $candidates | Select-Object -First 1
        }
    }

    throw "signtool.exe not found. Install the Windows 10/11 SDK."
}

if (-not (Test-Path -LiteralPath $PfxPath -PathType Leaf)) {
    throw "PFX certificate not found: $PfxPath"
}

$signtool = Find-SignTool
Write-Host "Using signtool: $signtool"

$timestampServers = @($TimestampUrl)
if ($FallbackTimestampUrl -and ($FallbackTimestampUrl -ne $TimestampUrl)) {
    $timestampServers += $FallbackTimestampUrl
}

foreach ($file in $Files) {
    $resolved = (Resolve-Path -LiteralPath $file).Path
    $signed = $false

    foreach ($ts in $timestampServers) {
        Write-Host "Signing $resolved (TSA: $ts)..."
        & $signtool sign `
            /fd SHA256 `
            /f $PfxPath `
            /p $Password `
            /d $Description `
            /du $DescriptionUrl `
            /tr $ts `
            /td SHA256 `
            $resolved

        if ($LASTEXITCODE -eq 0) {
            $signed = $true
            break
        }
        Write-Warning "signtool failed with TSA $ts (exit $LASTEXITCODE); trying fallback if available..."
    }

    if (-not $signed) {
        throw "Failed to sign $resolved with all configured timestamp servers."
    }

    $sig = Get-AuthenticodeSignature -FilePath $resolved
    if ($sig.Status -eq "Valid") {
        Write-Host "Verified trusted signature on $resolved (Signer: $($sig.SignerCertificate.Subject))"
    }
    elseif ($sig.Status -eq "UnknownError" -and $sig.SignerCertificate) {
        # Self-signed or private-CA certs are cryptographically intact even when their root
        # is not installed on the build runner.
        Write-Host "Signed $resolved with untrusted/self-signed root (Signer: $($sig.SignerCertificate.Subject), StatusMessage: $($sig.StatusMessage))"
    }
    else {
        throw "Signature verification failed for ${resolved}: Status=$($sig.Status), Message=$($sig.StatusMessage)"
    }
}

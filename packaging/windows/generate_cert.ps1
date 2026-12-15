param(
    [string]$Subject = "CN=Terbax, O=Terbax, C=US",
    [int]$ValidYears = 3,
    [string]$OutputDir = "packaging/certs/windows",
    [string]$Password = "",
    [switch]$KeepInStore
)

$ErrorActionPreference = "Stop"

if (-not $Password) {
    $secureInput = Read-Host -AsSecureString "Enter password to protect terbax-codesign.pfx"
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureInput)
    try {
        $Password = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

if (-not $Password) {
    throw "A non-empty PFX password is required."
}

$securePassword = ConvertTo-SecureString -String $Password -Force -AsPlainText

$outPath = [System.IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $outPath | Out-Null

$notAfter = (Get-Date).AddYears($ValidYears)
$cert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject $Subject `
    -KeyAlgorithm RSA `
    -KeyLength 4096 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -NotAfter $notAfter

$pfxPath = Join-Path $outPath "terbax-codesign.pfx"
$cerPath = Join-Path $outPath "terbax-codesign.cer"

try {
    Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $securePassword | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null
}
finally {
    if (-not $KeepInStore) {
        Remove-Item -Path $cert.PSPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Generated Windows self-signed Authenticode certificate:"
Write-Host "  Private PFX : $pfxPath"
Write-Host "  Public CER  : $cerPath"
Write-Host "  Thumbprint  : $($cert.Thumbprint)"
Write-Host "  Valid until : $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host ""
Write-Host "Next steps for GitHub Actions secrets:"
Write-Host "  1. Base64-encode the PFX (PowerShell):"
Write-Host "     [Convert]::ToBase64String([IO.File]::ReadAllBytes('$pfxPath')) | Set-Clipboard"
Write-Host "  2. Set repository secrets in GitHub -> Settings -> Secrets and variables -> Actions:"
Write-Host "     - WINDOWS_CERT_PFX_BASE64 : (paste clipboard contents)"
Write-Host "     - WINDOWS_CERT_PASSWORD   : (your chosen PFX password)"
Write-Host ""
Write-Host "Note: Self-signed certificates are great for development/internal distribution."
Write-Host "Users can trust '$cerPath' in Local Machine -> Trusted Root & Trusted Publishers."
Write-Host "For public Windows SmartScreen trust without warnings, use a CA-issued code signing cert."

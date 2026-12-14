param(
    [Parameter(Mandatory = $true)]
    [string]$IconsDir,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

$ErrorActionPreference = "Stop"

$sizes = @(16, 32, 48, 64, 128, 256)
$images = @()

foreach ($size in $sizes) {
    $pngPath = Join-Path $IconsDir "terbax-$size.png"
    if (-not (Test-Path -LiteralPath $pngPath -PathType Leaf)) {
        throw "Missing icon PNG: $pngPath"
    }
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $pngPath).Path)
    $images += [PSCustomObject]@{
        Size  = $size
        Bytes = $bytes
    }
}

$outFullPath = [System.IO.Path]::GetFullPath($OutputPath)
$outDir = [System.IO.Path]::GetDirectoryName($outFullPath)
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
try {
    # ICONDIR header: Reserved (0), Type (1 = ICO), Count
    $bw.Write([UInt16]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]$images.Count)

    [UInt32]$offset = 6 + (16 * $images.Count)
    foreach ($img in $images) {
        [byte]$dim = if ($img.Size -ge 256) { 0 } else { [byte]$img.Size }
        # ICONDIRENTRY: Width, Height, ColorCount, Reserved, Planes, BitCount, BytesInRes, ImageOffset
        $bw.Write($dim)
        $bw.Write($dim)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([UInt16]1)
        $bw.Write([UInt16]32)
        $bw.Write([UInt32]$img.Bytes.Length)
        $bw.Write($offset)
        $offset += [UInt32]$img.Bytes.Length
    }

    foreach ($img in $images) {
        $bw.Write($img.Bytes)
    }

    [System.IO.File]::WriteAllBytes($outFullPath, $ms.ToArray())
}
finally {
    $bw.Dispose()
    $ms.Dispose()
}

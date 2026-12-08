<#
.SYNOPSIS
Download third-party model weights from their official Hugging Face repos into .\models
and verify SHA-256.
Weights are NOT part of this repository; each keeps its own licence (see MODELS.md).
Pass -WithReranker to also fetch the optional KaLM reranker.
#>
[CmdletBinding()]
param(
    [switch]$WithReranker,
    [string]$Dest = ""
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Dest)) {
    if (-not [string]::IsNullOrWhiteSpace($env:AUGMEM_MODELS)) {
        $Dest = $env:AUGMEM_MODELS
    } else {
        $Dest = Join-Path $Root "models"
    }
}
$Hf = if (-not [string]::IsNullOrWhiteSpace($env:AUGMEM_HF_BASE)) { $env:AUGMEM_HF_BASE } else { "https://huggingface.co" }
$Hf = $Hf.Trim().TrimEnd('/')
$hfUri = $null
if (-not [Uri]::TryCreate($Hf, [UriKind]::Absolute, [ref]$hfUri) -or $hfUri.Scheme -ne "https") {
    throw "AUGMEM_HF_BASE must be an https:// URL: $Hf"
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-Sha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Expected,
        [Parameter(Mandatory = $true)][string]$Path
    )
    if ($Expected.Trim() -notmatch '^[0-9a-fA-F]{64}$') {
        return $false
    }
    if ((Test-IsReparsePoint -Path $Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return ($actual -eq $Expected.Trim().ToLowerInvariant())
}

function Get-VerifiedModelFile {
    param(
        [Parameter(Mandatory = $true)][string]$Repo,
        [Parameter(Mandatory = $true)][string]$Revision,
        [Parameter(Mandatory = $true)][string]$File,
        [Parameter(Mandatory = $true)][string]$OutPath,
        [Parameter(Mandatory = $true)][string]$Sha256
    )
    if (Test-IsReparsePoint -Path $OutPath) {
        throw "Refusing to write model file through symlink/reparse point: $OutPath"
    }
    $parent = Split-Path -Parent $OutPath
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    if (Test-Sha256 -Expected $Sha256 -Path $OutPath) {
        Write-Host "ok   $OutPath"
        return
    }
    Write-Host "get  $Repo/$File@$Revision"
    $part = "$OutPath.part.$([Guid]::NewGuid().ToString('N'))"
    $url = "$Hf/$Repo/resolve/$Revision/$File"
    $ProgressPreference = "SilentlyContinue"
    try {
        Invoke-WebRequest -Uri $url -OutFile $part -UseBasicParsing -MaximumRedirection 10
        if (-not (Test-Sha256 -Expected $Sha256 -Path $part)) {
            throw "SHA-256 mismatch for $File"
        }
        if (Test-IsReparsePoint -Path $OutPath) {
            throw "Refusing to write model file through symlink/reparse point: $OutPath"
        }
        Move-Item -LiteralPath $part -Destination $OutPath -Force
    } finally {
        if (Test-Path -LiteralPath $part) {
            Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        }
    }
}

# nomic-embed-text-v1.5 (Apache-2.0) - required dense encoder
$NomicRepo = "nomic-ai/nomic-embed-text-v1.5"
$NomicRev = "e9b6763023c676ca8431644204f50c2b100d9aab"
Get-VerifiedModelFile -Repo $NomicRepo -Revision $NomicRev -File "model.safetensors" `
    -OutPath (Join-Path $Dest "nomic-embed-text-v1.5\model.safetensors") `
    -Sha256 "9e7d262b1fe5ea350782829496efa831901b77486bbde1cea54a4c822d010d5c"
Get-VerifiedModelFile -Repo $NomicRepo -Revision $NomicRev -File "tokenizer.json" `
    -OutPath (Join-Path $Dest "nomic-embed-text-v1.5\tokenizer.json") `
    -Sha256 "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66"

if ($WithReranker) {
    # KaLM-Reranker-V1-Nano: card says Apache-2.0, but it is fine-tuned from google/t5gemma-2-270m-270m,
    # which is under the Gemma Terms of Use. Read MODELS.md before using it commercially.
    $KalmRepo = "KaLM-Embedding/KaLM-Reranker-V1-Nano"
    $KalmRev = "69f2cafc1675b076f9c9e478317b3dff02569565"
    Get-VerifiedModelFile -Repo $KalmRepo -Revision $KalmRev -File "model.safetensors" `
        -OutPath (Join-Path $Dest "kalm-reranker-v1-nano\model.safetensors") `
        -Sha256 "98078ef7b21ec1ee82afa1b5cbdb3923d9548d5f3bed78d290b605c65cc3f49d"
    Get-VerifiedModelFile -Repo $KalmRepo -Revision $KalmRev -File "tokenizer.json" `
        -OutPath (Join-Path $Dest "kalm-reranker-v1-nano\tokenizer.json") `
        -Sha256 "f5b325224482ec441ec5fbe2a5ac08c3758e0f9605f6e54368e31f736fcfb01d"
    Get-VerifiedModelFile -Repo $KalmRepo -Revision $KalmRev -File "config.json" `
        -OutPath (Join-Path $Dest "kalm-reranker-v1-nano\config.json") `
        -Sha256 "75926d34f90b64a3119e62535211bcd2305e8ea0ae4339773cb20dc84c8991d4"
    Get-VerifiedModelFile -Repo $KalmRepo -Revision $KalmRev -File "tokenizer_config.json" `
        -OutPath (Join-Path $Dest "kalm-reranker-v1-nano\tokenizer_config.json") `
        -Sha256 "91605e4321058aa54733deaab787f60ea6a71a64906bd871fe6973216e6001f3"
}

Write-Host "models in $Dest"

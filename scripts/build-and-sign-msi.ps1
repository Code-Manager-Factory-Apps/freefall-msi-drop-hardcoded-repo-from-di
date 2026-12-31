[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutDir,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$Version = "0.6.0"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-FileSha256Lower {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) {
            return $found.FullName
        }
    }
    throw "signtool.exe was not found on PATH or in Windows Kits 10."
}

function Invoke-SignToolWithTimestamp {
    param(
        [Parameter(Mandatory = $true)][string]$SignTool,
        [Parameter(Mandatory = $true)][string]$Thumbprint,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $tsaServers = @(
        "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com",
        "http://tsa.starfieldtech.com"
    )
    $lastError = $null
    foreach ($tsa in $tsaServers) {
        Write-Host "Signing '$TargetPath' with TSA '$tsa'..."
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = & $SignTool sign /fd SHA256 /sha1 $Thumbprint /tr $tsa /td SHA256 /d $Description $TargetPath 2>&1
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        $exitCode = $LASTEXITCODE
        if ($exitCode -eq 0) {
            Write-Host "Signed '$TargetPath' successfully."
            return $tsa
        }
        $lastError = "signtool failed (exit $exitCode) with TSA '$tsa': $($output -join "`n")"
        Write-Warning $lastError
    }
    throw "Failed to sign '$TargetPath' with all timestamp servers. Last error: $lastError"
}

function Ensure-Wix502 {
    $wixCmd = Get-Command "wix" -ErrorAction SilentlyContinue
    if ($wixCmd) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $verOut = (& $wixCmd.Source --version 2>&1) -join "`n"
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -eq 0 -and $verOut -match "5\.0\.2") {
            return $wixCmd.Source
        }
        Write-Host "Existing wix version ('$verOut') is not 5.0.2; installing wix 5.0.2..."
    } else {
        Write-Host "wix CLI not found; installing global dotnet tool wix 5.0.2..."
    }

    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & dotnet tool install --global wix --version 5.0.2 2>&1 | Out-Host
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($LASTEXITCODE -ne 0) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & dotnet tool update --global wix --version 5.0.2 2>&1 | Out-Host
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install WiX 5.0.2 via dotnet tool."
        }
    }

    $wixCmd = Get-Command "wix" -ErrorAction SilentlyContinue
    if (-not $wixCmd) {
        $dotnetTools = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
        if (Test-Path -LiteralPath $dotnetTools) {
            return $dotnetTools
        }
        throw "WiX 5.0.2 was installed but wix.exe could not be located."
    }
    return $wixCmd.Source
}

function Export-CertPem {
    param(
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [Parameter(Mandatory = $true)][string]$PemPath
    )
    $b64 = [System.Convert]::ToBase64String($Cert.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    $normalized = ($b64 -replace "`r`n", "`n").TrimEnd()
    $pemContent = "-----BEGIN CERTIFICATE-----`n$normalized`n-----END CERTIFICATE-----`n"
    Write-Utf8NoBom -Path $PemPath -Content $pemContent
}

function Get-CertPrivateKeyInfo {
    param(
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert
    )
    $info = [ordered]@{
        kind          = "unknown"
        key_name      = $null
        unique_name   = $null
        provider_name = $null
        machine_key   = $false
    }
    $rsa = $null
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
        if ($rsa -is [System.Security.Cryptography.RSACng]) {
            $info.kind = "cng"
            $info.key_name = $rsa.Key.KeyName
            $info.unique_name = $rsa.Key.UniqueName
            $info.provider_name = $rsa.Key.Provider.Provider
            $info.machine_key = [bool]$rsa.Key.IsMachineKey
        } elseif ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $info.kind = "capi"
            $info.key_name = $rsa.CspKeyContainerInfo.KeyContainerName
            $info.unique_name = $rsa.CspKeyContainerInfo.UniqueKeyContainerName
            $info.provider_name = $rsa.CspKeyContainerInfo.ProviderName
            $info.machine_key = [bool]$rsa.CspKeyContainerInfo.MachineKeyStore
        }
    } finally {
        if ($rsa) {
            $rsa.Dispose()
        }
    }
    return $info
}

function Test-PrivateKeyPresent {
    param(
        [Parameter(Mandatory = $true)]$KeyInfo
    )
    if ($KeyInfo.kind -eq "cng" -and $KeyInfo.key_name -and $KeyInfo.provider_name) {
        $provider = [System.Security.Cryptography.CngProvider]::new($KeyInfo.provider_name)
        $openOpts = if ($KeyInfo.machine_key) {
            [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
        } else {
            [System.Security.Cryptography.CngKeyOpenOptions]::UserKey
        }
        if ([System.Security.Cryptography.CngKey]::Exists($KeyInfo.key_name, $provider, $openOpts)) {
            return $true
        }
        if ($KeyInfo.unique_name -and $env:APPDATA) {
            $cngDir = Join-Path $env:APPDATA "Microsoft\Crypto\Keys"
            if (Test-Path -LiteralPath $cngDir) {
                $matched = @(Get-ChildItem -Path $cngDir -Filter $KeyInfo.unique_name -File -Recurse -ErrorAction SilentlyContinue)
                if ($matched.Count -gt 0) {
                    return $true
                }
            }
        }
        return $false
    }

    if ($KeyInfo.kind -eq "capi" -and $KeyInfo.unique_name -and $env:APPDATA) {
        $rsaDir = Join-Path $env:APPDATA "Microsoft\Crypto\RSA"
        if (Test-Path -LiteralPath $rsaDir) {
            $matched = @(Get-ChildItem -Path $rsaDir -Filter $KeyInfo.unique_name -File -Recurse -ErrorAction SilentlyContinue)
            if ($matched.Count -gt 0) {
                return $true
            }
        }
        return $false
    }

    throw "SECURITY FAILURE: Unable to identify ephemeral private key container type ($($KeyInfo.kind)) for removal verification."
}

function Remove-CertPrivateKeyMaterial {
    param(
        [Parameter(Mandatory = $true)]$KeyInfo
    )
    if ($KeyInfo.kind -eq "cng" -and $KeyInfo.key_name -and $KeyInfo.provider_name) {
        $provider = [System.Security.Cryptography.CngProvider]::new($KeyInfo.provider_name)
        $openOpts = if ($KeyInfo.machine_key) {
            [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
        } else {
            [System.Security.Cryptography.CngKeyOpenOptions]::UserKey
        }
        if ([System.Security.Cryptography.CngKey]::Exists($KeyInfo.key_name, $provider, $openOpts)) {
            $cngKey = $null
            try {
                $cngKey = [System.Security.Cryptography.CngKey]::Open($KeyInfo.key_name, $provider, $openOpts)
                $cngKey.Delete()
            } catch {
                $previousErrorActionPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    & certutil -user -delkey -csp $KeyInfo.provider_name $KeyInfo.key_name 2>&1 | Out-Null
                } finally {
                    $ErrorActionPreference = $previousErrorActionPreference
                }
            } finally {
                if ($cngKey) {
                    $cngKey.Dispose()
                }
            }
        }
    } elseif ($KeyInfo.kind -eq "capi" -and $KeyInfo.key_name) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            if ($KeyInfo.provider_name) {
                & certutil -user -delkey -csp $KeyInfo.provider_name $KeyInfo.key_name 2>&1 | Out-Null
            } else {
                & certutil -user -delkey $KeyInfo.key_name 2>&1 | Out-Null
            }
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
    }
}

if (-not (Test-Path -LiteralPath $UpstreamDir)) {
    throw "UpstreamDir does not exist: $UpstreamDir"
}
$UpstreamDirResolved = (Resolve-Path -LiteralPath $UpstreamDir).Path

# Idempotent OutDir creation
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}
$OutDirResolved = (Resolve-Path -LiteralPath $OutDir).Path

# Locate upstream build-msi.ps1 without modifying it
$buildMsiCandidates = @(
    (Join-Path $UpstreamDirResolved "clients\windows\packaging\build-msi.ps1"),
    (Join-Path $UpstreamDirResolved "packaging\windows\build-msi.ps1"),
    (Join-Path $UpstreamDirResolved "build-msi.ps1")
)
$buildMsiPath = $buildMsiCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $buildMsiPath) {
    $foundBuild = Get-ChildItem -Path $UpstreamDirResolved -Filter "build-msi.ps1" -File -Recurse | Select-Object -First 1
    if ($foundBuild) {
        $buildMsiPath = $foundBuild.FullName
    }
}
if (-not $buildMsiPath) {
    throw "Could not locate upstream build-msi.ps1 inside '$UpstreamDirResolved'."
}

Write-Host "Running upstream build-msi.ps1 unmodified: $buildMsiPath"
Push-Location $UpstreamDirResolved
try {
    $cmdInfo = Get-Command $buildMsiPath
    $global:LASTEXITCODE = 0
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $buildMsiPath -HostPython python -Version $Version
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Upstream build-msi.ps1 exited with code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

# Locate staged freefall-windows.exe
$exeCandidates = @(
    (Join-Path $UpstreamDirResolved "clients\windows\packaging\out\stage\bin\freefall-windows.exe"),
    (Join-Path $UpstreamDirResolved "packaging\windows\stage\bin\freefall-windows.exe"),
    (Join-Path $UpstreamDirResolved "stage\bin\freefall-windows.exe")
)
$clientExePath = $exeCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $clientExePath) {
    $foundExe = Get-ChildItem -Path $UpstreamDirResolved -Filter "freefall-windows.exe" -File -Recurse |
        Where-Object { $_.FullName -match '[\\/]stage[\\/]bin[\\/]' } |
        Select-Object -First 1
    if ($foundExe) {
        $clientExePath = $foundExe.FullName
    }
}
if (-not $clientExePath) {
    throw "Could not locate staged bin/freefall-windows.exe under '$UpstreamDirResolved'."
}

$binDir = Split-Path -Parent $clientExePath
$stageDir = Split-Path -Parent $binDir

# Record pre-sign stage manifest
$presignFiles = @()
$stageItems = Get-ChildItem -Path $stageDir -File -Recurse | Sort-Object FullName
foreach ($item in $stageItems) {
    $rel = $item.FullName.Substring($stageDir.Length).TrimStart('\', '/').Replace('\', '/')
    $presignFiles += [ordered]@{
        path       = $rel
        size_bytes = [int64]$item.Length
        sha256     = (Get-FileSha256Lower -Path $item.FullName)
    }
}
$presignManifest = [ordered]@{
    generated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    stage_dir        = $stageDir
    file_count       = $presignFiles.Count
    files            = $presignFiles
}
$presignManifestPath = Join-Path $OutDirResolved "stage-manifest-presign.json"
Write-Utf8NoBom -Path $presignManifestPath -Content ($presignManifest | ConvertTo-Json -Depth 6)

$signTool = Find-SignTool
$packagingOut = Join-Path (Split-Path -Parent $buildMsiPath) 'out'
$licenseRtf = Join-Path $packagingOut 'license.rtf'
if (-not (Test-Path -LiteralPath $licenseRtf -PathType Leaf)) {
    throw "Upstream license file was not found: '$licenseRtf'."
}
$bundledWix = Join-Path $packagingOut 'tools\wix-5.0.2\wix.exe'
if (Test-Path -LiteralPath $bundledWix -PathType Leaf) {
    $wixExe = $bundledWix
} else {
    $wixExe = Ensure-Wix502
}
$previousErrorActionPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $wixVersionOut = ((& $wixExe --version 2>&1) -join " ").Trim()
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($LASTEXITCODE -ne 0) {
    throw "Unable to read WiX version (exit code $LASTEXITCODE): $wixVersionOut"
}

$certSubject = "CN=Freefall v$Version Self-Signed"
$cert = $null
$certKeyInfo = $null
$privateKeyPurged = $false
$buildSucceeded = $false
$meta = $null
$metaPath = Join-Path $OutDirResolved "build-sign-meta.json"
$outMsiPath = Join-Path $OutDirResolved "Freefall-windows-x64.msi"
$cerPath = Join-Path $OutDirResolved "Freefall-v$Version-SelfSigned.cer"
$pemPath = Join-Path $OutDirResolved "Freefall-v$Version-SelfSigned.pem"

try {
    Write-Host "Creating ephemeral self-signed code-signing certificate ($certSubject)..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $certSubject `
        -FriendlyName "Freefall v$Version Self-Signed" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -KeyExportPolicy NonExportable `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(2)

    $certKeyInfo = Get-CertPrivateKeyInfo -Cert $cert
    if ($certKeyInfo.kind -eq "unknown" -or -not $certKeyInfo.key_name) {
        throw "SECURITY FAILURE: Could not capture ephemeral private key container metadata for purge verification."
    }

    Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null
    Export-CertPem -Cert $cert -PemPath $pemPath

    # Sign stage/bin/freefall-windows.exe before repacking MSI
    $exeTsa = Invoke-SignToolWithTimestamp `
        -SignTool $signTool `
        -Thumbprint $cert.Thumbprint `
        -TargetPath $clientExePath `
        -Description "Freefall v$Version"

    # Repack MSI with WiX 5.0.2
    $wxsDir = Split-Path -Parent $buildMsiPath
    $wxsFiles = @(Get-ChildItem -Path $wxsDir -Filter "*.wxs" -File)
    if ($wxsFiles.Count -eq 0) {
        $wxsFiles = @(Get-ChildItem -Path $UpstreamDirResolved -Filter "*.wxs" -File -Recurse)
    }
    if ($wxsFiles.Count -eq 0) {
        throw "No .wxs source files found under '$UpstreamDirResolved' to repack MSI."
    }

    Push-Location $packagingOut
    try {
        Write-Host "Ensuring WiX UI extension WixToolset.UI.wixext/5.0.2 is installed..."
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $wixExe extension add "WixToolset.UI.wixext/5.0.2" 2>&1 | Out-Host
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "WiX UI extension install failed with exit code $LASTEXITCODE."
        }

        $wixArgs = @(
            "build"
            $wxsFiles[0].FullName
            "-arch", "x64",
            "-ext", "WixToolset.UI.wixext/5.0.2",
            "-d", "Version=$Version",
            "-d", "StageDir=$stageDir",
            "-d", "LicenseRtf=$licenseRtf",
            "-o", $outMsiPath
        )
        Write-Host "Repacking MSI with WiX 5.0.2 -> $outMsiPath"
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $wixExe @wixArgs 2>&1 | Out-Host
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "WiX build failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
    if (-not (Test-Path -LiteralPath $outMsiPath)) {
        throw "WiX build completed but '$outMsiPath' was not created."
    }

    # Sign the repacked MSI
    $msiTsa = Invoke-SignToolWithTimestamp `
        -SignTool $signTool `
        -Thumbprint $cert.Thumbprint `
        -TargetPath $outMsiPath `
        -Description "Freefall v$Version Installer"

    # Run upstream check_msi.py and check-msi.ps1 if present
    $checkMsiPy = Get-ChildItem -Path $UpstreamDirResolved -Filter "check_msi.py" -File -Recurse | Select-Object -First 1
    if ($checkMsiPy) {
        Write-Host "Running upstream check_msi.py: $($checkMsiPy.FullName)"
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & python -I $checkMsiPy.FullName tables $outMsiPath 2>&1 | Out-Host
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Upstream check_msi.py failed with exit code $LASTEXITCODE."
        }
    } else {
        Write-Warning "Upstream check_msi.py not found under '$UpstreamDirResolved'."
    }

    $checkMsiPs1 = Get-ChildItem -Path $UpstreamDirResolved -Filter "check-msi.ps1" -File -Recurse | Select-Object -First 1
    if ($checkMsiPs1) {
        Write-Host "Running upstream check-msi.ps1: $($checkMsiPs1.FullName)"
        $checkParams = (Get-Command $checkMsiPs1.FullName).Parameters
        $global:LASTEXITCODE = 0
        if (-not $checkParams.ContainsKey("Msi") -or -not $checkParams.ContainsKey("Version")) {
            throw "Upstream check-msi.ps1 does not expose the expected Msi and Version parameters."
        }
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $checkMsiPs1.FullName -Msi $outMsiPath -Version $Version
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Upstream check-msi.ps1 failed with exit code $LASTEXITCODE."
        }
    } else {
        Write-Warning "Upstream check-msi.ps1 not found under '$UpstreamDirResolved'."
    }

    $meta = [ordered]@{
        built_at_utc       = (Get-Date).ToUniversalTime().ToString("o")
        version            = $Version
        upstream_dir       = $UpstreamDirResolved
        out_dir            = $OutDirResolved
        msi_path           = $outMsiPath
        msi_filename       = (Split-Path -Leaf $outMsiPath)
        msi_size_bytes     = [int64](Get-Item -LiteralPath $outMsiPath).Length
        msi_sha256         = (Get-FileSha256Lower -Path $outMsiPath)
        client_exe_path    = $clientExePath
        client_exe_sha256  = (Get-FileSha256Lower -Path $clientExePath)
        cert_thumbprint    = $cert.Thumbprint
        cert_subject       = $certSubject
        cer_path           = $cerPath
        pem_path           = $pemPath
        wix_version        = $wixVersionOut
        timestamp_url_exe  = $exeTsa
        timestamp_url_msi  = $msiTsa
        private_key_purged = $false
    }
    $buildSucceeded = $true
} finally {
    if ($cert -and $cert.Thumbprint) {
        $certStoreItem = "Cert:\CurrentUser\My\$($cert.Thumbprint)"
        Write-Host "Purging ephemeral signing certificate and private key: $($cert.Thumbprint)"
        if (Test-Path -LiteralPath $certStoreItem) {
            try {
                Remove-Item -LiteralPath $certStoreItem -DeleteKey -Force -ErrorAction Stop
            } catch {
                $previousErrorActionPreference = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    & certutil -delstore -user My $cert.Thumbprint 2>&1 | Out-Null
                } finally {
                    $ErrorActionPreference = $previousErrorActionPreference
                }
            }
        }
        if ($certKeyInfo) {
            Remove-CertPrivateKeyMaterial -KeyInfo $certKeyInfo
        }
        if (Test-Path -LiteralPath $certStoreItem) {
            throw "SECURITY FAILURE: Failed to purge ephemeral signing certificate '$($cert.Thumbprint)' from Cert:\CurrentUser\My."
        }
        if ($certKeyInfo -and (Test-PrivateKeyPresent -KeyInfo $certKeyInfo)) {
            throw "SECURITY FAILURE: Ephemeral private key container '$($certKeyInfo.key_name)' still exists after purge."
        }
        $privateKeyPurged = $true
    }

    $leakedPrivateFiles = @(Get-ChildItem -Path $OutDirResolved -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @(".pfx", ".p12", ".key", ".pvk") })
    if ($leakedPrivateFiles.Count -gt 0) {
        $names = ($leakedPrivateFiles | ForEach-Object { $_.Name }) -join ", "
        throw "SECURITY FAILURE: Private key material found in OutDir: $names"
    }
}

if ($buildSucceeded) {
    if (-not $privateKeyPurged) {
        throw "SECURITY FAILURE: Refusing to write build metadata before private key removal is verified."
    }
    $meta.private_key_purged = $true
    Write-Utf8NoBom -Path $metaPath -Content ($meta | ConvertTo-Json -Depth 6)
}

Write-Host "Build and sign completed cleanly. Private key purged: $privateKeyPurged"

#Requires -Version 7.2

[CmdletBinding(DefaultParameterSetName = 'Probe')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Probe')]
    [ValidateSet('no-reset', 'legacy-reset')]
    [string]$Mode,

    [Parameter(Mandatory, ParameterSetName = 'Probe')]
    [string]$ExpectedImageVersion,

    [Parameter(ParameterSetName = 'Probe')]
    [ValidateRange(1, 20)]
    [int]$LaunchTimeoutMinutes = 10,

    [Parameter(ParameterSetName = 'Probe')]
    [string]$ExtensionProbe,

    [Parameter(Mandatory, ParameterSetName = 'Compare')]
    [switch]$Compare,

    [Parameter(Mandatory)]
    [string]$ReportDirectory
)

$ErrorActionPreference = 'Stop'

function Read-SettingsXml {
    param([string]$Path)

    $document = [System.Xml.XmlDocument]::new()
    $document.Load($Path)
    if ($document.DocumentElement.LocalName -ne 'UserSettings') {
        throw 'Visual Studio did not export a UserSettings document.'
    }
    return ,$document
}

function Get-SettingsFingerprint {
    param([System.Xml.XmlDocument]$Document)

    # Compare export sections, not installation metadata or the raw settings file.
    $sections = $Document.SelectNodes('/UserSettings/*[not(self::ApplicationIdentity or self::ApplicationVersion or self::ToolsOptions)] | /UserSettings/ToolsOptions/*')
    if ($sections.Count -eq 0) {
        throw 'Visual Studio exported no settings sections.'
    }
    foreach ($section in $sections) {
        $identity = @($section.ParentNode.LocalName, $section.LocalName, $section.GetAttribute('name'), $section.GetAttribute('RegisteredName')) |
            Where-Object { $_ }
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($section.OuterXml)
        [pscustomobject]@{
            Section = $identity -join '/'
            SHA256 = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes))
        }
    }
}

function Write-Comparison {
    $results = @{}
    $summary = @('## VS2026 Experimental Instance', '', '| Case | Result | Stage | Legacy reset (s) | Probe (s) |', '| --- | --- | --- | ---: | ---: |')
    foreach ($case in 'no-reset', 'legacy-reset') {
        $path = Join-Path $ReportDirectory "vs-exp-$case/result.json"
        if (!(Test-Path -LiteralPath $path)) {
            $summary += "| $case | missing result | - | - | - |"
            continue
        }
        $result = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $results[$case] = $result
        $summary += "| $case | $($result.Status) | $($result.Stage) | $($result.ResetSeconds) | $($result.ProbeSeconds) |"
    }
    $summary += ''

    $noReset = $results['no-reset']
    $legacy = $results['legacy-reset']
    $sameEnvironment = $noReset.VisualStudioVersion -and $noReset.ImageVersion -eq $legacy.ImageVersion -and
                       $noReset.VisualStudioVersion -eq $legacy.VisualStudioVersion -and $noReset.Test -eq $legacy.Test
    $comparisonValid = $sameEnvironment -and $noReset.Status -eq 'passed' -and $legacy.Status -eq 'passed'
    if (!$comparisonValid) {
        if ($sameEnvironment -and $noReset.Status -eq 'failed' -and $legacy.Status -eq 'passed' -and
            $noReset.Stage -in 'first launch', 'extension integration') {
            $summary += 'The no-reset probe failed while the legacy control passed. This is a potential compatibility regression. Check the no-reset job log and repeat on the same image.'
        } elseif ($sameEnvironment -and $legacy.Stage -eq 'legacy reset') {
            $summary += 'The legacy reset failed, so there is no valid warmed control. Check the no-reset job separately for first-use behavior.'
        } else {
            $summary += 'The comparison is incomplete. Check the reported stage in each job; an export failure is not a first-launch failure.'
        }
    } elseif ($noReset.Test -eq 'extension') {
        $summary += 'The supplied extension probe passed in both cases. This applies only to that probe; exported settings were not compared.'
    } else {
        $difference = @(Compare-Object -ReferenceObject $legacy.Settings -DifferenceObject $noReset.Settings -Property Section, SHA256 -CaseSensitive)
        $delta = [Math]::Round($noReset.ProbeSeconds - $legacy.ProbeSeconds, 1)
        $summary += "Both unattended launches exited and produced or reused an Exp profile. Cold minus warmed launch time: $delta seconds (reset time excluded). This is one sample per case."
        $summary += ''
        if ($difference.Count -eq 0) {
            $summary += 'Exported settings sections match. This does not cover settings that Visual Studio does not export.'
        } else {
            $summary += 'Exported settings differ in the sections below. This is evidence to investigate, not proof an extension or workflow breaks. Export ordering and machine-specific values can also differ.'
            $summary += ''
            $summary += @($difference | Select-Object -ExpandProperty Section -Unique | ForEach-Object { "- $_" })
        }
    }
    $summary | Write-Output
    if ($env:GITHUB_STEP_SUMMARY) {
        $summary | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
    }
    if (!$comparisonValid) {
        throw 'The two probe results are not comparable.'
    }
}

if ($Compare) {
    Write-Comparison
    return
}

function Get-ExpHives {
    Get-ChildItem -LiteralPath $profileRoot -Directory -Filter '18.0*Exp' |
        ForEach-Object { Join-Path $_.FullName 'privateregistry.bin' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
}

function Invoke-ProbeProcess {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [int]$TimeoutSeconds,
        [string]$ExportPath
    )

    if (Get-Process | Where-Object ProcessName -eq 'devenv') {
        throw 'A Visual Studio process is already running; the probe cannot isolate the Exp launch.'
    }

    $startInfo = [System.Diagnostics.ProcessStartInfo]::new($FilePath)
    $startInfo.UseShellExecute = $false
    foreach ($argument in $Arguments) {
        $startInfo.ArgumentList.Add($argument)
    }
    $process = [System.Diagnostics.Process]::Start($startInfo)
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if ($ExportPath) {
            while (!$process.HasExited -and $timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
                if (Test-Path -LiteralPath $ExportPath -PathType Leaf) {
                    try {
                        $document = Read-SettingsXml -Path $ExportPath
                    } catch [System.Xml.XmlException], [System.IO.IOException] {
                        # The export might still be writing the file.
                        Start-Sleep -Milliseconds 500
                        continue
                    }
                    $process.Refresh()
                    if (!$process.HasExited -and (!$process.CloseMainWindow() -or !$process.WaitForExit(30000))) {
                        Write-Warning 'Settings exported, but the export process did not close on request. Stopping the export process.'
                    }
                    return ,$document
                }
                Start-Sleep -Milliseconds 500
            }
        } else {
            $null = $process.WaitForExit($TimeoutSeconds * 1000)
        }
        if (!$process.HasExited) {
            $process.Refresh()
            throw "$([System.IO.Path]::GetFileName($FilePath)) timed out after $TimeoutSeconds seconds (has main window: $($process.MainWindowHandle -ne 0)). A timeout does not identify the cause."
        }
        if ($process.ExitCode -ne 0) {
            throw "$([System.IO.Path]::GetFileName($FilePath)) exited with code $($process.ExitCode)."
        }
        if ($ExportPath) {
            if (!(Test-Path -LiteralPath $ExportPath -PathType Leaf)) {
                throw 'Visual Studio exited without exporting settings.'
            }
            $document = Read-SettingsXml -Path $ExportPath
            return ,$document
        }
    } finally {
        try {
            if (!$process.HasExited) {
                $process.Kill($true)
                if (!$process.WaitForExit(10000)) {
                    throw 'The probe process did not terminate.'
                }
            }
        } finally {
            $process.Dispose()
        }
    }
}

$result = [ordered]@{
    Mode = $Mode
    Test = $ExtensionProbe ? 'extension' : 'settings'
    Status = 'failed'
    Stage = 'preflight'
    ImageVersion = $env:ImageVersion
    VisualStudioVersion = $null
    ResetSeconds = $null
    ProbeSeconds = $null
    Settings = @()
}
$timer = $null
$exportPath = $null
$null = New-Item -Path $ReportDirectory -ItemType Directory -Force

try {
    if (!$IsWindows -or [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
        throw 'The probe requires an x64 Windows runner.'
    }
    if ($env:ImageVersion -ne $ExpectedImageVersion) {
        throw "Wrong runner image. Expected '$ExpectedImageVersion'; got '$env:ImageVersion'. Check rollout and the Set up job log."
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $installation = & $vswhere -latest -products '*' -version '[18.0,19.0)' `
                               -requires Microsoft.VisualStudio.Component.CoreEditor -format json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$installation) {
        throw "vswhere could not find Visual Studio 2026 (exit code $LASTEXITCODE)."
    }
    $devenv = Join-Path $installation.installationPath 'Common7/IDE/devenv.exe'
    if (!(Test-Path -LiteralPath $devenv -PathType Leaf)) {
        throw 'The Visual Studio 2026 installation does not contain devenv.exe.'
    }
    $result.VisualStudioVersion = $installation.installationVersion
    Write-Host "ImageVersion: $env:ImageVersion; Visual Studio: $($result.VisualStudioVersion)"

    $profileRoot = Join-Path $env:LOCALAPPDATA 'Microsoft/VisualStudio'
    if ((Test-Path -LiteralPath $profileRoot) -and @(Get-ChildItem -LiteralPath $profileRoot -Directory -Filter '18.0*Exp').Count -ne 0) {
        $result.Status = 'inconclusive'
        throw 'This runner user already has an Exp profile or leftover Exp files. The first-use test did not run; nothing was deleted.'
    }

    $timeoutSeconds = $LaunchTimeoutMinutes * 60
    if ($Mode -eq 'legacy-reset') {
        $result.Stage = 'legacy reset'
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-ProbeProcess -FilePath $devenv -Arguments @('/RootSuffix', 'Exp', '/ResetSettings', 'General.vssettings', '/Command', 'File.Exit') `
                            -TimeoutSeconds $timeoutSeconds
        $result.ResetSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
        $timer = $null
        if (!(Test-Path -LiteralPath $profileRoot) -or @(Get-ExpHives).Count -ne 1) {
            throw 'The legacy reset did not create a Visual Studio 2026 Exp profile.'
        }
    }

    if ($ExtensionProbe) {
        $result.Stage = 'extension integration'
        $workspace = [System.IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
        $probePath = [System.IO.Path]::GetFullPath($ExtensionProbe, $workspace)
        if ($probePath -notlike "$workspace\*" -or [System.IO.Path]::GetExtension($probePath) -ne '.ps1' -or
            !(Test-Path -LiteralPath $probePath -PathType Leaf)) {
            throw 'Specify an existing trusted repo-relative .ps1 for the extension probe.'
        }
        $env:VS_EXP_DEVENV = $devenv
        $env:VS_EXP_ROOT_SUFFIX = 'Exp'
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-ProbeProcess -FilePath (Join-Path $PSHOME 'pwsh.exe') `
                            -Arguments @('-NoProfile', '-NonInteractive', '-File', $probePath) -TimeoutSeconds $timeoutSeconds
        if (!(Test-Path -LiteralPath $profileRoot) -or @(Get-ExpHives).Count -ne 1) {
            throw 'The extension probe did not leave a Visual Studio 2026 Exp profile.'
        }
        $result.ProbeSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
        $timer = $null
    } else {
        $result.Stage = $Mode -eq 'no-reset' ? 'first launch' : 'warmed launch'
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-ProbeProcess -FilePath $devenv -Arguments @('/RootSuffix', 'Exp', '/Command', 'File.Exit') -TimeoutSeconds $timeoutSeconds
        $result.ProbeSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
        $timer = $null
        if (!(Test-Path -LiteralPath $profileRoot) -or @(Get-ExpHives).Count -ne 1) {
            throw 'Expected exactly one Visual Studio 2026 Experimental Instance private registry file after launch.'
        }

        $result.Stage = 'settings export'
        $exportPath = Join-Path $env:RUNNER_TEMP "vs-$Mode-$([guid]::NewGuid()).vssettings"
        $document = Invoke-ProbeProcess -FilePath $devenv `
                                        -Arguments @('/RootSuffix', 'Exp', '/Command', "Tools.ImportandExportSettings /export:`"$exportPath`"") `
                                        -TimeoutSeconds $timeoutSeconds -ExportPath $exportPath
        $result.Settings = @(Get-SettingsFingerprint -Document $document)
    }
    $result.Stage = 'complete'
    $result.Status = 'passed'
} finally {
    if ($timer) {
        $field = $result.Stage -eq 'legacy reset' ? 'ResetSeconds' : 'ProbeSeconds'
        $result[$field] = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $ReportDirectory 'result.json')
    if ($exportPath -and (Test-Path -LiteralPath $exportPath)) {
        Remove-Item -LiteralPath $exportPath
    }
}

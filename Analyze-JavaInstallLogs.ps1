<#
.SYNOPSIS
    Analyzes Java Runtime Environment (Oracle JRE) installer / MSI verbose logs in a folder.

.DESCRIPTION
    Scans a folder for *.log files (Oracle Java installer MSI verbose logs), extracts
    install start/stop time, product, result, error codes, previously installed Java,
    command line properties and failed custom actions, then outputs one object per log
    and a summary. Results can be exported to CSV.

.EXAMPLE
    .\Analyze-JavaInstallLogs.ps1 -Path 'Z:\Java\Log'

.EXAMPLE
    .\Analyze-JavaInstallLogs.ps1 -Path 'Z:\Java\Log' -Recurse -CsvPath 'C:\Temp\java-report.csv'

.EXAMPLE
    .\Analyze-JavaInstallLogs.ps1 -Path 'Z:\Java\Log' | Where-Object { $_.Result -ne 'Success' }
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [switch]$Recurse,

    [string]$CsvPath,

    [ValidateSet('All', 'FailedOnly')]
    [string]$Filter = 'All'
)

$ErrorActionPreference = 'Stop'

$getChildItemArgs = @{
    Path   = $Path
    Filter = '*.log'
    File   = $true
}
if ($Recurse) { $getChildItemArgs['Recurse'] = $true }
$files = Get-ChildItem @getChildItemArgs
if (-not $files) {
    Write-Warning "No .log files found in '$Path'."
    return
}

function Parse-LogTime {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $Text = ($Text -replace '\s+', ' ').Trim()

    # Header timestamps use the machine's locale, e.g. "2026. 12. 16.  11:17:00" (hu) or
    # "12/16/2026 11:17:00" (en). Try common explicit formats first, then invariant parse.
    $formats = @(
        'yyyy. MM. dd. HH:mm:ss',
        'yyyy. MM. dd HH:mm:ss',
        'yyyy.MM.dd. HH:mm:ss',
        'yyyy.MM.dd HH:mm:ss',
        'M/d/yyyy HH:mm:ss',
        'dd/MM/yyyy HH:mm:ss',
        'yyyy-MM-dd HH:mm:ss'
    )
    foreach ($f in $formats) {
        $dt = [datetime]::MinValue
        if ([datetime]::TryParseExact($Text.Trim(), $f, [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::None, [ref]$dt)) {
            return $dt
        }
    }
    $dt = [datetime]::MinValue
    if ([datetime]::TryParse($Text.Trim(), [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::None, [ref]$dt)) {
        return $dt
    }
    return $null
}

$report = foreach ($file in $files) {
    $lines = [System.IO.File]::ReadAllLines($file.FullName)

    $result = [ordered]@{
        ComputerHint        = $file.BaseName
        File                = $file.FullName
        SizeKB              = [math]::Round($file.Length / 1KB, 1)
        StartTime           = $null
        StopTime            = $null
        DurationSec         = $null
        BuildType           = $null
        MsiEngineVersion    = $null
        ProductName         = $null
        PackageName         = $null
        InstallSilent       = $null
        InstallCfg          = $null
        Result              = 'Unknown'
        ExitCode            = $null
        ErrorStatus         = $null
        ErrorCodeNotes      = $null
        FailedActions       = $null
        ExistingJavaVersion = $null
        ExistingJavaArch    = $null
        ExistingJavaCode    = $null
        JreBefore           = $null
        CommandLine         = $null
        Warnings            = @()
    }

    # --- Header / footer timestamps ---
    $startLine = $lines | Select-String -Pattern '===\s*Verbose logging started:\s*(.+?)\s+Build type:\s*(.+?)\s+Calling process:\s*(.+?)\s*===' |
        Select-Object -First 1
    if ($startLine) {
        $result.StartTime    = Parse-LogTime $startLine.Matches[0].Groups[1].Value
        $result.BuildType    = $startLine.Matches[0].Groups[2].Value
        $result.MsiEngineVersion = $startLine.Matches[0].Groups[3].Value
    }

    $stopLine = $lines | Select-String -Pattern '===\s*Verbose logging stopped:\s*(.+?)\s*===' | Select-Object -First 1
    if ($stopLine) {
        $result.StopTime = Parse-LogTime $stopLine.Matches[0].Groups[1].Value
    }
    if ($result.StartTime -and $result.StopTime) {
        $result.DurationSec = [math]::Round(($result.StopTime - $result.StartTime).TotalSeconds, 1)
    }

    # --- Package / product ---
    if ($m = ($lines | Select-String -Pattern "Package name extracted from package path:\s*'([^']+)'").Matches) {
        $result.PackageName = $m[0].Groups[1].Value
    }
    if ($m = ($lines | Select-String -Pattern 'Product:\s*(.+?)\s*--\s*Installation completed successfully').Matches) {
        $result.ProductName = $m[0].Groups[1].Value
    }
    if (-not $result.ProductName) {
        if ($m = ($lines | Select-String -Pattern 'Product:\s*(.+?)\s*--').Matches) {
            $result.ProductName = $m[0].Groups[1].Value
        }
    }

    # --- Directory / command line (localized property names are avoided) ---
    if ($m = ($lines | Select-String -Pattern 'Command Line:\s*(.+)$').Matches) {
        $result.CommandLine = $m[0].Groups[1].Value.Trim()
        if ($result.CommandLine -match 'INSTALL_SILENT=([^ ]+)') { $result.InstallSilent = $Matches[1] }
        if ($result.CommandLine -match 'INSTALLCFG="?([^" ]+)')  { $result.InstallCfg   = $Matches[1] }
    }

    # --- Previously installed Java (custom action trace) ---
    $detected = $lines | Select-String -Pattern 'Installed Java detected:\s*version=([^;]+);\s*arch=([^;]+);\s*productCode=([^;]+);'
    if ($detected) {
        $g = $detected[-1].Matches[0].Groups
        $result.ExistingJavaVersion = $g[1].Value
        $result.ExistingJavaArch    = $g[2].Value
        $result.ExistingJavaCode    = $g[3].Value
    }
    if ($m = ($lines | Select-String -Pattern 'Property\([SC]\):\s*JRESBEFORE\s*=\s*(.+)$').Matches) {
        $result.JreBefore = $m[0].Groups[1].Value.Trim()
    }

    # --- Errors and failures ---
    $notes = for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match 'Note:\s*1:\s*(\d+)') { [int]$Matches[1] }
    }
    if ($notes) {
        $top = $notes | Group-Object | Sort-Object Count -Descending |
            Select-Object -First 3 | ForEach-Object { '{0}x{1}' -f $_.Count, $_.Name }
        $result.ErrorCodeNotes = $top -join ', '
    }

    $failedActions = @()
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match 'Return value 3\.') {
            $action = $null
            for ($j = $i - 1; $j -ge 0 -and -not $action; $j--) {
                if ($lines[$j] -match '(?:Action start|Doing action)[^:]*:\s*(.+?)\s*$') { $action = $Matches[1] }
            }
            $failedActions += $action
        }
    }
    if ($failedActions) { $result.FailedActions = ($failedActions | Select-Object -Unique) -join ', ' }

    # --- Final status ---
    if ($m = ($lines | Select-String -Pattern 'Installation success or error status:\s*(\d+)').Matches) {
        $result.ErrorStatus = [int]$m[0].Groups[1].Value
    }
    $returns = $lines | Select-String -Pattern 'MainEngineThread is returning\s+(-?\d+)'
    if ($returns) {
        $result.ExitCode = [int]$returns[-1].Matches[0].Groups[1].Value
    }

    $successMsg = $lines | Where-Object { $_ -match 'Installation completed successfully' }
    $failedMsg  = $lines | Where-Object { $_ -match 'Installation operation failed|Installation success or error status' }

    if ($successMsg -and ($result.ExitCode -eq 0 -or $null -eq $result.ExitCode)) {
        $result.Result = 'Success'
    }
    elseif ($failedMsg -or $failedActions.Count -gt 0 -or ($result.ExitCode -and $result.ExitCode -ne 0 -and $result.ExitCode -ne 3010)) {
        $result.Result = 'Failed'
    }

    # Exit code hint
    $exitCodeHints = @{
        0    = $null
        3010 = 'Reboot required'
        1603 = 'Fatal error during installation'
        1605 = 'Product not installed (uninstall attempted)'
        1618 = 'Another installation already in progress'
        1638 = 'Another version already installed'
    }
    $codeHint = $exitCodeHints[[int]$result.ExitCode]
    if ($codeHint -and $result.Result -eq 'Failed') { $result.Warnings += $codeHint }
    if (-not $stopLine) { $result.Warnings += 'Log has no "Verbose logging stopped" line (install may have been interrupted)' }
    if ($result.FailedActions) { $result.Warnings += 'Custom action(s) returned 3' }

    $result.Warnings = $result.Warnings -join '; '

    [pscustomobject]$result
}

if ($Filter -eq 'FailedOnly') {
    $report = $report | Where-Object { $_.Result -ne 'Success' }
}

$report | Format-List

Write-Host ''
Write-Host '=== Summary ===' -ForegroundColor Cyan
$report | Group-Object Result | ForEach-Object {
    Write-Host ('{0,-10}: {1}' -f $_.Name, $_.Count)
}
$failed = @($report | Where-Object { $_.Result -eq 'Failed' })
if ($failed.Count) {
    Write-Host ''
    Write-Host 'Failed installs:' -ForegroundColor Yellow
    $failed | ForEach-Object { Write-Host (' - {0}: exit {1}, actions: {2}, notes: {3}' -f $_.ComputerHint, $_.ExitCode, $_.FailedActions, $_.ErrorCodeNotes) }
}

if ($CsvPath) {
    $report | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host "Report exported to '$CsvPath'."
}

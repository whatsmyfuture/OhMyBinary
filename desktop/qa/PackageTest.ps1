param([string]$Archive='release\OhMyBinary-3.0.0.zip')
$ErrorActionPreference='Stop'
$dir=Join-Path (Resolve-Path 'build') ('GUI package '+[guid]::NewGuid().ToString('N'))
Expand-Archive -LiteralPath $Archive -DestinationPath $dir
$app=Join-Path $dir 'OhMyBinary'
if (!(Test-Path (Join-Path $app 'LICENSE'))) { throw 'Packaged app is missing LICENSE (MITNC-1.0)' }
$sample=Join-Path $HOME 'Downloads\rustpj.exe'
$hash=(Get-FileHash -LiteralPath $sample).Hash
$cmd=Join-Path $app 'RustSample.cmd'
& $cmd
$deadline=[DateTime]::UtcNow.AddSeconds(20)
$exe=Join-Path $app 'OhMyBinary.exe'
try {
    do {
        $processes=Get-Process -Name OhMyBinary -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $exe }
        $p=$processes | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
        if ($p -and $p.MainWindowTitle.StartsWith('rustpj.exe')) {
            Write-Output "PASS bundled launcher: $($p.MainWindowTitle)"
            break
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$p -or !$p.MainWindowTitle.StartsWith('rustpj.exe')) { throw 'Packaged window did not load rustpj.exe' }
    if ((Get-FileHash -LiteralPath $sample).Hash -ne $hash) { throw 'File changed' }
} finally {
    if ($p -and !$p.HasExited) {
        if (!$p.CloseMainWindow()) { throw 'Window did not receive a close request' }
        foreach ($child in $processes) {
            if (!$child.WaitForExit(10000)) { throw 'Packaged app did not close' }
        }
    }
}
Write-Output 'PASS clean exit and input integrity'

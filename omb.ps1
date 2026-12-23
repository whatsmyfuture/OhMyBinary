param(
    [ValidateSet('demo','build','inspect','compile','test')][string]$Action='demo',
    [ValidateSet('amd64','arm64')][string]$Arch='amd64',
    [string]$Hex,
    [string]$Out,
    [string]$Ghidra=$env:GHIDRA_INSTALL_DIR,
    [string]$Llvm=$env:LLVM_BIN,
    [switch]$CrossCheck
)
$ErrorActionPreference='Stop'
$build=Join-Path $PSScriptRoot 'build'
$engine=Join-Path $build 'omb.jar'
function Invoke-Jdk([string]$exe, [string[]]$options) {
    & $exe @options
    if ($LASTEXITCODE -ne 0) { throw "$exe failed ($LASTEXITCODE)" }
}
$flags=@('-proc:none','-encoding','UTF-8','-Xlint:all,-path','-Werror')
$stage=Join-Path $build ([guid]::NewGuid().ToString('N'))
$sources=Get-ChildItem "$PSScriptRoot\src\omb\*.java"
if ($Action -in 'build','test' -or !(Test-Path $engine) -or
    ($sources | Where-Object { $_.LastWriteTimeUtc -gt (Get-Item $engine).LastWriteTimeUtc })) {
    $null=New-Item -ItemType Directory -Path "$stage\engine" -Force
    Invoke-Jdk javac ($flags + @('-d',"$stage\engine") + $sources.FullName)
    Invoke-Jdk jar @('--create','--file',$engine,'--main-class','omb.Main','-C',"$stage\engine",'.')
    if ($Action -eq 'build') { Write-Output "Built $engine"; return }
}
if (!$Llvm -and $Action -ne 'inspect') {
    $Llvm = Get-Item "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin\lld-link.exe" |
        Select-Object -First 1 -ExpandProperty DirectoryName
    if (!$Llvm) { $Llvm = Split-Path (Get-Command clang.exe).Source }
}
if (!$Out) { $Out=Join-Path $PSScriptRoot ('out\'+$Action+'-'+(Get-Date -Format 'yyyyMMdd-HHmmss-fff')) }
$Out=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
if ($Action -in 'inspect','compile' -and !$Hex) { throw 'Supply -Hex with one complete arithmetic function including RET.' }
$opts=@('-Dfile.encoding=UTF-8',"-Domb.llvm=$Llvm",'-jar',$engine,$Action,$Arch,$Out)
if ($Hex) { $opts += $Hex }
Invoke-Jdk java $opts
if (!$CrossCheck) { return }
if (!$Ghidra) {
    $Ghidra = Get-Item "$HOME\Desktop\ghidra_12.2_PUBLIC*\ghidra_12.2_PUBLIC" |
        Select-Object -First 1 -ExpandProperty FullName
}
$utility=Join-Path $Ghidra 'Ghidra\Framework\Utility\lib\Utility.jar'
if (!(Test-Path $utility)) { throw 'Set GHIDRA_INSTALL_DIR to an extracted Ghidra 12.2 installation.' }
$null=New-Item -ItemType Directory -Path "$stage\boot","$stage\bridge" -Force
$cp=(Get-ChildItem "$Ghidra\Ghidra\Framework\*\lib\*.jar","$Ghidra\Ghidra\Features\Base\lib\*.jar").FullName -join ';'
Invoke-Jdk javac ($flags + @('-cp',$utility,'-d',"$stage\boot","$PSScriptRoot\launcher\Start.java"))
Invoke-Jdk javac ($flags + @('-cp',"$engine;$cp",'-d',"$stage\bridge","$PSScriptRoot\bridge\CrossCheck.java"))
Invoke-Jdk java @('-Xshare:off','-Djava.system.class.loader=ghidra.GhidraClassLoader','-Djava.awt.headless=true',
    '-Dfile.encoding=UTF-8','-Duser.language=en','-Duser.country=US','--enable-native-access=ALL-UNNAMED',
    "-Domb.jar=$engine","-Domb.bridge=$stage\bridge",'-cp',"$utility;$stage\boot",'Start',$Out)

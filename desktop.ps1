param(
    [ValidateSet('build','run','test','package')][string]$Action='run',
    [string]$File,
    [string]$Destination='release\OhMyBinary-2.1.0'
)
$ErrorActionPreference='Stop'
function Run([string]$Tool,[string[]]$Options) {
    & $Tool @Options
    if ($LASTEXITCODE -ne 0) {throw "$Tool failed with exit $LASTEXITCODE"}
}
& "$PSScriptRoot\desktop\deps.ps1"
$lib=Join-Path $PSScriptRoot 'build\desktop-libs'
$stage=Join-Path $PSScriptRoot ('build\studio-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory "$stage\classes","$stage\app" -Force
$flags=@('-proc:none','-encoding','UTF-8','-Xlint:all','-Werror')
$src=(Get-ChildItem "$PSScriptRoot\src\omb\*.java","$PSScriptRoot\desktop\omb\*.java").FullName
Run javac ($flags+@('-cp',"$lib\*",'-d',"$stage\classes")+$src)
Run jar @('--create','--file',"$stage\app\studio.jar",'--main-class','omb.Studio','-C',"$stage\classes",'.')
Copy-Item "$stage\app\studio.jar" "$PSScriptRoot\build\studio.jar" -Force
Copy-Item "$lib\*.jar" "$stage\app"
$vm=@('-Dfile.encoding=UTF-8','--enable-native-access=ALL-UNNAMED')
switch ($Action) {
    'build' { Write-Output 'Studio build OK' }
    'run' {
        $opts=$vm+@('-cp',"$stage\app\*",'omb.Studio')
        if ($File) { $opts += (Resolve-Path -LiteralPath $File).Path }
        Run java $opts
    }
    'test' {
        if (!$File) { throw 'Specify -File with a PE32+ AMD64 sample.' }
        $sample=(Resolve-Path -LiteralPath $File).Path
        Run javac ($flags+@('-cp',"$stage\app\*",'-d',"$stage\qa")+(Get-ChildItem "$PSScriptRoot\desktop\qa\*.java").FullName)
        $llvm=$env:LLVM_BIN
        if (!$llvm) {
            $llvm=Get-Item "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin\lld-link.exe" |
                Select-Object -First 1 -ExpandProperty DirectoryName
        }
        if (!$llvm) { throw 'Set LLVM_BIN to run the independent C checks.' }
        Run java ($vm+@('-cp',"$stage\qa;$stage\app\*",'omb.SemanticChecks',"$stage\oracle",$llvm))
        Run java ($vm+@('-Domb.projects=','-cp',"$stage\qa;$stage\app\*",'omb.DesktopTest',$sample,"$PSScriptRoot\build\qa"))
        foreach ($mode in 'write','read') {
            Run java ($vm+@('-cp',"$stage\qa;$stage\app\*",'omb.ResumeCheck',$sample,"$stage\projects",$mode))
        }
    }
    'package' {
        $dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        if ((Test-Path $dest) -or (Test-Path "$dest.zip")) {throw 'Choose an unused -Destination path.'}
        Run jpackage @('--type','app-image','--name','OhMyBinary','--app-version','2.1.0',
            '--input',"$stage\app",'--main-jar','studio.jar','--main-class','omb.Studio',
            '--add-modules','java.desktop,java.logging,jdk.charsets,jdk.unsupported,java.management,java.prefs,java.compiler,jdk.httpserver',
            '--java-options','--enable-native-access=ALL-UNNAMED','--dest',$dest)
        Copy-Item "$PSScriptRoot\LICENSE","$PSScriptRoot\desktop\THIRD-PARTY.txt","$PSScriptRoot\desktop\RustSample.cmd","$PSScriptRoot\GUI.md","$PSScriptRoot\GUI_EN.md" "$dest\OhMyBinary"
        Compress-Archive -Path "$dest\OhMyBinary" -DestinationPath "$dest.zip"
        Write-Output "Studio package OK: $dest.zip"
    }
}

param([string]$Name='OhMyBinary-0.1')
$ErrorActionPreference='Stop'
if ($Name -notmatch '^[\w-][\w.-]*$') { throw 'Invalid package name' }
$release=Join-Path $PSScriptRoot 'release'
$dir=Join-Path $release $Name
if ((Test-Path $dir) -or (Test-Path "$dir.zip")) { throw 'Choose a new package name with -Name.' }
& "$PSScriptRoot\omb.ps1" build
$null=New-Item -ItemType Directory "$dir\build" -Force
foreach ($part in 'src','bridge','launcher','README.md','omb.ps1','package.ps1') {
    Copy-Item -Recurse -Path (Join-Path $PSScriptRoot $part) -Destination $dir
}
Copy-Item "$PSScriptRoot\build\omb.jar" "$dir\build"
& "$dir\omb.ps1" inspect -Arch amd64 -Hex '89c8357856341231d0357856341283c007c3' -Out "$dir\examples\xor"
Compress-Archive -Path $dir -DestinationPath "$dir.zip"
Write-Output "Package: $dir.zip"

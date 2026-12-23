$ErrorActionPreference = 'Stop'
$lib = Join-Path $PSScriptRoot '..\build\desktop-libs'
$null = New-Item -ItemType Directory $lib -Force
function Get-Library([string]$Artifact,[string]$Hash) {
    $file = Join-Path $lib (Split-Path -Leaf $Artifact)
    if (!(Test-Path $file)) {
        Invoke-WebRequest "https://repo.maven.apache.org/maven2/$Artifact" -OutFile $file
    }
    if ((Get-FileHash -Algorithm SHA256 $file).Hash -ne $Hash) {
        throw "Unexpected SHA-256: $file"
    }
}
Get-Library 'io/github/icedland/iced/iced-x86/1.21.0/iced-x86-1.21.0.jar' '7e3bd186a4a96a20c980c67f75fd522c23fbedb51ee817eb7c5117e4815cc7d7'
Get-Library 'com/formdev/flatlaf/3.6/flatlaf-3.6.jar' '2df1e3183600262a15f76aa4ae5acc2c154e884f7672bddaaac66842a37cf3f0'

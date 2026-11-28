$ErrorActionPreference = 'Stop'

$Source = $PSScriptRoot
$Destination = Join-Path $env:LOCALAPPDATA 'Programs\IPVerity'
$Executable = Join-Path $Destination 'IPVerity.exe'

if (-not (Test-Path (Join-Path $Source 'IPVerity.exe'))) {
    throw 'IPVerity.exe was not found beside the installer.'
}

New-Item -ItemType Directory -Path $Destination -Force | Out-Null
Copy-Item -Path (Join-Path $Source '*') -Destination $Destination -Recurse -Force

if (-not (Test-Path $Executable)) {
    throw 'The application copy did not complete.'
}

$Desktop = [Environment]::GetFolderPath('Desktop')
$ShortcutPath = Join-Path $Desktop 'IPVerity.lnk'
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $Executable
$Shortcut.WorkingDirectory = $Destination
$Shortcut.IconLocation = $Executable
$Shortcut.Description = 'IPVerity - IP Intelligence & Quality Analysis'
$Shortcut.Save()

$StartMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$StartShortcut = $Shell.CreateShortcut((Join-Path $StartMenu 'IPVerity.lnk'))
$StartShortcut.TargetPath = $Executable
$StartShortcut.WorkingDirectory = $Destination
$StartShortcut.IconLocation = $Executable
$StartShortcut.Description = 'IPVerity - IP Intelligence & Quality Analysis'
$StartShortcut.Save()

Write-Host 'IPVerity installed successfully.' -ForegroundColor Green
Write-Host "Application: $Executable"
Write-Host "Desktop shortcut: $ShortcutPath"

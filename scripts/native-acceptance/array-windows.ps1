param([Parameter(Mandatory=$true)][string]$RequestPath)
$ErrorActionPreference = 'Stop'
$request = Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
if ($request.schemaVersion -ne 1 -or $request.product -ne 'array' -or $request.publisherUnsigned -ne $true) { throw 'Explicit Array unsigned validation intent required' }
if ($request.id -notmatch '^[a-z0-9][a-z0-9-]{4,79}$' -or $request.version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid request identity' }
foreach ($digest in @($request.installerSha256, $request.executableSha256)) {
  if ($digest -notmatch '^[a-f0-9]{64}$') { throw 'Exact installer and installed executable SHA256 required' }
}
if ($request.sourceCommit -notmatch '^[a-f0-9]{40}$') { throw 'Exact Array build source required' }
if ($request.backendOrigin -ne 'https://store.kuykendall.industries') { throw 'Unexpected backend origin' }
$download = [Uri]$request.installerUrl
if ($download.Scheme -ne 'https' -or $download.UserInfo -or $download.Query -or $download.Fragment) { throw 'Use a permanent anonymous HTTPS installer URL' }
$approvedHost = $download.Host -eq 'github.com' -or $download.Host -eq 'kuykendall.industries' -or $download.Host.EndsWith('.kuykendall.industries')
if (-not $approvedHost) { throw 'Installer must use an existing reviewed KI or GitHub distribution host' }
$registryRoots = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
function Get-ArrayInstallation { @(Get-ItemProperty -Path $registryRoots -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Array') }
if ((Get-ArrayInstallation).Count) { throw 'Array acceptance requires a fresh disposable runner' }
$arrayTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
$arrayWork = [IO.Path]::GetFullPath((Join-Path $arrayTemp ('ki-array-native-' + $env:GITHUB_RUN_ID)))
if (-not $arrayWork.StartsWith($arrayTemp.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $arrayWork)) { throw 'Refusing to reuse an existing acceptance directory' }
New-Item -ItemType Directory -Path $arrayWork | Out-Null
$evidence = Join-Path $PWD 'array-native-evidence'
New-Item -ItemType Directory -Path $evidence | Out-Null
$installer = Join-Path $arrayWork 'Array-Setup.exe'
& curl.exe --fail --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 --max-filesize 1073741824 --output $installer -- $request.installerUrl
if ($LASTEXITCODE) { throw 'Public installer download failed' }
$installerHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
if ($installerHash -ne $request.installerSha256) { throw 'Downloaded installer differs from the reviewed release inventory' }
$installerSignature = Get-AuthenticodeSignature -LiteralPath $installer
if ($installerSignature.Status.ToString() -ne 'NotSigned') { throw 'Current release intent expects an unsigned installer; signing status must be reconciled' }
$installerProcess = Start-Process -FilePath $installer -ArgumentList '/S' -WindowStyle Hidden -PassThru -Wait
if ($installerProcess.ExitCode -notin @(0,3010)) { throw ('Installer failed: ' + $installerProcess.ExitCode) }
$records = @(Get-ArrayInstallation)
if ($records.Count -ne 1) { throw 'Expected exactly one installed Array product' }
$location = $records[0].InstallLocation
if ($location) {
  $location = $location.Trim().Trim('"')
  if (-not [IO.Path]::IsPathFullyQualified($location) -or $location -match '["\x00-\x1f]') { throw 'Invalid install location' }
  $executable = Join-Path $location 'Array.exe'
} else {
  $executable = ($records[0].DisplayIcon -replace ',\d+$','').Trim().Trim('"')
}
if (-not [IO.Path]::IsPathFullyQualified($executable) -or [IO.Path]::GetFileName($executable) -ne 'Array.exe' -or $executable -match '["\x00-\x1f]') { throw 'Invalid installed executable identity' }
$executableHash = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
if ($executableHash -ne $request.executableSha256) { throw 'Installed executable differs from the source-bound release inventory' }
$executableSignature = Get-AuthenticodeSignature -LiteralPath $executable
# A vendor Electron signature may remain. It is recorded and is never treated
# as a KI publisher signature or as a substitute for the exact executable hash.
$signatureSubject = if ($executableSignature.SignerCertificate) { $executableSignature.SignerCertificate.Subject } else { $null }
$captureRoot = Join-Path $arrayWork 'capture'
New-Item -ItemType Directory -Path $captureRoot | Out-Null
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
$inspectionPort = $listener.LocalEndpoint.Port
$listener.Stop()
$env:ARRAY_NATIVE_CDP = 'http://127.0.0.1:' + $inspectionPort
$env:ARRAY_ACCEPTANCE_REQUEST = [IO.Path]::GetFullPath($RequestPath)
$env:ARRAY_ACCEPTANCE_OUTPUT = $evidence
$env:ARRAY_CAPTURE_ROOT = $captureRoot
$arrayArguments = @(("--remote-debugging-port=$inspectionPort"), '--remote-debugging-address=127.0.0.1', ('--capture-directory="' + $captureRoot + '"'))
$arrayProcess = Start-Process -FilePath $executable -ArgumentList $arrayArguments -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $arrayWork 'stdout.log') -RedirectStandardError (Join-Path $arrayWork 'stderr.log')
try {
  & node scripts/native-acceptance/array-windows-observe.mjs
  if ($LASTEXITCODE) { throw 'Installed Array user journey failed' }
  $arrayProcess.Refresh()
  if ($arrayProcess.HasExited) { throw 'Installed Array exited during native acceptance' }
  @{schemaVersion=1;requestId=$request.id;version=$request.version;sourceCommit=$request.sourceCommit;
    installerUrl=$request.installerUrl;installerSha256=$installerHash;installerBytes=(Get-Item -LiteralPath $installer).Length;
    executableSha256=$executableHash;installerExit=$installerProcess.ExitCode;
    installerAuthenticode=$installerSignature.Status.ToString();executableAuthenticode=$executableSignature.Status.ToString();
    executableSigner=$signatureSubject;registryVersion=$records[0].DisplayVersion;installedExecutable=$executable;
    realInstalledProcess=$true;freshDisposableRunner=$true;privateSourceCheckout=$false;
    ownerComputerUsed=$false;osProtectionsDisabled=$false;managedUpdaterExercised=$false
  } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'array-native-installation.json')
} finally {
  $arrayProcess.Refresh()
  if (-not $arrayProcess.HasExited) { Stop-Process -Id $arrayProcess.Id -Force; $arrayProcess.WaitForExit() }
}

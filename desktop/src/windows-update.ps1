param(
  [Parameter(Mandatory=$true)]
  [ValidateSet('Status','RebootStatus','Search','Download','Install','Admin','RegisterTask','RemoveTask','Restart')]
  [string]$Action,
  [string]$Data = ''
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$inputData = if ($Data) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json } else { $null }
function Emit($value) { [Console]::WriteLine(($value | ConvertTo-Json -Compress -Depth 8)) }
function RebootState {
  $required = $null
  try { $required = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
  $boot = $null
  try { $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') } catch {}
  return @{ reboot_required=$required; boot_id=$boot }
}
function SearchUpdates([bool]$online) {
  $script:session = New-Object -ComObject Microsoft.Update.Session
  $script:session.ClientApplicationID = 'TinyMagiq Security Check'
  $searcher = $script:session.CreateUpdateSearcher()
  $searcher.Online = $online
  $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  if ([int]$found.ResultCode -ne 2) { throw 'Windows Update search did not complete successfully.' }
  return ,$found.Updates
}
function AllowedUpdates($updates, $ids) {
  $selected = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($update in $updates) {
    if ($ids -contains [string]$update.Identity.UpdateID) {
      # Do not silently accept new license terms or launch an interactive installer.
      if (-not $update.EulaAccepted -or $update.InstallationBehavior.CanRequestUserInput -or $update.BrowseOnly) { throw 'An update needs manual approval. Open Windows Update to continue.' }
      [void]$selected.Add($update)
    }
  }
  return ,$selected
}
try {
  switch ($Action) {
    'Admin' {
      $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
      $admin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      Emit @{ kind='result'; admin=$admin }; break
    }
    'RebootStatus' { Emit (@{ kind='result' } + (RebootState)); break }
    'Status' {
      $reboot = RebootState
      $source = 'online'; $last = $null; $problem = ''
      try {
        if ($inputData.offline_only) { $source='cached'; $updates=SearchUpdates $false }
        else { $updates = SearchUpdates $true; $last = [DateTime]::UtcNow.ToString('o') }
      }
      catch {
        $problem = ('Windows Update search failed (0x{0:X8}).' -f ($_.Exception.HResult -band 0xffffffffL))
        $source = 'cached'
        try { $updates = SearchUpdates $false } catch { $source='unavailable'; $updates=$null }
      }
      $count = if ($null -eq $updates) { $null } else { [int]$updates.Count }
      $downloaded = 0
      if ($null -ne $updates) { foreach ($update in $updates) { if ($update.IsDownloaded) { $downloaded++ } } }
      $status = if ($null -eq $count) { 'unknown' } elseif ($count -gt 0) { 'updates_available' } else { 'up_to_date' }
      Emit (@{ kind='result'; status=$status; pending_count=$count; downloaded_count=$downloaded; scan_source=$source; last_checked_at=$last; error_detail=$problem } + $reboot)
      break
    }
    'Search' {
      $source='online'
      try { $updates=SearchUpdates $true } catch { $source='cached'; $updates=SearchUpdates $false }
      $items=@(); $manual=0
      foreach ($update in $updates) {
        if (-not $update.EulaAccepted -or $update.InstallationBehavior.CanRequestUserInput -or $update.BrowseOnly) { $manual++; continue }
        if ($source -eq 'cached' -and -not $update.IsDownloaded) { continue }
        $items += @{ id=[string]$update.Identity.UpdateID; downloaded=[bool]$update.IsDownloaded }
      }
      Emit (@{ kind='result'; updates=@($items); manual_count=$manual; scan_source=$source; pending_count=[int]$updates.Count } + (RebootState))
      break
    }
    { $_ -in 'Download','Install' } {
      $ids=@($inputData.ids)
      if ($ids.Count -eq 0 -or $ids.Count -gt 500) { throw 'Invalid update selection.' }
      foreach ($id in $ids) { if ([string]$id -notmatch '^[a-fA-F0-9-]{36}$') { throw 'Invalid update identifier.' } }
      $updates=SearchUpdates ([bool]$inputData.online)
      $selected=AllowedUpdates $updates $ids
      if ($selected.Count -ne $ids.Count) { throw 'The available updates changed. Check again before installing.' }
      if ($Action -eq 'Install') {
        foreach ($update in $selected) { if (-not $update.IsDownloaded) { throw 'An update has not finished downloading. Restart was not requested.' } }
      }
      $operation = if ($Action -eq 'Download') { $session.CreateUpdateDownloader() } else { $session.CreateUpdateInstaller() }
      $operation.Updates=$selected
      $operation.IsForced=$false
      if ($Action -eq 'Install') {
        if ($operation.IsBusy) { throw 'Another Windows update installation is running.' }
        if ($operation.RebootRequiredBeforeInstallation) { throw 'Restart is required before more updates can install.' }
        $operation.AllowSourcePrompts=$false
        $operation.ForceQuiet=$true
      }
      Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[ComVisible(true)]
[ClassInterface(ClassInterfaceType.AutoDispatch)]
public class TinyMagiqUpdateCallback {
  [DispId(0)] public void Invoke(object job, object eventArgs) { }
}
'@
      $callback=New-Object TinyMagiqUpdateCallback
      $job=if ($Action -eq 'Download') { $operation.BeginDownload($callback,$callback,$null) } else { $operation.BeginInstall($callback,$callback,$null) }
      $lastPercent=-1; $aborting=$false
      while (-not $job.IsCompleted) {
        $percent=[int]$job.GetProgress().PercentComplete
        if ($percent -ne $lastPercent) { Emit @{ kind='progress'; percent=$percent }; $lastPercent=$percent }
        # Installation is allowed to finish safely; cancellation suppresses its restart.
        if ($Action -eq 'Download' -and -not $aborting -and (Test-Path -LiteralPath $inputData.cancel_path)) { $job.RequestAbort(); $aborting=$true }
        Start-Sleep -Milliseconds 500
      }
      $result=if ($Action -eq 'Download') { $operation.EndDownload($job) } else { $operation.EndInstall($job) }
      $success=([int]$result.ResultCode -eq 2)
      for ($index=0; $index -lt $selected.Count; $index++) { if ([int]$result.GetUpdateResult($index).ResultCode -ne 2) { $success=$false } }
      Emit (@{ kind='result'; success=$success; result_code=[int]$result.ResultCode } + (RebootState))
      break
    }
    'RegisterTask' {
      if ([string]$inputData.id -notmatch '^[a-f0-9-]{36}$') { throw 'Invalid task identifier.' }
      $time=[DateTimeOffset]::Parse($inputData.start_at).LocalDateTime
      $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
      # A highest-privilege task must not execute a future, user-writable app image.
      # Snapshot the approved packaged worker under an administrator-owned ACL.
      $protectedRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'TinyMagiqSecurity\UpdateWorkers'
      $workerFolder=Join-Path $protectedRoot $inputData.id
      $workerFull=[IO.Path]::GetFullPath($workerFolder)
      if (-not $workerFull.StartsWith(([IO.Path]::GetFullPath($protectedRoot)+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid protected worker location.' }
      $rootParent=Split-Path $protectedRoot -Parent
      foreach ($folder in @($rootParent,$protectedRoot)) {
        if (Test-Path -LiteralPath $folder) {
          if ((Get-Item -LiteralPath $folder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Protected worker folders cannot be links.' }
        } else { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
        $acl=New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        $admins=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $system=New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
        $acl.SetOwner($admins)
        foreach ($sid in @($admins,$system)) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) }
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity.User,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
        Set-Acl -LiteralPath $folder -AclObject $acl
      }
      if (Test-Path -LiteralPath $workerFolder) { throw 'An approved worker snapshot already exists for this job.' }
      New-Item -ItemType Directory -Path $workerFolder | Out-Null
      try {
        $source=Get-Item -LiteralPath $inputData.executable
        if ($source.Extension -ne '.exe' -or -not (Test-Path -LiteralPath (Join-Path $source.DirectoryName 'resources\app.asar'))) { throw 'A packaged TinyMagiq executable is required.' }
        $originalHash=(Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
        $manifest=@()
        $files=@(Get-ChildItem -LiteralPath $source.DirectoryName -File | Where-Object { $_.Name -eq $source.Name -or $_.Extension -in '.dll','.pak','.bin','.dat' -or $_.Name -eq 'vk_swiftshader_icd.json' })
        foreach ($subfolder in @('locales','resources\app.asar.unpacked')) {
          $candidate=Join-Path $source.DirectoryName $subfolder
          if (Test-Path -LiteralPath $candidate) { $files+=Get-ChildItem -LiteralPath $candidate -File -Recurse }
        }
        foreach ($resource in @('resources\app.asar','resources\windows-update.ps1')) { $files+=Get-Item -LiteralPath (Join-Path $source.DirectoryName $resource) }
        foreach ($file in $files) {
          if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Worker runtime files cannot be links.' }
          $relative=$file.FullName.Substring($source.DirectoryName.Length+1)
          $destination=Join-Path $workerFolder $relative
          $manifest+=@{ path=$destination; hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash }
          New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
          Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
        }
        $workerExe=Join-Path $workerFolder $source.Name
        if ((Get-FileHash -LiteralPath $workerExe -Algorithm SHA256).Hash -ne $originalHash) { throw 'Worker snapshot verification failed.' }
        $quote={param($value) "'"+([string]$value).Replace("'","''")+"'" }
        $wrapper=@(
          '$ErrorActionPreference = ''Stop''',
          ('$folder = '+(& $quote $workerFolder)),
          ('$root = '+(& $quote $protectedRoot)),
          ('$original = '+(& $quote $source.FullName)),
          'try {',
          '  Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue',
          ('  if ((Test-Path -LiteralPath $original) -and (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash -eq '+(& $quote $originalHash)+') {'),
          ('    $worker = Start-Process -FilePath '+(& $quote $workerExe)+' -ArgumentList '+(& $quote ('--update-worker='+$inputData.id))+' -WindowStyle Hidden -Wait -PassThru'),
          '  }',
          '} finally {',
          '  $resolved = [IO.Path]::GetFullPath($folder)',
          '  if ($resolved.StartsWith(([IO.Path]::GetFullPath($root)+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -and ([IO.Path]::GetFileName($resolved) -match ''^[a-f0-9-]{36}$'')) { Remove-Item -LiteralPath $resolved -Recurse -Force }',
          '}'
        ) -join "`r`n"
        $wrapperPath=Join-Path $workerFolder 'launch-approved-worker.ps1'
        [IO.File]::WriteAllText($wrapperPath,$wrapper,[Text.Encoding]::UTF8)
        $icacls=Join-Path $env:SystemRoot 'System32\icacls.exe'
        & $icacls $workerFolder /reset /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not protect worker permissions.' }
        & $icacls $workerFolder /setowner '*S-1-5-32-544' /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not protect worker ownership.' }
        foreach ($entry in $manifest) { if ((Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash -ne $entry.hash) { throw 'Worker files changed during snapshot creation.' } }
        $powershell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $launch='& ([scriptblock]::Create([IO.File]::ReadAllText('+(& $quote $wrapperPath)+')))'
        $arguments='-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launch))
        $taskAction=New-ScheduledTaskAction -Execute $powershell -Argument $arguments
      } catch {
        if ([IO.Path]::GetFullPath($workerFolder).StartsWith(([IO.Path]::GetFullPath($protectedRoot)+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $workerFolder -Recurse -Force }
        throw
      }
      $trigger=New-ScheduledTaskTrigger -Once -At $time
      $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DisallowHardTerminate -ExecutionTimeLimit (New-TimeSpan -Hours 12) -MultipleInstances IgnoreNew
      $settings.StartWhenAvailable=$false
      $settings.WakeToRun=$false
      $principal=New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Highest
      Register-ScheduledTask -TaskName ('TinyMagiq-Update-'+$inputData.id) -Action $taskAction -Trigger $trigger -Settings $settings -Principal $principal -Description 'User-approved TinyMagiq update or restart. Requires the same signed-in user.' -Force | Out-Null
      if ($inputData.immediate) { Start-ScheduledTask -TaskName ('TinyMagiq-Update-'+$inputData.id) }
      Emit @{ kind='result'; registered=$true }; break
    }
    'RemoveTask' {
      if ([string]$inputData.id -notmatch '^[a-f0-9-]{36}$') { throw 'Invalid task identifier.' }
      $task=Get-ScheduledTask -TaskName ('TinyMagiq-Update-'+$inputData.id) -ErrorAction SilentlyContinue
      $running=($task -and $task.State -eq 'Running')
      if ($task) { Unregister-ScheduledTask -InputObject $task -Confirm:$false }
      if (-not $running) {
        $root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'TinyMagiqSecurity\UpdateWorkers'
        $target=[IO.Path]::GetFullPath((Join-Path $root $inputData.id))
        if ($target.StartsWith(([IO.Path]::GetFullPath($root)+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target)) { Remove-Item -LiteralPath $target -Recurse -Force }
      }
      Emit @{ kind='result'; removed=$true }; break
    }
    'Restart' {
      if ((RebootState).reboot_required -ne $true) { throw 'Windows does not currently report an update restart requirement.' }
      # /t 0 and no /f: do not implicitly force-close applications.
      & "$env:SystemRoot\System32\shutdown.exe" /r /t 0 /d p:2:17 /c 'TinyMagiq user-approved Windows Update restart'
      if ($LASTEXITCODE -ne 0) { throw 'Windows did not accept the restart request.' }
      Emit @{ kind='result'; requested=$true }; break
    }
  }
} catch {
  Emit @{ kind='error'; message=$_.Exception.Message.Substring(0,[Math]::Min(250,$_.Exception.Message.Length)); hresult=('0x{0:X8}' -f ($_.Exception.HResult -band 0xffffffffL)) }
  exit 1
}

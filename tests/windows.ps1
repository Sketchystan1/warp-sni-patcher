param([Parameter(Mandatory = $true)][string]$Executable)
$ErrorActionPreference = 'Stop'

if (-not ('MauiWindowProbe' -as [type])) { Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class MauiWindowProbe
{
    private delegate bool WindowCallback(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool EnumWindows(WindowCallback callback, IntPtr parameter);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr window, StringBuilder text, int maximum);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam, IntPtr lParam, uint flags, uint timeout, out UIntPtr result);

    public static bool IsResponsive(uint processId)
    {
        bool found = false;
        EnumWindows((window, parameter) => {
            GetWindowThreadProcessId(window, out uint owner);
            if (owner != processId || !IsWindowVisible(window)) return true;
            var title = new StringBuilder(256);
            GetWindowText(window, title, title.Capacity);
            if (title.ToString() != "WARP SNI Patcher") return true;
            found = SendMessageTimeout(window, 0, UIntPtr.Zero, IntPtr.Zero, 2, 2000, out _) != IntPtr.Zero;
            return !found;
        }, IntPtr.Zero);
        return found;
    }
}
'@ }

function Test-Window([string]$Application) {
    # A private nonexistent target prevents administrator prompts or WARP access.
    $probeTarget = Join-Path ([IO.Path]::GetTempPath()) ('warp-maui-uninstalled-' + [Guid]::NewGuid().ToString('N'))
    $probeProcess = Start-Process -FilePath $Application -ArgumentList @('--target', ('"' + $probeTarget + '"')) -WindowStyle Hidden -PassThru
    try {
        $probeTimer = [Diagnostics.Stopwatch]::StartNew()
        $responsiveAt = $null
        do {
            if ($probeProcess.HasExited) { throw "GUI exited during startup: $($probeProcess.ExitCode); $Application" }
            if ([MauiWindowProbe]::IsResponsive($probeProcess.Id)) {
                if ($null -eq $responsiveAt) { $responsiveAt = $probeTimer.ElapsedMilliseconds }
                if ($probeTimer.ElapsedMilliseconds - $responsiveAt -ge 3000) {
                    Write-Output "PASS: visible WinUI window remained responsive for 3 seconds; startup $responsiveAt ms; $Application"
                    return
                }
            } else {
                $responsiveAt = $null
            }
            Start-Sleep -Milliseconds 200
        } while ($probeTimer.Elapsed.TotalSeconds -lt 60)
        throw "The packaged app did not create a visible, responsive window: $Application"
    } finally {
        if (-not $probeProcess.HasExited) {
            Stop-Process -Id $probeProcess.Id
            $probeProcess.WaitForExit()
        }
        $probeProcess.Dispose()
    }
}

$probeApplication = (Resolve-Path -LiteralPath $Executable).Path
Test-Window $probeApplication

# WinUI resource lookup must survive both the release filename and a user rename.
$renameDirectory = Join-Path ([IO.Path]::GetTempPath()) ('warp-maui-rename-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $renameDirectory | Out-Null
$renamedApplication = Join-Path $renameDirectory 'WARP Patcher renamed.exe'
try {
    Copy-Item -LiteralPath $probeApplication -Destination $renamedApplication
    Test-Window $renamedApplication
} finally {
    # These are the exact file and empty directory created above; no recursion.
    if (Test-Path -LiteralPath $renamedApplication) { Remove-Item -LiteralPath $renamedApplication -Force }
    [IO.Directory]::Delete($renameDirectory)
}

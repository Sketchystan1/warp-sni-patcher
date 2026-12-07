using System.ComponentModel;
using System.Runtime.InteropServices;

namespace WarpPatcher.Core;

internal static class WindowsWarpService
{
    private const uint ServiceStopped = 1;
    private const uint ServiceRunning = 4;
    private const uint QueryStatus = 0x0004;
    private const uint Start = 0x0010;
    private const uint Stop = 0x0020;

    internal static bool IsElevated()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out var token)) return false;
        try { return GetTokenInformation(token, 20, out var elevated, sizeof(int), out _) && elevated != 0; }
        finally { CloseHandle(token); }
    }

    internal static bool IsRunning()
    {
        var manager = OpenManager();
        try
        {
            var service = OpenServiceW(manager, "CloudflareWARP", QueryStatus);
            if (service == IntPtr.Zero)
            {
                if (Marshal.GetLastWin32Error() == 1060) return false;
                throw Error("Could not access the Cloudflare WARP service");
            }
            try { return Query(service).CurrentState != ServiceStopped; }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static async Task SetRunningAsync(bool running, CancellationToken token)
    {
        var manager = OpenManager();
        try
        {
            var service = OpenServiceW(manager, "CloudflareWARP", QueryStatus | (running ? Start : Stop));
            if (service == IntPtr.Zero) throw Error("Could not access the Cloudflare WARP service");
            try
            {
                var desired = running ? ServiceRunning : ServiceStopped;
                var state = Query(service).CurrentState;
                if (state == desired) return;
                var deadline = Environment.TickCount64 + 30000;
                // A cancelled Stop request can already be in progress. Windows
                // rejects StartService until STOP_PENDING has completed.
                while (running && state == 3)
                {
                    if (Environment.TickCount64 >= deadline) throw new TimeoutException("Cloudflare WARP service is still stopping; restart it from Windows Services.");
                    await Task.Delay(250, token).ConfigureAwait(false);
                    state = Query(service).CurrentState;
                }
                if (state == desired) return;
                if (running)
                {
                    if (!StartServiceW(service, 0, IntPtr.Zero) && Marshal.GetLastWin32Error() != 1056)
                        throw Error("Could not start the Cloudflare WARP service");
                }
                else if (state != 3 && !ControlService(service, 1, out _) && Marshal.GetLastWin32Error() != 1062)
                    throw Error("Could not stop the Cloudflare WARP service");
                while (Query(service).CurrentState != desired)
                {
                    if (Environment.TickCount64 >= deadline) throw new TimeoutException("Cloudflare WARP service took too long to " + (running ? "start." : "stop."));
                    await Task.Delay(250, token).ConfigureAwait(false);
                }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    private static IntPtr OpenManager()
    {
        var manager = OpenSCManagerW(null, null, 0x0001);
        if (manager == IntPtr.Zero) throw Error("Could not open Windows Service Manager; run as Administrator");
        return manager;
    }

    private static Status Query(IntPtr service) => QueryServiceStatus(service, out var status)
        ? status : throw Error("Could not query the Cloudflare WARP service status");

    private static Win32Exception Error(string operation) => new(Marshal.GetLastWin32Error(), operation);

    [StructLayout(LayoutKind.Sequential)]
    private struct Status
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr service, out Status status);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr service, uint control, out Status status);
    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr service, uint argc, IntPtr argv);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass, out int value, int size, out int required);
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;
using System.Windows.Forms;

namespace AgyGuiHelper
{
    internal static class NativeMethods
    {
        public const int SW_SHOWNOACTIVATE = 4;
        public const int SW_SHOW = 5;
        public const int SW_MINIMIZE = 6;
        public const int SW_RESTORE = 9;
        public const int SW_MAXIMIZE = 3;
        public const uint SWP_NOSIZE = 0x0001;
        public const uint SWP_NOMOVE = 0x0002;
        public const uint SWP_NOZORDER = 0x0004;
        public const uint SWP_NOACTIVATE = 0x0010;
        public const uint SWP_SHOWWINDOW = 0x0040;
        public const uint WM_CLOSE = 0x0010;

        public const int DWMWA_EXTENDED_FRAME_BOUNDS = 9;
        public const int DWMWA_CLOAKED = 14;

        public const uint INPUT_MOUSE = 0;
        public const uint INPUT_KEYBOARD = 1;

        public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        public const uint MOUSEEVENTF_LEFTUP = 0x0004;
        public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
        public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
        public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
        public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
        public const uint MOUSEEVENTF_WHEEL = 0x0800;
        public const uint MOUSEEVENTF_HWHEEL = 0x01000;

        public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
        public const uint KEYEVENTF_KEYUP = 0x0002;
        public const uint KEYEVENTF_UNICODE = 0x0004;

        public const uint PW_RENDERFULLCONTENT = 0x00000002;

        public const int WM_INPUT = 0x00FF;
        public const int WM_HOTKEY = 0x0312;
        public const uint RIDEV_INPUTSINK = 0x00000100;
        public const uint RIDEV_REMOVE = 0x00000001;
        public const uint RID_INPUT = 0x10000003;
        public const uint RIM_TYPEMOUSE = 0;
        public const uint RIM_TYPEKEYBOARD = 1;
        public const ushort MOUSE_MOVE_ABSOLUTE = 0x0001;

        public const uint MOD_ALT = 0x0001;
        public const uint MOD_CONTROL = 0x0002;
        public const uint MOD_SHIFT = 0x0004;
        public const uint MOD_NOREPEAT = 0x4000;
        public const uint VK_BACK = 0x08;

        public const int WS_EX_TOPMOST = 0x00000008;
        public const int WS_EX_TRANSPARENT = 0x00000020;
        public const int WS_EX_TOOLWINDOW = 0x00000080;
        public const int WS_EX_NOACTIVATE = 0x08000000;
        public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        public const uint AGY_INJECTED_EXTRA_INFO = 0x4147594D;

        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT
        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct INPUT
        {
            public uint type;
            public InputUnion U;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct InputUnion
        {
            [FieldOffset(0)]
            public MOUSEINPUT mi;
            [FieldOffset(0)]
            public KEYBDINPUT ki;
            [FieldOffset(0)]
            public HARDWAREINPUT hi;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct HARDWAREINPUT
        {
            public uint uMsg;
            public ushort wParamL;
            public ushort wParamH;
        }

        [DllImport("user32.dll")]
        public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern bool IsWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsZoomed(IntPtr hWnd);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetConsoleWindow();

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool BringWindowToTop(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        public static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int nWidth, int nHeight, bool bRepaint);

        [DllImport("user32.dll")]
        public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern int GetWindowTextLength(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll")]
        public static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("dwmapi.dll")]
        public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);

        [DllImport("dwmapi.dll")]
        public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

        [DllImport("user32.dll")]
        public static extern bool SetCursorPos(int X, int Y);

        [DllImport("user32.dll")]
        public static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        [DllImport("user32.dll")]
        public static extern short VkKeyScan(char ch);

        [DllImport("user32.dll")]
        public static extern uint MapVirtualKey(uint uCode, uint uMapType);

        [DllImport("user32.dll")]
        public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        public struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll")]
        public static extern ulong GetTickCount64();

        [DllImport("kernel32.dll")]
        public static extern uint GetTickCount();

        [StructLayout(LayoutKind.Sequential)]
        public struct LASTINPUTINFO
        {
            public uint cbSize;
            public uint dwTime;
        }

        [DllImport("user32.dll")]
        public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWINPUTDEVICE
        {
            public ushort usUsagePage;
            public ushort usUsage;
            public uint dwFlags;
            public IntPtr hwndTarget;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWINPUTHEADER
        {
            public uint dwType;
            public uint dwSize;
            public IntPtr hDevice;
            public IntPtr wParam;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWMOUSE
        {
            public ushort usFlags;
            public ushort usPadding;
            public ushort usButtonFlags;
            public ushort usButtonData;
            public uint ulRawButtons;
            public int lLastX;
            public int lLastY;
            public uint ulExtraInformation;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWINPUTMOUSE
        {
            public RAWINPUTHEADER header;
            public RAWMOUSE mouse;
        }

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] pRawInputDevices, uint uiNumDevices, uint cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetRawInputData(IntPtr hRawInput, uint uiCommand, IntPtr pData, ref uint pcbSize, uint cbSizeHeader);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool UnregisterHotKey(IntPtr hWnd, int id);
    }

    internal sealed class GuiHelperException : Exception
    {
        public string Code { get; private set; }
        public long? RetryAfterMs { get; private set; }
        public long? IdleMs { get; private set; }
        public int? StepIndex { get; private set; }
        public int? CompletedSteps { get; private set; }

        public GuiHelperException(
            string code,
            string message,
            long? retryAfterMs = null,
            long? idleMs = null,
            int? stepIndex = null,
            int? completedSteps = null
        ) : base(message)
        {
            Code = code;
            RetryAfterMs = retryAfterMs;
            IdleMs = idleMs;
            StepIndex = stepIndex;
            CompletedSteps = completedSteps;
        }
    }

    internal sealed class GateOverlayForm : Form
    {
        private Color _borderColor = Color.FromArgb(245, 158, 11);
        private string _bannerText = "";

        public GateOverlayForm()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            BackColor = Color.Magenta;
            TransparencyKey = Color.Magenta;
            DoubleBuffered = true;
        }

        protected override bool ShowWithoutActivation
        {
            get { return true; }
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= NativeMethods.WS_EX_NOACTIVATE
                    | NativeMethods.WS_EX_TRANSPARENT
                    | NativeMethods.WS_EX_TOOLWINDOW
                    | NativeMethods.WS_EX_TOPMOST;
                return cp;
            }
        }

        public void ShowOverlay(Rectangle bounds, string bannerText, Color borderColor)
        {
            _borderColor = borderColor;
            _bannerText = bannerText ?? "";
            Bounds = bounds;
            if (!Visible)
            {
                NativeMethods.ShowWindow(Handle, NativeMethods.SW_SHOWNOACTIVATE);
            }
            NativeMethods.SetWindowPos(
                Handle,
                NativeMethods.HWND_TOPMOST,
                bounds.Left,
                bounds.Top,
                bounds.Width,
                bounds.Height,
                NativeMethods.SWP_NOACTIVATE | NativeMethods.SWP_SHOWWINDOW
            );
            Invalidate();
        }

        public void HideOverlay()
        {
            if (Visible)
            {
                Hide();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            int thickness = 4;
            using (Pen pen = new Pen(_borderColor, thickness))
            {
                g.DrawRectangle(
                    pen,
                    thickness / 2,
                    thickness / 2,
                    Math.Max(1, ClientSize.Width - thickness),
                    Math.Max(1, ClientSize.Height - thickness)
                );
            }

            if (!string.IsNullOrEmpty(_bannerText))
            {
                using (Font font = new Font("Segoe UI", 9.5f, FontStyle.Bold))
                {
                    SizeF textSize = g.MeasureString(_bannerText, font);
                    int padX = 14;
                    int padY = 6;
                    int boxW = (int)Math.Ceiling(textSize.Width) + padX * 2;
                    int boxH = (int)Math.Ceiling(textSize.Height) + padY * 2;
                    int boxX = Math.Max(thickness + 4, (ClientSize.Width - boxW) / 2);
                    int boxY = thickness + 6;
                    Rectangle pill = new Rectangle(boxX, boxY, boxW, boxH);
                    using (SolidBrush bg = new SolidBrush(Color.FromArgb(24, 24, 27)))
                    using (Pen pillBorder = new Pen(_borderColor, 2))
                    using (SolidBrush fg = new SolidBrush(_borderColor))
                    {
                        g.FillRectangle(bg, pill);
                        g.DrawRectangle(pillBorder, pill);
                        g.DrawString(_bannerText, font, fg, boxX + padX, boxY + padY);
                    }
                }
            }
        }
    }

    internal sealed class DesktopGateMonitor
    {
        private const int ABORT_HOTKEY_ID = 0x4147;
        private static readonly object StdoutLock = new object();
        private static DesktopGateMonitor _current;

        private readonly object _stateLock = new object();
        private MonitorWindow _window;
        private GateOverlayForm _overlay;
        private bool _rawInputRegistered;
        private bool _hotkeyRegistered;
        private volatile bool _shuttingDown;

        private bool _countdownActive;
        private bool _leaseActive;
        private string _activeLeaseId;
        private int _activeIdleTimeoutMs = 10000;
        private int _takeoverDeltaUnits = 500;
        private double _accumulatedMouseDelta;
        private volatile bool _takeoverTriggered;
        private string _takeoverReason;
        private ulong _lastPhysicalInputTick;
        private ulong _lastAbortTick;
        private ulong _lastAutomationStartTick;
        private ulong _lastAutomationEndTick;

        public static DesktopGateMonitor Current
        {
            get { return _current; }
        }

        public static int Run()
        {
            var monitor = new DesktopGateMonitor();
            _current = monitor;
            try
            {
                return monitor.RunMessageLoop();
            }
            finally
            {
                _current = null;
            }
        }

        public static void ThrowIfTakeoverRequested(int? stepIndex)
        {
            DesktopGateMonitor monitor = _current;
            if (monitor == null) return;
            monitor.CheckAndThrowTakeover(stepIndex);
        }

        public static void SleepWithTakeoverCheck(int ms, int? stepIndex)
        {
            if (ms <= 0)
            {
                ThrowIfTakeoverRequested(stepIndex);
                return;
            }
            DesktopGateMonitor monitor = _current;
            if (monitor == null)
            {
                Thread.Sleep(ms);
                return;
            }
            Stopwatch sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < ms)
            {
                monitor.CheckAndThrowTakeover(stepIndex);
                int remaining = (int)(ms - sw.ElapsedMilliseconds);
                if (remaining <= 0) break;
                Thread.Sleep(Math.Min(20, remaining));
            }
            monitor.CheckAndThrowTakeover(stepIndex);
        }

        private void CheckAndThrowTakeover(int? stepIndex)
        {
            string reason = null;
            int idleTimeout = 10000;
            lock (_stateLock)
            {
                if (_takeoverTriggered)
                {
                    reason = _takeoverReason ?? "user_takeover";
                    idleTimeout = _activeIdleTimeoutMs;
                }
            }
            if (reason != null)
            {
                throw new GuiHelperException(
                    "USER_CONTROL",
                    string.Format("User reclaimed desktop control ({0}); aborted remote input.", reason),
                    idleTimeout,
                    0,
                    stepIndex,
                    stepIndex
                );
            }
        }

        private sealed class MonitorWindow : Form
        {
            private readonly DesktopGateMonitor _owner;

            public MonitorWindow(DesktopGateMonitor owner)
            {
                _owner = owner;
                FormBorderStyle = FormBorderStyle.None;
                ShowInTaskbar = false;
                StartPosition = FormStartPosition.Manual;
                Location = new Point(-32000, -32000);
                Size = new Size(1, 1);
                Opacity = 0;
            }

            protected override bool ShowWithoutActivation
            {
                get { return true; }
            }

            protected override CreateParams CreateParams
            {
                get
                {
                    CreateParams cp = base.CreateParams;
                    cp.ExStyle |= NativeMethods.WS_EX_TOOLWINDOW | NativeMethods.WS_EX_NOACTIVATE;
                    return cp;
                }
            }

            protected override void OnHandleCreated(EventArgs e)
            {
                base.OnHandleCreated(e);
                _owner.RegisterHooks(Handle);
            }

            protected override void OnHandleDestroyed(EventArgs e)
            {
                _owner.UnregisterHooks(Handle);
                base.OnHandleDestroyed(e);
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == NativeMethods.WM_INPUT)
                {
                    _owner.HandleRawInputMessage(m.LParam);
                    return;
                }
                if (m.Msg == NativeMethods.WM_HOTKEY && m.WParam.ToInt32() == ABORT_HOTKEY_ID)
                {
                    _owner.HandleAbortHotkey();
                    return;
                }
                base.WndProc(ref m);
            }
        }

        private void RegisterHooks(IntPtr hwnd)
        {
            try
            {
                var devices = new NativeMethods.RAWINPUTDEVICE[2];
                // Mouse raw input sink
                devices[0].usUsagePage = 0x01;
                devices[0].usUsage = 0x02;
                devices[0].dwFlags = NativeMethods.RIDEV_INPUTSINK;
                devices[0].hwndTarget = hwnd;
                // Keyboard raw input sink (used solely to distinguish physical vs injected idle timestamps)
                devices[1].usUsagePage = 0x01;
                devices[1].usUsage = 0x06;
                devices[1].dwFlags = NativeMethods.RIDEV_INPUTSINK;
                devices[1].hwndTarget = hwnd;

                _rawInputRegistered = NativeMethods.RegisterRawInputDevices(
                    devices,
                    (uint)devices.Length,
                    (uint)Marshal.SizeOf(typeof(NativeMethods.RAWINPUTDEVICE))
                );
            }
            catch
            {
                _rawInputRegistered = false;
            }

            try
            {
                _hotkeyRegistered = NativeMethods.RegisterHotKey(
                    hwnd,
                    ABORT_HOTKEY_ID,
                    NativeMethods.MOD_CONTROL | NativeMethods.MOD_ALT | NativeMethods.MOD_SHIFT | NativeMethods.MOD_NOREPEAT,
                    NativeMethods.VK_BACK
                );
            }
            catch
            {
                _hotkeyRegistered = false;
            }
        }

        private void UnregisterHooks(IntPtr hwnd)
        {
            if (_hotkeyRegistered)
            {
                try { NativeMethods.UnregisterHotKey(hwnd, ABORT_HOTKEY_ID); } catch { }
                _hotkeyRegistered = false;
            }
            if (_rawInputRegistered)
            {
                try
                {
                    var devices = new NativeMethods.RAWINPUTDEVICE[2];
                    devices[0].usUsagePage = 0x01;
                    devices[0].usUsage = 0x02;
                    devices[0].dwFlags = NativeMethods.RIDEV_REMOVE;
                    devices[0].hwndTarget = IntPtr.Zero;
                    devices[1].usUsagePage = 0x01;
                    devices[1].usUsage = 0x06;
                    devices[1].dwFlags = NativeMethods.RIDEV_REMOVE;
                    devices[1].hwndTarget = IntPtr.Zero;
                    NativeMethods.RegisterRawInputDevices(
                        devices,
                        (uint)devices.Length,
                        (uint)Marshal.SizeOf(typeof(NativeMethods.RAWINPUTDEVICE))
                    );
                }
                catch
                {
                }
                _rawInputRegistered = false;
            }
        }

        private void HandleRawInputMessage(IntPtr hRawInput)
        {
            uint headerSize = (uint)Marshal.SizeOf(typeof(NativeMethods.RAWINPUTHEADER));
            uint dwSize = 0;
            NativeMethods.GetRawInputData(hRawInput, NativeMethods.RID_INPUT, IntPtr.Zero, ref dwSize, headerSize);
            if (dwSize == 0 || dwSize > 4096)
            {
                return;
            }

            IntPtr buffer = Marshal.AllocHGlobal((int)dwSize);
            try
            {
                uint copied = NativeMethods.GetRawInputData(hRawInput, NativeMethods.RID_INPUT, buffer, ref dwSize, headerSize);
                if (copied == unchecked((uint)-1) || copied < headerSize)
                {
                    return;
                }

                NativeMethods.RAWINPUTHEADER header = (NativeMethods.RAWINPUTHEADER)Marshal.PtrToStructure(
                    buffer,
                    typeof(NativeMethods.RAWINPUTHEADER)
                );

                // Ignore synthetic SendInput events (Windows sets hDevice == IntPtr.Zero for injected input)
                if (header.hDevice == IntPtr.Zero)
                {
                    return;
                }

                ulong nowTick = NativeMethods.GetTickCount64();

                if (header.dwType == NativeMethods.RIM_TYPEKEYBOARD)
                {
                    lock (_stateLock)
                    {
                        _lastPhysicalInputTick = nowTick;
                    }
                    return;
                }

                if (header.dwType != NativeMethods.RIM_TYPEMOUSE)
                {
                    return;
                }

                int minMouseSize = Marshal.SizeOf(typeof(NativeMethods.RAWINPUTMOUSE));
                if (copied < (uint)minMouseSize)
                {
                    return;
                }

                NativeMethods.RAWINPUTMOUSE rawMouse = (NativeMethods.RAWINPUTMOUSE)Marshal.PtrToStructure(
                    buffer,
                    typeof(NativeMethods.RAWINPUTMOUSE)
                );

                if (rawMouse.mouse.ulExtraInformation == NativeMethods.AGY_INJECTED_EXTRA_INFO)
                {
                    return;
                }
                if ((rawMouse.mouse.usFlags & NativeMethods.MOUSE_MOVE_ABSOLUTE) != 0)
                {
                    return;
                }

                int dx = rawMouse.mouse.lLastX;
                int dy = rawMouse.mouse.lLastY;
                double dist = Math.Sqrt((double)dx * dx + (double)dy * dy);

                lock (_stateLock)
                {
                    if (dist > 0 || rawMouse.mouse.usButtonFlags != 0)
                    {
                        _lastPhysicalInputTick = nowTick;
                    }
                    if ((_countdownActive || _leaseActive) && dist > 0)
                    {
                        _accumulatedMouseDelta += dist;
                        if (_accumulatedMouseDelta >= _takeoverDeltaUnits && !_takeoverTriggered)
                        {
                            _takeoverTriggered = true;
                            _takeoverReason = "physical_mouse_movement";
                            _lastAbortTick = nowTick;
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private void HandleAbortHotkey()
        {
            ulong nowTick = NativeMethods.GetTickCount64();
            lock (_stateLock)
            {
                _lastPhysicalInputTick = nowTick;
                _lastAbortTick = nowTick;
                _takeoverTriggered = true;
                _takeoverReason = "abort_hotkey";
            }
        }

        private long GetEffectiveIdleMs()
        {
            ulong now64 = NativeMethods.GetTickCount64();
            long osIdleMs = 0;

            var lii = new NativeMethods.LASTINPUTINFO();
            lii.cbSize = (uint)Marshal.SizeOf(typeof(NativeMethods.LASTINPUTINFO));
            if (NativeMethods.GetLastInputInfo(ref lii))
            {
                uint elapsed = unchecked(NativeMethods.GetTickCount() - lii.dwTime);
                osIdleMs = (long)elapsed;
            }

            lock (_stateLock)
            {
                // Enforce cooldown window after explicit abort hotkey or takeover
                if (_lastAbortTick > 0 && now64 >= _lastAbortTick)
                {
                    long sinceAbort = (long)(now64 - _lastAbortTick);
                    if (sinceAbort < osIdleMs)
                    {
                        osIdleMs = sinceAbort;
                    }
                }

                // If GetLastInputInfo reflects our own SendInput during a recent lease and no physical
                // input occurred since the lease started, use the physical input idle time instead.
                if (_lastAutomationEndTick > 0 && now64 >= _lastAutomationEndTick)
                {
                    long osInputApproxTick = (long)now64 - osIdleMs;
                    bool osInputWasDuringAutomation =
                        osInputApproxTick >= (long)_lastAutomationStartTick - 50 &&
                        osInputApproxTick <= (long)_lastAutomationEndTick + 100;
                    bool noPhysicalInputSinceAutomation = _lastPhysicalInputTick < _lastAutomationStartTick;
                    if (osInputWasDuringAutomation && noPhysicalInputSinceAutomation && _lastPhysicalInputTick > 0)
                    {
                        return (long)(now64 - _lastPhysicalInputTick);
                    }
                }

                if (_lastPhysicalInputTick > 0 && now64 >= _lastPhysicalInputTick)
                {
                    long physicalIdle = (long)(now64 - _lastPhysicalInputTick);
                    if (physicalIdle < osIdleMs)
                    {
                        return physicalIdle;
                    }
                }
            }

            return Math.Max(0, osIdleMs);
        }

        private Rectangle GetActiveMonitorBounds()
        {
            try
            {
                NativeMethods.POINT pt;
                if (NativeMethods.GetCursorPos(out pt))
                {
                    return Screen.FromPoint(new Point(pt.X, pt.Y)).Bounds;
                }
            }
            catch
            {
            }
            return Screen.PrimaryScreen.Bounds;
        }

        private void ShowOverlayUi(string bannerText, Color borderColor)
        {
            if (_shuttingDown || _window == null || !_window.IsHandleCreated) return;
            try
            {
                _window.BeginInvoke(new Action(delegate
                {
                    if (_shuttingDown || _overlay == null || _overlay.IsDisposed) return;
                    _overlay.ShowOverlay(GetActiveMonitorBounds(), bannerText, borderColor);
                }));
            }
            catch
            {
            }
        }

        private void HideOverlayUi()
        {
            if (_window == null || !_window.IsHandleCreated) return;
            try
            {
                _window.BeginInvoke(new Action(delegate
                {
                    if (_overlay == null || _overlay.IsDisposed) return;
                    _overlay.HideOverlay();
                }));
            }
            catch
            {
            }
        }

        private void RequestExitUi()
        {
            _shuttingDown = true;
            if (_window == null || !_window.IsHandleCreated)
            {
                return;
            }
            try
            {
                _window.BeginInvoke(new Action(delegate
                {
                    try
                    {
                        if (_overlay != null && !_overlay.IsDisposed)
                        {
                            _overlay.HideOverlay();
                            _overlay.Close();
                            _overlay.Dispose();
                        }
                    }
                    catch
                    {
                    }
                    try
                    {
                        if (_window != null && !_window.IsDisposed)
                        {
                            _window.Close();
                        }
                    }
                    catch
                    {
                    }
                    Application.ExitThread();
                }));
            }
            catch
            {
            }
        }

        private static void WriteMonitorResponse(Dictionary<string, object> resp)
        {
            string json = Program.SerializeJson(resp);
            lock (StdoutLock)
            {
                Console.WriteLine(json);
                Console.Out.Flush();
            }
        }

        private void ProcessStdinLoop()
        {
            try
            {
                string line;
                while (!_shuttingDown && (line = Console.In.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    ProcessCommandLine(line);
                }
            }
            catch
            {
            }
            finally
            {
                RequestExitUi();
            }
        }

        private void ProcessCommandLine(string line)
        {
            object idVal = null;
            try
            {
                Dictionary<string, object> msg = Program.DeserializeJson(line);
                if (msg == null) return;
                msg.TryGetValue("id", out idVal);
                string cmd = Program.GetStringPublic(msg, "cmd", "").ToLowerInvariant();

                switch (cmd)
                {
                    case "ping":
                    case "status":
                        {
                            var res = new Dictionary<string, object>();
                            res["ok"] = true;
                            if (idVal != null) res["id"] = idVal;
                            res["idleMs"] = GetEffectiveIdleMs();
                            lock (_stateLock)
                            {
                                res["leaseActive"] = _leaseActive;
                                if (_activeLeaseId != null) res["leaseId"] = _activeLeaseId;
                                res["takeoverTriggered"] = _takeoverTriggered;
                                if (_takeoverReason != null) res["takeoverReason"] = _takeoverReason;
                            }
                            res["hotkeyRegistered"] = _hotkeyRegistered;
                            res["rawInputRegistered"] = _rawInputRegistered;
                            WriteMonitorResponse(res);
                            break;
                        }
                    case "acquire":
                        HandleAcquireCommand(idVal, msg);
                        break;
                    case "exec":
                        HandleExecCommand(idVal, msg);
                        break;
                    case "release":
                        HandleReleaseCommand(idVal);
                        break;
                    case "shutdown":
                        {
                            HandleReleaseCommand(null);
                            var res = new Dictionary<string, object>();
                            res["ok"] = true;
                            if (idVal != null) res["id"] = idVal;
                            WriteMonitorResponse(res);
                            RequestExitUi();
                            break;
                        }
                    default:
                        {
                            var err = Program.BuildErrorDictPublic("Unsupported gate monitor command: " + cmd, null, null, null, null, null);
                            if (idVal != null) err["id"] = idVal;
                            WriteMonitorResponse(err);
                            break;
                        }
                }
            }
            catch (GuiHelperException gex)
            {
                var err = Program.BuildErrorDictPublic(gex.Message, gex.Code, gex.RetryAfterMs, gex.IdleMs, gex.StepIndex, gex.CompletedSteps);
                if (idVal != null) err["id"] = idVal;
                WriteMonitorResponse(err);
            }
            catch (Exception ex)
            {
                var err = Program.BuildErrorDictPublic(ex.Message, null, null, null, null, null);
                if (idVal != null) err["id"] = idVal;
                WriteMonitorResponse(err);
            }
        }

        private void HandleAcquireCommand(object idVal, Dictionary<string, object> msg)
        {
            int idleTimeoutMs = Math.Max(0, Program.GetIntPublic(msg, "idleTimeoutMs", 10000));
            int consentCountdownMs = Math.Max(0, Program.GetIntPublic(msg, "consentCountdownMs", 3000));
            int takeoverDeltaUnits = Math.Max(50, Program.GetIntPublic(msg, "takeoverDeltaUnits", 500));
            bool showOverlay = Program.GetBoolPublic(msg, "overlay", true);
            string toolName = Program.GetStringPublic(msg, "tool", "desktop");

            long idleMs = GetEffectiveIdleMs();
            if (idleMs < idleTimeoutMs)
            {
                long retryAfterMs = Math.Max(1, idleTimeoutMs - idleMs);
                var err = Program.BuildErrorDictPublic(
                    string.Format("Desktop is active (user input {0}ms ago; idle timeout {1}ms).", idleMs, idleTimeoutMs),
                    "USER_CONTROL",
                    retryAfterMs,
                    idleMs,
                    null,
                    null
                );
                if (idVal != null) err["id"] = idVal;
                WriteMonitorResponse(err);
                return;
            }

            lock (_stateLock)
            {
                _activeIdleTimeoutMs = idleTimeoutMs;
                _takeoverDeltaUnits = takeoverDeltaUnits;
                _accumulatedMouseDelta = 0;
                _takeoverTriggered = false;
                _takeoverReason = null;
                _countdownActive = consentCountdownMs > 0;
            }

            if (consentCountdownMs > 0)
            {
                Stopwatch sw = Stopwatch.StartNew();
                long lastShownSec = -1;
                while (sw.ElapsedMilliseconds < consentCountdownMs)
                {
                    if (_shuttingDown)
                    {
                        break;
                    }
                    bool aborted;
                    string reason;
                    lock (_stateLock)
                    {
                        aborted = _takeoverTriggered;
                        reason = _takeoverReason;
                    }
                    if (aborted)
                    {
                        lock (_stateLock)
                        {
                            _countdownActive = false;
                        }
                        if (showOverlay) HideOverlayUi();
                        var err = Program.BuildErrorDictPublic(
                            string.Format("User cancelled desktop automation during consent countdown ({0}).", reason ?? "user_input"),
                            "CONTROL_DENIED",
                            idleTimeoutMs,
                            0,
                            null,
                            null
                        );
                        if (idVal != null) err["id"] = idVal;
                        WriteMonitorResponse(err);
                        return;
                    }

                    if (showOverlay)
                    {
                        long remainingMs = Math.Max(0, consentCountdownMs - sw.ElapsedMilliseconds);
                        long sec = (long)Math.Ceiling(remainingMs / 1000.0);
                        if (sec != lastShownSec)
                        {
                            lastShownSec = sec;
                            ShowOverlayUi(
                                string.Format("Remote desktop action ({0}) in {1}s — move mouse or press Ctrl+Alt+Shift+Backspace to cancel", toolName, sec),
                                Color.FromArgb(245, 158, 11)
                            );
                        }
                    }

                    int sleepSlice = (int)Math.Min(25, Math.Max(1, consentCountdownMs - sw.ElapsedMilliseconds));
                    Thread.Sleep(sleepSlice);
                }
            }

            string leaseId = Guid.NewGuid().ToString("N");
            lock (_stateLock)
            {
                _countdownActive = false;
                if (_takeoverTriggered)
                {
                    if (showOverlay) HideOverlayUi();
                    var err = Program.BuildErrorDictPublic(
                        string.Format("User cancelled desktop automation during consent countdown ({0}).", _takeoverReason ?? "user_input"),
                        "CONTROL_DENIED",
                        idleTimeoutMs,
                        0,
                        null,
                        null
                    );
                    if (idVal != null) err["id"] = idVal;
                    WriteMonitorResponse(err);
                    return;
                }
                _accumulatedMouseDelta = 0;
                _leaseActive = true;
                _activeLeaseId = leaseId;
                _lastAutomationStartTick = NativeMethods.GetTickCount64();
            }

            if (showOverlay)
            {
                ShowOverlayUi(
                    string.Format("Remote desktop control active ({0}) — move mouse or press Ctrl+Alt+Shift+Backspace to take over", toolName),
                    Color.FromArgb(217, 119, 6)
                );
            }

            var ok = new Dictionary<string, object>();
            ok["ok"] = true;
            if (idVal != null) ok["id"] = idVal;
            ok["leaseId"] = leaseId;
            ok["idleMs"] = idleMs;
            WriteMonitorResponse(ok);
        }

        private void HandleExecCommand(object idVal, Dictionary<string, object> msg)
        {
            object payloadObj;
            if (!msg.TryGetValue("payload", out payloadObj) || !(payloadObj is Dictionary<string, object>))
            {
                var err = Program.BuildErrorDictPublic("Missing payload object for exec command", null, null, null, null, null);
                if (idVal != null) err["id"] = idVal;
                WriteMonitorResponse(err);
                return;
            }

            Dictionary<string, object> payload = (Dictionary<string, object>)payloadObj;
            Dictionary<string, object> execResult = null;
            Exception execError = null;

            Thread staThread = new Thread(new ThreadStart(delegate
            {
                try
                {
                    ThrowIfTakeoverRequested(null);
                    execResult = Program.DispatchAction(payload);
                    execResult["ok"] = true;
                }
                catch (Exception ex)
                {
                    execError = ex;
                }
            }));
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.IsBackground = true;
            staThread.Start();
            staThread.Join();

            lock (_stateLock)
            {
                _lastAutomationEndTick = NativeMethods.GetTickCount64();
            }

            if (execError != null)
            {
                GuiHelperException gex = execError as GuiHelperException;
                if (gex != null)
                {
                    var err = Program.BuildErrorDictPublic(gex.Message, gex.Code, gex.RetryAfterMs, gex.IdleMs, gex.StepIndex, gex.CompletedSteps);
                    if (idVal != null) err["id"] = idVal;
                    WriteMonitorResponse(err);
                    return;
                }
                var genericErr = Program.BuildErrorDictPublic(execError.Message, null, null, null, null, null);
                if (idVal != null) genericErr["id"] = idVal;
                WriteMonitorResponse(genericErr);
                return;
            }

            var resp = new Dictionary<string, object>();
            resp["ok"] = true;
            if (idVal != null) resp["id"] = idVal;
            resp["result"] = execResult;
            WriteMonitorResponse(resp);
        }

        private void HandleReleaseCommand(object idVal)
        {
            lock (_stateLock)
            {
                if (_leaseActive)
                {
                    _lastAutomationEndTick = NativeMethods.GetTickCount64();
                }
                _countdownActive = false;
                _leaseActive = false;
                _activeLeaseId = null;
                _accumulatedMouseDelta = 0;
            }
            HideOverlayUi();
            if (idVal != null)
            {
                var res = new Dictionary<string, object>();
                res["ok"] = true;
                res["id"] = idVal;
                WriteMonitorResponse(res);
            }
        }

        private int RunMessageLoop()
        {
            _window = new MonitorWindow(this);
            _overlay = new GateOverlayForm();
            // Force window handle creation so raw input and hotkey register immediately
            IntPtr h = _window.Handle;
            if (h == IntPtr.Zero)
            {
                return 1;
            }

            Thread stdinThread = new Thread(new ThreadStart(ProcessStdinLoop));
            stdinThread.IsBackground = true;
            stdinThread.Start();

            Application.Run();
            return 0;
        }
    }

    internal sealed class WindowInfo
    {
        public long hwnd;
        public string title;
        public string processName;
        public string className;
        public int pid;
        public int left;
        public int top;
        public int width;
        public int height;
        public bool isMinimized;
        public bool isMaximized;
        public bool isForeground;
        public bool isDesktop;
        public string monitorDevice;
    }

    internal static class Program
    {
        private static readonly JavaScriptSerializer Json = CreateSerializer();

        private static JavaScriptSerializer CreateSerializer()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            return s;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            EnableDpiAwareness();
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            if (args != null && args.Length > 0 && string.Equals(args[0], "--gate-monitor", StringComparison.OrdinalIgnoreCase))
            {
                return DesktopGateMonitor.Run();
            }

            try
            {
                string rawInput = Console.In.ReadToEnd();
                if (string.IsNullOrWhiteSpace(rawInput))
                {
                    WriteError("Missing JSON command payload on stdin");
                    return 1;
                }

                Dictionary<string, object> cmd = Json.Deserialize<Dictionary<string, object>>(rawInput);
                if (cmd == null)
                {
                    WriteError("Invalid JSON command payload");
                    return 1;
                }

                Dictionary<string, object> result = DispatchAction(cmd);
                result["ok"] = true;
                Console.WriteLine(Json.Serialize(result));
                return 0;
            }
            catch (GuiHelperException gex)
            {
                WriteError(gex.Message, gex.Code, gex.RetryAfterMs, gex.IdleMs, gex.StepIndex, gex.CompletedSteps);
                return 1;
            }
            catch (Exception ex)
            {
                WriteError(ex.Message);
                return 1;
            }
        }

        internal static Dictionary<string, object> DispatchAction(Dictionary<string, object> cmd)
        {
            string action = GetString(cmd, "action", "");
            switch (action)
            {
                case "list_windows":
                    return HandleListWindows(cmd);
                case "focus_window":
                    return HandleFocusWindow(cmd);
                case "screenshot":
                    return HandleScreenshot(cmd);
                case "inspect_ui":
                    return HandleInspectUi(cmd);
                case "ui_action":
                    return HandleUiAction(cmd);
                case "mouse":
                    return HandleMouse(cmd);
                case "keyboard":
                    return HandleKeyboard(cmd);
                case "send_prompt":
                    return HandleSendPrompt(cmd);
                case "find_and_act":
                    return HandleFindAndAct(cmd);
                case "open_and_prompt":
                    return HandleOpenAndPrompt(cmd);
                case "batch":
                    return HandleBatch(cmd);
                case "window_manage":
                    return HandleWindowManage(cmd);
                case "clipboard":
                    return HandleClipboard(cmd);
                case "list_processes":
                    return HandleListProcesses(cmd);
                case "system_info":
                    return HandleSystemInfo(cmd);
                default:
                    throw new ArgumentException("Unsupported GUI helper action: " + action);
            }
        }

        internal static string SerializeJson(object obj)
        {
            return Json.Serialize(obj);
        }

        internal static Dictionary<string, object> DeserializeJson(string raw)
        {
            return Json.Deserialize<Dictionary<string, object>>(raw);
        }

        internal static string GetStringPublic(Dictionary<string, object> obj, string key, string fallback)
        {
            return GetString(obj, key, fallback);
        }

        internal static bool GetBoolPublic(Dictionary<string, object> obj, string key, bool fallback)
        {
            return GetBool(obj, key, fallback);
        }

        internal static int GetIntPublic(Dictionary<string, object> obj, string key, int fallback)
        {
            return GetInt(obj, key, fallback);
        }

        internal static Dictionary<string, object> BuildErrorDictPublic(
            string message,
            string code,
            long? retryAfterMs,
            long? idleMs,
            int? stepIndex,
            int? completedSteps
        )
        {
            return BuildErrorDict(message, code, retryAfterMs, idleMs, stepIndex, completedSteps);
        }

        private static void EnableDpiAwareness()
        {
            try
            {
                if (!NativeMethods.SetProcessDpiAwarenessContext((IntPtr)(-4)))
                {
                    NativeMethods.SetProcessDPIAware();
                }
            }
            catch
            {
                try
                {
                    NativeMethods.SetProcessDPIAware();
                }
                catch
                {
                }
            }
        }

        private static Dictionary<string, object> BuildErrorDict(
            string message,
            string code = null,
            long? retryAfterMs = null,
            long? idleMs = null,
            int? stepIndex = null,
            int? completedSteps = null
        )
        {
            var err = new Dictionary<string, object>();
            err["ok"] = false;
            err["error"] = message ?? "Unknown error";
            if (!string.IsNullOrEmpty(code)) err["code"] = code;
            if (retryAfterMs.HasValue) err["retryAfterMs"] = retryAfterMs.Value;
            if (idleMs.HasValue) err["idleMs"] = idleMs.Value;
            if (stepIndex.HasValue) err["stepIndex"] = stepIndex.Value;
            if (completedSteps.HasValue) err["completedSteps"] = completedSteps.Value;
            return err;
        }

        private static void WriteError(
            string message,
            string code = null,
            long? retryAfterMs = null,
            long? idleMs = null,
            int? stepIndex = null,
            int? completedSteps = null
        )
        {
            Console.WriteLine(Json.Serialize(BuildErrorDict(message, code, retryAfterMs, idleMs, stepIndex, completedSteps)));
        }

        private static string GetString(Dictionary<string, object> obj, string key, string fallback)
        {
            object val;
            if (obj.TryGetValue(key, out val) && val != null)
            {
                string text = val as string;
                if (text != null) return text;
                return Convert.ToString(val);
            }
            return fallback;
        }

        private static bool GetBool(Dictionary<string, object> obj, string key, bool fallback)
        {
            object val;
            if (obj.TryGetValue(key, out val) && val != null)
            {
                if (val is bool) return (bool)val;
                bool parsed;
                if (bool.TryParse(Convert.ToString(val), out parsed)) return parsed;
            }
            return fallback;
        }

        private static int GetInt(Dictionary<string, object> obj, string key, int fallback)
        {
            object val;
            if (obj.TryGetValue(key, out val) && val != null)
            {
                try { return Convert.ToInt32(val); } catch { }
            }
            return fallback;
        }

        private static long GetLong(Dictionary<string, object> obj, string key, long fallback)
        {
            object val;
            if (obj.TryGetValue(key, out val) && val != null)
            {
                try { return Convert.ToInt64(val); } catch { }
            }
            return fallback;
        }

        private static double GetDouble(Dictionary<string, object> obj, string key, double fallback)
        {
            object val;
            if (obj.TryGetValue(key, out val) && val != null)
            {
                try { return Convert.ToDouble(val); } catch { }
            }
            return fallback;
        }

        private static bool HasKey(Dictionary<string, object> obj, string key)
        {
            object val;
            return obj.TryGetValue(key, out val) && val != null;
        }

        private static List<string> GetStringList(Dictionary<string, object> obj, string key)
        {
            var list = new List<string>();
            object val;
            if (!obj.TryGetValue(key, out val) || val == null) return list;

            Array arr = val as Array;
            if (arr != null)
            {
                foreach (object item in arr)
                {
                    if (item != null) list.Add(Convert.ToString(item));
                }
                return list;
            }

            System.Collections.ArrayList arrayList = val as System.Collections.ArrayList;
            if (arrayList != null)
            {
                foreach (object item in arrayList)
                {
                    if (item != null) list.Add(Convert.ToString(item));
                }
            }
            return list;
        }

        private static List<Dictionary<string, object>> GetDictList(Dictionary<string, object> obj, string key)
        {
            var list = new List<Dictionary<string, object>>();
            object val;
            if (!obj.TryGetValue(key, out val) || val == null) return list;

            System.Collections.IEnumerable seq = val as System.Collections.IEnumerable;
            if (seq != null && !(val is string))
            {
                foreach (object item in seq)
                {
                    Dictionary<string, object> dict = item as Dictionary<string, object>;
                    if (dict != null) list.Add(dict);
                }
            }
            return list;
        }

        private static bool IsAntigravityProcessName(string processName)
        {
            if (string.IsNullOrEmpty(processName)) return false;
            return string.Equals(processName, "Antigravity", StringComparison.OrdinalIgnoreCase);
        }

        private static NativeMethods.RECT GetAccurateWindowRect(IntPtr hwnd)
        {
            NativeMethods.RECT rect;
            int hr = NativeMethods.DwmGetWindowAttribute(
                hwnd,
                NativeMethods.DWMWA_EXTENDED_FRAME_BOUNDS,
                out rect,
                Marshal.SizeOf(typeof(NativeMethods.RECT))
            );
            if (hr == 0 && (rect.Right - rect.Left) > 0 && (rect.Bottom - rect.Top) > 0)
            {
                return rect;
            }
            NativeMethods.GetWindowRect(hwnd, out rect);
            return rect;
        }

        private static bool IsWindowCloaked(IntPtr hwnd)
        {
            int cloaked = 0;
            int hr = NativeMethods.DwmGetWindowAttribute(hwnd, NativeMethods.DWMWA_CLOAKED, out cloaked, sizeof(int));
            return hr == 0 && cloaked != 0;
        }

        private static string SafeGetProcessName(uint pid)
        {
            try
            {
                using (Process proc = Process.GetProcessById((int)pid))
                {
                    return proc.ProcessName ?? "";
                }
            }
            catch
            {
                return "";
            }
        }

        private static WindowInfo ReadWindowInfo(IntPtr hwnd, IntPtr fgHwnd)
        {
            int len = NativeMethods.GetWindowTextLength(hwnd);
            StringBuilder titleSb = new StringBuilder(Math.Max(1, len + 1));
            if (len > 0)
            {
                NativeMethods.GetWindowText(hwnd, titleSb, titleSb.Capacity);
            }

            StringBuilder classSb = new StringBuilder(256);
            NativeMethods.GetClassName(hwnd, classSb, classSb.Capacity);

            uint pid = 0;
            NativeMethods.GetWindowThreadProcessId(hwnd, out pid);
            string procName = SafeGetProcessName(pid);

            NativeMethods.RECT r = GetAccurateWindowRect(hwnd);
            int width = Math.Max(0, r.Right - r.Left);
            int height = Math.Max(0, r.Bottom - r.Top);

            string monitorDevice = "";
            try
            {
                Screen scr = Screen.FromRectangle(new Rectangle(r.Left, r.Top, Math.Max(1, width), Math.Max(1, height)));
                monitorDevice = scr.DeviceName ?? "";
            }
            catch
            {
            }

            var info = new WindowInfo();
            info.hwnd = hwnd.ToInt64();
            info.title = titleSb.ToString();
            info.processName = procName;
            info.className = classSb.ToString();
            info.pid = (int)pid;
            info.left = r.Left;
            info.top = r.Top;
            info.width = width;
            info.height = height;
            info.isMinimized = NativeMethods.IsIconic(hwnd);
            info.isMaximized = NativeMethods.IsZoomed(hwnd);
            info.isForeground = hwnd == fgHwnd;
            info.isDesktop = false;
            info.monitorDevice = monitorDevice;
            return info;
        }

        private static string NormalizeProcessFilter(string processName)
        {
            if (string.IsNullOrWhiteSpace(processName)) return "";
            string trimmed = processName.Trim();
            if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                trimmed = trimmed.Substring(0, trimmed.Length - 4);
            }
            return trimmed;
        }

        private static bool ProcessMatchesFilter(string actualProcName, string filter)
        {
            string cleanFilter = NormalizeProcessFilter(filter);
            if (string.IsNullOrEmpty(cleanFilter)) return true;
            string cleanActual = NormalizeProcessFilter(actualProcName);
            if (string.Equals(cleanActual, cleanFilter, StringComparison.OrdinalIgnoreCase)) return true;
            return cleanActual.IndexOf(cleanFilter, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsNoiseShellWindow(WindowInfo info)
        {
            if (info == null) return true;
            if (!info.isMinimized && (info.width <= 0 || info.height <= 0)) return true;
            if (string.IsNullOrWhiteSpace(info.title)) return true;
            if (string.Equals(info.className, "Progman", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(info.className, "Windows.UI.Core.CoreWindow", StringComparison.OrdinalIgnoreCase) && info.width < 10)
            {
                return true;
            }
            if (string.Equals(info.title, "MSCTFIME UI", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(info.title, "Default IME", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        private static List<WindowInfo> EnumerateWindows(string processFilter, bool includeUntitled)
        {
            var results = new List<WindowInfo>();
            IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
            var procCache = new Dictionary<uint, string>();

            NativeMethods.EnumWindows(delegate(IntPtr hwnd, IntPtr lParam)
            {
                if (!NativeMethods.IsWindowVisible(hwnd)) return true;
                if (IsWindowCloaked(hwnd)) return true;

                uint pid = 0;
                NativeMethods.GetWindowThreadProcessId(hwnd, out pid);
                string procName;
                if (!procCache.TryGetValue(pid, out procName))
                {
                    procName = SafeGetProcessName(pid);
                    procCache[pid] = procName;
                }

                if (!string.IsNullOrWhiteSpace(processFilter) && !ProcessMatchesFilter(procName, processFilter))
                {
                    return true;
                }

                WindowInfo info = ReadWindowInfo(hwnd, fgHwnd);
                if (!includeUntitled && IsNoiseShellWindow(info))
                {
                    return true;
                }

                results.Add(info);
                return true;
            }, IntPtr.Zero);

            return results;
        }

        private static WindowInfo CreateDesktopWindowInfo()
        {
            Rectangle vs = SystemInformation.VirtualScreen;
            var info = new WindowInfo();
            info.hwnd = 0;
            info.title = "Windows Virtual Desktop";
            info.processName = "Desktop";
            info.className = "VirtualScreen";
            info.pid = 0;
            info.left = vs.Left;
            info.top = vs.Top;
            info.width = vs.Width;
            info.height = vs.Height;
            info.isMinimized = false;
            info.isMaximized = false;
            info.isForeground = false;
            info.isDesktop = true;
            info.monitorDevice = "ALL";
            return info;
        }

        private static Dictionary<string, object> WindowToDict(WindowInfo w)
        {
            var d = new Dictionary<string, object>();
            d["hwnd"] = w.hwnd;
            d["title"] = w.title;
            d["processName"] = w.processName;
            d["className"] = w.className;
            d["pid"] = w.pid;
            var bounds = new Dictionary<string, object>();
            bounds["left"] = w.left;
            bounds["top"] = w.top;
            bounds["width"] = w.width;
            bounds["height"] = w.height;
            d["bounds"] = bounds;
            d["isMinimized"] = w.isMinimized;
            d["isMaximized"] = w.isMaximized;
            d["isForeground"] = w.isForeground;
            if (w.isDesktop) d["isDesktop"] = true;
            d["monitorDevice"] = w.monitorDevice;
            return d;
        }

        private static List<object> GetMonitorDescriptions()
        {
            var screens = new List<object>();
            Screen[] all = Screen.AllScreens;
            for (int i = 0; i < all.Length; i++)
            {
                Screen s = all[i];
                var sd = new Dictionary<string, object>();
                sd["index"] = i;
                sd["deviceName"] = s.DeviceName;
                sd["primary"] = s.Primary;
                var b = new Dictionary<string, object>();
                b["left"] = s.Bounds.Left;
                b["top"] = s.Bounds.Top;
                b["width"] = s.Bounds.Width;
                b["height"] = s.Bounds.Height;
                sd["bounds"] = b;
                var wa = new Dictionary<string, object>();
                wa["left"] = s.WorkingArea.Left;
                wa["top"] = s.WorkingArea.Top;
                wa["width"] = s.WorkingArea.Width;
                wa["height"] = s.WorkingArea.Height;
                sd["workingArea"] = wa;
                screens.Add(sd);
            }
            return screens;
        }

        private static Dictionary<string, object> GetVirtualScreenDict()
        {
            Rectangle vs = SystemInformation.VirtualScreen;
            var d = new Dictionary<string, object>();
            d["left"] = vs.Left;
            d["top"] = vs.Top;
            d["width"] = vs.Width;
            d["height"] = vs.Height;
            return d;
        }

        private static WindowInfo ResolveTargetWindow(Dictionary<string, object> cmd, string preferredDefaultProcess)
        {
            if (GetBool(cmd, "desktop", false))
            {
                return CreateDesktopWindowInfo();
            }

            long requestedHwnd = GetLong(cmd, "hwnd", 0);
            string processName = GetString(cmd, "processName", "");
            string titleContains = GetString(cmd, "titleContains", "");

            if (requestedHwnd > 0)
            {
                IntPtr h = (IntPtr)requestedHwnd;
                if (NativeMethods.IsWindow(h))
                {
                    return ReadWindowInfo(h, NativeMethods.GetForegroundWindow());
                }
                throw new InvalidOperationException(
                    string.Format("No open window found with hwnd {0}. Call agy_gui_list_windows to inspect available windows.", requestedHwnd)
                );
            }

            List<WindowInfo> windows = EnumerateWindows(processName, false);
            if (windows.Count == 0 && !string.IsNullOrWhiteSpace(processName))
            {
                windows = EnumerateWindows(processName, true);
            }

            if (windows.Count == 0)
            {
                if (!string.IsNullOrWhiteSpace(processName))
                {
                    throw new InvalidOperationException(
                        string.Format("No visible window found for process \"{0}\".", processName)
                    );
                }
                throw new InvalidOperationException("No visible top-level application windows were found.");
            }

            List<WindowInfo> candidates = new List<WindowInfo>();
            if (!string.IsNullOrWhiteSpace(titleContains))
            {
                foreach (WindowInfo w in windows)
                {
                    if (w.title != null && w.title.IndexOf(titleContains, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        candidates.Add(w);
                    }
                }
                if (candidates.Count == 0)
                {
                    throw new InvalidOperationException(
                        string.Format("No visible window matched title filter \"{0}\"{1}.",
                            titleContains,
                            string.IsNullOrWhiteSpace(processName) ? "" : " in process \"" + processName + "\"")
                    );
                }
            }
            else if (string.IsNullOrWhiteSpace(processName))
            {
                if (!string.IsNullOrWhiteSpace(preferredDefaultProcess))
                {
                    foreach (WindowInfo w in windows)
                    {
                        if (ProcessMatchesFilter(w.processName, preferredDefaultProcess))
                        {
                            candidates.Add(w);
                        }
                    }
                }
                if (candidates.Count == 0)
                {
                    candidates.AddRange(windows);
                }
            }
            else
            {
                candidates.AddRange(windows);
            }

            foreach (WindowInfo w in candidates)
            {
                if (w.isForeground && !w.isMinimized) return w;
            }

            if (string.IsNullOrWhiteSpace(processName) && string.IsNullOrWhiteSpace(titleContains))
            {
                foreach (WindowInfo w in candidates)
                {
                    if (IsAntigravityProcessName(w.processName) && !w.isMinimized) return w;
                }
            }

            WindowInfo best = null;
            long bestArea = -1;
            foreach (WindowInfo w in candidates)
            {
                if (w.isMinimized) continue;
                long area = (long)w.width * (long)w.height;
                if (area > bestArea)
                {
                    bestArea = area;
                    best = w;
                }
            }
            return best ?? candidates[0];
        }

        private static WindowInfo ResolveTargetAntigravityWindow(Dictionary<string, object> cmd)
        {
            return ResolveTargetWindow(cmd, "");
        }

        private static WindowInfo FocusWindowInternal(IntPtr hwnd, string windowState, Dictionary<string, object> moveBounds, bool allowAltTabFallback = true)
        {
            if (string.Equals(windowState, "minimize", StringComparison.OrdinalIgnoreCase))
            {
                NativeMethods.ShowWindow(hwnd, NativeMethods.SW_MINIMIZE);
                Thread.Sleep(100);
                return ReadWindowInfo(hwnd, NativeMethods.GetForegroundWindow());
            }

            if (string.Equals(windowState, "focus", StringComparison.OrdinalIgnoreCase) &&
                moveBounds == null &&
                !NativeMethods.IsIconic(hwnd) &&
                NativeMethods.IsWindowVisible(hwnd) &&
                NativeMethods.GetForegroundWindow() == hwnd)
            {
                return ReadWindowInfo(hwnd, hwnd);
            }

            bool wasMinimized = NativeMethods.IsIconic(hwnd);
            bool wasHidden = !NativeMethods.IsWindowVisible(hwnd);
            if (string.Equals(windowState, "maximize", StringComparison.OrdinalIgnoreCase))
            {
                NativeMethods.ShowWindow(hwnd, NativeMethods.SW_MAXIMIZE);
            }
            else if (
                wasMinimized ||
                string.Equals(windowState, "restore", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(windowState, "normal", StringComparison.OrdinalIgnoreCase)
            )
            {
                NativeMethods.ShowWindow(hwnd, NativeMethods.SW_RESTORE);
            }
            else if (wasHidden)
            {
                // Re-assert WS_VISIBLE without un-maximizing an already zoomed window
                NativeMethods.ShowWindow(hwnd, NativeMethods.SW_SHOW);
            }

            if (moveBounds != null)
            {
                int left = GetInt(moveBounds, "left", 0);
                int top = GetInt(moveBounds, "top", 0);
                int width = Math.Max(200, GetInt(moveBounds, "width", 1200));
                int height = Math.Max(200, GetInt(moveBounds, "height", 800));
                NativeMethods.MoveWindow(hwnd, left, top, width, height, true);
            }

            IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
            if (fgHwnd != hwnd || !NativeMethods.IsWindowVisible(hwnd))
            {
                WithAttachedForegroundInput(hwnd, () =>
                {
                    NativeMethods.BringWindowToTop(hwnd);
                    if (!NativeMethods.IsWindowVisible(hwnd) ||
                        (!NativeMethods.IsZoomed(hwnd) && !string.Equals(windowState, "maximize", StringComparison.OrdinalIgnoreCase)))
                    {
                        NativeMethods.ShowWindow(hwnd, NativeMethods.SW_SHOW);
                    }
                    NativeMethods.SetForegroundWindow(hwnd);
                });

                // Avoid SwitchToThisWindow (fAltTab=true can hide/toggle sibling WindowsTerminal XAML windows);
                // ensure visibility and re-attempt foreground safely with SetWindowPos + SetForegroundWindow,
                // plus a brief Alt-key + AttachThreadInput retry if Windows still blocks SetForegroundWindow.
                if (allowAltTabFallback && (NativeMethods.GetForegroundWindow() != hwnd || !NativeMethods.IsWindowVisible(hwnd)))
                {
                    NativeMethods.SetWindowPos(
                        hwnd,
                        IntPtr.Zero,
                        0,
                        0,
                        0,
                        0,
                        NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOZORDER | NativeMethods.SWP_SHOWWINDOW
                    );
                    NativeMethods.BringWindowToTop(hwnd);
                    NativeMethods.SetForegroundWindow(hwnd);

                    if (NativeMethods.GetForegroundWindow() != hwnd)
                    {
                        // Brief Alt-key tap unlocks SetForegroundWindow when foreground lock is active
                        SendKeyEvent(0x12, false);
                        SendKeyEvent(0x12, true);
                        Thread.Sleep(25);

                        WithAttachedForegroundInput(hwnd, () =>
                        {
                            NativeMethods.BringWindowToTop(hwnd);
                            NativeMethods.SetForegroundWindow(hwnd);
                        });
                    }
                }
            }

            Thread.Sleep((wasMinimized || wasHidden) ? 110 : 70);
            return ReadWindowInfo(hwnd, NativeMethods.GetForegroundWindow());
        }

        private static void WithAttachedForegroundInput(IntPtr hwnd, Action action)
        {
            IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
            uint curThread = NativeMethods.GetCurrentThreadId();
            uint dummyPid;
            uint fgThread = fgHwnd != IntPtr.Zero ? NativeMethods.GetWindowThreadProcessId(fgHwnd, out dummyPid) : 0;
            uint targetThread = NativeMethods.GetWindowThreadProcessId(hwnd, out dummyPid);

            bool attachedFg = false;
            bool attachedTarget = false;
            try
            {
                if (fgThread != 0 && fgThread != curThread)
                {
                    attachedFg = NativeMethods.AttachThreadInput(curThread, fgThread, true);
                }
                if (targetThread != 0 && targetThread != curThread && targetThread != fgThread)
                {
                    attachedTarget = NativeMethods.AttachThreadInput(curThread, targetThread, true);
                }
                action();
            }
            finally
            {
                if (attachedTarget) NativeMethods.AttachThreadInput(curThread, targetThread, false);
                if (attachedFg) NativeMethods.AttachThreadInput(curThread, fgThread, false);
            }
        }

        private static void RestoreUnminimizedVisibleWindow(IntPtr hwnd, bool noActivate, int sleepMs)
        {
            if (NativeMethods.IsIconic(hwnd) || NativeMethods.IsZoomed(hwnd) || !NativeMethods.IsWindowVisible(hwnd))
            {
                NativeMethods.ShowWindow(hwnd, noActivate ? NativeMethods.SW_SHOWNOACTIVATE : NativeMethods.SW_RESTORE);
                Thread.Sleep(sleepMs);
            }
        }

        private static bool RestorePreviousForegroundWindow(IntPtr prevFg, long targetHwnd)
        {
            if (prevFg == IntPtr.Zero || (long)prevFg == targetHwnd) return false;
            if (!NativeMethods.IsWindow(prevFg) || NativeMethods.IsIconic(prevFg) || !NativeMethods.IsWindowVisible(prevFg)) return false;
            try
            {
                FocusWindowInternal(prevFg, "focus", null, false);
                return NativeMethods.GetForegroundWindow() == prevFg;
            }
            catch
            {
                return false;
            }
        }

        private static Dictionary<string, object> HandleListWindows(Dictionary<string, object> cmd)
        {
            string processFilter = GetString(cmd, "processName", "");
            string titleContains = GetString(cmd, "titleContains", "");
            bool antigravityOnly = GetBool(cmd, "antigravityOnly", false);
            if (antigravityOnly && string.IsNullOrWhiteSpace(processFilter))
            {
                processFilter = "Antigravity";
            }

            List<WindowInfo> windows = EnumerateWindows(processFilter, false);
            var list = new List<object>();
            foreach (WindowInfo w in windows)
            {
                if (!string.IsNullOrWhiteSpace(titleContains) &&
                    (w.title == null || w.title.IndexOf(titleContains, StringComparison.OrdinalIgnoreCase) < 0))
                {
                    continue;
                }
                list.Add(WindowToDict(w));
            }

            var res = new Dictionary<string, object>();
            res["count"] = list.Count;
            res["windows"] = list;
            res["screens"] = GetMonitorDescriptions();
            res["virtualScreen"] = GetVirtualScreenDict();
            return res;
        }

        private static Dictionary<string, object> HandleFocusWindow(Dictionary<string, object> cmd)
        {
            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (target.isDesktop)
            {
                throw new InvalidOperationException("Cannot focus virtual desktop handle; omit desktop=true or specify a window.");
            }
            string windowState = GetString(cmd, "windowState", "focus");

            Dictionary<string, object> moveBounds = null;
            object rawBounds;
            if (cmd.TryGetValue("bounds", out rawBounds) && rawBounds is Dictionary<string, object>)
            {
                moveBounds = (Dictionary<string, object>)rawBounds;
            }

            WindowInfo updated = FocusWindowInternal((IntPtr)target.hwnd, windowState, moveBounds);
            var res = new Dictionary<string, object>();
            res["window"] = WindowToDict(updated);
            return res;
        }

        private static Screen ResolveTargetScreenForWindow(IntPtr hwnd, int requestedMonitorIndex)
        {
            Screen[] all = Screen.AllScreens;
            if (requestedMonitorIndex >= 0 && requestedMonitorIndex < all.Length)
            {
                return all[requestedMonitorIndex];
            }
            return Screen.FromHandle(hwnd);
        }

        private static Dictionary<string, object> HandleWindowManage(Dictionary<string, object> cmd)
        {
            string manageAction = GetString(cmd, "manageAction", "focus").ToLowerInvariant();
            int monitorIndex = GetInt(cmd, "monitorIndex", -1);
            bool restoreFocus = GetBool(cmd, "restoreFocus", false);
            bool noActivate = GetBool(cmd, "noActivate", false);
            long explicitRestoreHwnd = GetLong(cmd, "restoreHwnd", 0);
            IntPtr prevFg = explicitRestoreHwnd > 0 ? (IntPtr)explicitRestoreHwnd : (restoreFocus ? NativeMethods.GetForegroundWindow() : IntPtr.Zero);

            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (target.isDesktop || target.hwnd == 0)
            {
                throw new InvalidOperationException("Window lifecycle action requires a real window target (processName, titleContains, or hwnd).");
            }

            IntPtr hwnd = (IntPtr)target.hwnd;
            var res = new Dictionary<string, object>();
            res["manageAction"] = manageAction;

            if (manageAction == "close")
            {
                IntPtr consoleHwnd = NativeMethods.GetConsoleWindow();
                if (target.pid == Process.GetCurrentProcess().Id || (consoleHwnd != IntPtr.Zero && hwnd == consoleHwnd))
                {
                    throw new InvalidOperationException("Refusing to close the bridge helper's own host or console window.");
                }
                bool posted = NativeMethods.PostMessage(hwnd, NativeMethods.WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                Thread.Sleep(120);
                res["closedRequested"] = posted;
                res["stillOpen"] = NativeMethods.IsWindow(hwnd);
                res["window"] = WindowToDict(target);
                return res;
            }

            if (manageAction == "maximize" && monitorIndex >= 0)
            {
                RestoreUnminimizedVisibleWindow(hwnd, noActivate, 60);
                Screen maxScr = ResolveTargetScreenForWindow(hwnd, monitorIndex);
                Rectangle maxWa = maxScr.WorkingArea;
                if (noActivate)
                {
                    NativeMethods.SetWindowPos(
                        hwnd,
                        IntPtr.Zero,
                        maxWa.Left,
                        maxWa.Top,
                        maxWa.Width,
                        maxWa.Height,
                        NativeMethods.SWP_NOZORDER | NativeMethods.SWP_NOACTIVATE | NativeMethods.SWP_SHOWWINDOW
                    );
                    Thread.Sleep(50);
                    res["window"] = WindowToDict(ReadWindowInfo(hwnd, NativeMethods.GetForegroundWindow()));
                }
                else
                {
                    int mw = Math.Min(Math.Max(600, target.width), maxWa.Width);
                    int mh = Math.Min(Math.Max(400, target.height), maxWa.Height);
                    NativeMethods.MoveWindow(hwnd, maxWa.Left + 20, maxWa.Top + 20, mw, mh, false);
                    Thread.Sleep(40);
                    WindowInfo maxState = FocusWindowInternal(hwnd, "maximize", null);
                    res["window"] = WindowToDict(maxState);
                }
                if (restoreFocus)
                {
                    res["focusRestored"] = RestorePreviousForegroundWindow(prevFg, target.hwnd);
                }
                return res;
            }

            if (manageAction == "minimize" || manageAction == "maximize" || manageAction == "restore" || manageAction == "focus" || manageAction == "normal")
            {
                WindowInfo updatedState = FocusWindowInternal(hwnd, manageAction, null);
                res["window"] = WindowToDict(updatedState);
                if (restoreFocus && manageAction != "focus")
                {
                    res["focusRestored"] = RestorePreviousForegroundWindow(prevFg, target.hwnd);
                }
                return res;
            }

            // Prepare window out of minimized/maximized/hidden state before snapping or moving
            RestoreUnminimizedVisibleWindow(hwnd, noActivate, 80);

            Screen scr = ResolveTargetScreenForWindow(hwnd, monitorIndex);
            Rectangle wa = scr.WorkingArea;
            int destX = target.left;
            int destY = target.top;
            int destW = target.width;
            int destH = target.height;

            switch (manageAction)
            {
                case "snap_left":
                    destX = wa.Left;
                    destY = wa.Top;
                    destW = wa.Width / 2;
                    destH = wa.Height;
                    break;
                case "snap_right":
                    destX = wa.Left + wa.Width / 2;
                    destY = wa.Top;
                    destW = wa.Width - wa.Width / 2;
                    destH = wa.Height;
                    break;
                case "snap_top_left":
                    destX = wa.Left;
                    destY = wa.Top;
                    destW = wa.Width / 2;
                    destH = wa.Height / 2;
                    break;
                case "snap_top_right":
                    destX = wa.Left + wa.Width / 2;
                    destY = wa.Top;
                    destW = wa.Width - wa.Width / 2;
                    destH = wa.Height / 2;
                    break;
                case "snap_bottom_left":
                    destX = wa.Left;
                    destY = wa.Top + wa.Height / 2;
                    destW = wa.Width / 2;
                    destH = wa.Height - wa.Height / 2;
                    break;
                case "snap_bottom_right":
                    destX = wa.Left + wa.Width / 2;
                    destY = wa.Top + wa.Height / 2;
                    destW = wa.Width - wa.Width / 2;
                    destH = wa.Height - wa.Height / 2;
                    break;
                case "switch_monitor":
                    if (monitorIndex < 0 || monitorIndex >= Screen.AllScreens.Length)
                    {
                        throw new ArgumentException("monitorIndex out of range for switch_monitor");
                    }
                    destW = Math.Min(Math.Max(400, target.width), wa.Width);
                    destH = Math.Min(Math.Max(300, target.height), wa.Height);
                    destX = wa.Left + Math.Max(0, (wa.Width - destW) / 2);
                    destY = wa.Top + Math.Max(0, (wa.Height - destH) / 2);
                    break;
                case "move_resize":
                    object rawBounds;
                    Dictionary<string, object> boundsDict = cmd;
                    if (cmd.TryGetValue("bounds", out rawBounds) && rawBounds is Dictionary<string, object>)
                    {
                        boundsDict = (Dictionary<string, object>)rawBounds;
                    }
                    destX = GetInt(boundsDict, "left", target.left);
                    destY = GetInt(boundsDict, "top", target.top);
                    destW = Math.Max(200, GetInt(boundsDict, "width", target.width));
                    destH = Math.Max(150, GetInt(boundsDict, "height", target.height));
                    break;
                default:
                    throw new ArgumentException("Unsupported manageAction: " + manageAction);
            }

            if (noActivate)
            {
                NativeMethods.SetWindowPos(
                    hwnd,
                    IntPtr.Zero,
                    destX,
                    destY,
                    destW,
                    destH,
                    NativeMethods.SWP_NOZORDER | NativeMethods.SWP_NOACTIVATE | NativeMethods.SWP_SHOWWINDOW
                );
                res["window"] = WindowToDict(ReadWindowInfo(hwnd, NativeMethods.GetForegroundWindow()));
            }
            else
            {
                NativeMethods.MoveWindow(hwnd, destX, destY, destW, destH, true);
                WindowInfo updated = FocusWindowInternal(hwnd, "focus", null);
                res["window"] = WindowToDict(updated);
            }
            if (restoreFocus)
            {
                res["focusRestored"] = RestorePreviousForegroundWindow(prevFg, target.hwnd);
            }
            return res;
        }

        private static Dictionary<string, object> HandleClipboard(Dictionary<string, object> cmd)
        {
            string clipAction = GetString(cmd, "clipboardAction", "get").ToLowerInvariant();
            var res = new Dictionary<string, object>();
            res["clipboardAction"] = clipAction;

            switch (clipAction)
            {
                case "get":
                    string currentText = "";
                    bool containsText = false;
                    WithClipboardRetry(() =>
                    {
                        containsText = Clipboard.ContainsText();
                        currentText = containsText ? (Clipboard.GetText(TextDataFormat.UnicodeText) ?? "") : "";
                    }, false, 35);
                    res["containsText"] = containsText;
                    res["length"] = currentText.Length;
                    res["text"] = currentText;
                    return res;

                case "set":
                    string text = GetString(cmd, "text", "");
                    SetClipboardTextSafe(text);
                    res["length"] = text.Length;
                    res["updated"] = true;
                    return res;

                case "clear":
                    WithClipboardRetry(() => Clipboard.Clear(), false, 35);
                    res["cleared"] = true;
                    return res;

                default:
                    throw new ArgumentException("Unsupported clipboardAction: " + clipAction);
            }
        }

        private static Dictionary<string, object> HandleListProcesses(Dictionary<string, object> cmd)
        {
            string nameContains = GetString(cmd, "nameContains", "");
            bool onlyWithWindow = GetBool(cmd, "onlyWithWindow", false);
            int limit = Math.Max(1, Math.Min(300, GetInt(cmd, "limit", 80)));

            Process[] all = Process.GetProcesses();
            var items = new List<Dictionary<string, object>>();

            foreach (Process p in all)
            {
                try
                {
                    string pname = p.ProcessName ?? "";
                    if (!string.IsNullOrWhiteSpace(nameContains) &&
                        pname.IndexOf(nameContains, StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        continue;
                    }
                    string winTitle = "";
                    try { winTitle = p.MainWindowTitle ?? ""; } catch { }
                    if (onlyWithWindow && string.IsNullOrWhiteSpace(winTitle) && p.MainWindowHandle == IntPtr.Zero)
                    {
                        continue;
                    }

                    long wsBytes = 0;
                    try { wsBytes = p.WorkingSet64; } catch { }

                    var d = new Dictionary<string, object>();
                    d["pid"] = p.Id;
                    d["name"] = pname;
                    if (!string.IsNullOrEmpty(winTitle)) d["windowTitle"] = Truncate(winTitle, 140);
                    d["memoryMb"] = Math.Round(wsBytes / (1024.0 * 1024.0), 1);
                    items.Add(d);
                }
                catch
                {
                }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }

            items.Sort(delegate(Dictionary<string, object> a, Dictionary<string, object> b)
            {
                double ma = Convert.ToDouble(a["memoryMb"]);
                double mb = Convert.ToDouble(b["memoryMb"]);
                return mb.CompareTo(ma);
            });

            var clipped = new List<object>();
            for (int i = 0; i < items.Count && i < limit; i++)
            {
                clipped.Add(items[i]);
            }

            var res = new Dictionary<string, object>();
            res["totalMatched"] = items.Count;
            res["returnedCount"] = clipped.Count;
            res["processes"] = clipped;
            return res;
        }

        private static Dictionary<string, object> HandleSystemInfo(Dictionary<string, object> cmd)
        {
            var mem = new NativeMethods.MEMORYSTATUSEX();
            mem.dwLength = (uint)Marshal.SizeOf(typeof(NativeMethods.MEMORYSTATUSEX));
            bool hasMem = NativeMethods.GlobalMemoryStatusEx(ref mem);

            var drives = new List<object>();
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    var dd = new Dictionary<string, object>();
                    dd["name"] = d.Name;
                    dd["driveType"] = d.DriveType.ToString();
                    dd["totalGb"] = Math.Round(d.TotalSize / (1024.0 * 1024.0 * 1024.0), 2);
                    dd["freeGb"] = Math.Round(d.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 2);
                    drives.Add(dd);
                }
                catch
                {
                }
            }

            IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
            Dictionary<string, object> fgDict = null;
            if (fgHwnd != IntPtr.Zero && NativeMethods.IsWindow(fgHwnd))
            {
                fgDict = WindowToDict(ReadWindowInfo(fgHwnd, fgHwnd));
            }

            var res = new Dictionary<string, object>();
            res["machineName"] = Environment.MachineName;
            res["userName"] = Environment.UserName;
            res["osVersion"] = Environment.OSVersion.VersionString;
            res["processorCount"] = Environment.ProcessorCount;
            res["uptimeSeconds"] = Math.Round(NativeMethods.GetTickCount64() / 1000.0, 1);
            if (hasMem)
            {
                res["memoryLoadPercent"] = (int)mem.dwMemoryLoad;
                res["totalPhysicalMb"] = Math.Round(mem.ullTotalPhys / (1024.0 * 1024.0), 1);
                res["availablePhysicalMb"] = Math.Round(mem.ullAvailPhys / (1024.0 * 1024.0), 1);
            }
            res["drives"] = drives;
            res["screens"] = GetMonitorDescriptions();
            res["virtualScreen"] = GetVirtualScreenDict();
            if (fgDict != null) res["activeWindow"] = fgDict;
            return res;
        }

        private static Dictionary<string, object> CaptureWindowImageDict(
            WindowInfo target,
            int maxWidth,
            string format,
            int quality,
            bool drawCursor,
            bool usePrintWindow
        )
        {
            if (target.isMinimized || target.width <= 0 || target.height <= 0)
            {
                throw new InvalidOperationException(
                    "Target window is minimized or has zero visible dimensions; pass focusFirst: true or restore it with win_window_manage / agy_gui_focus_window."
                );
            }

            int srcWidth = target.width;
            int srcHeight = target.height;

            using (Bitmap rawBmp = new Bitmap(srcWidth, srcHeight, PixelFormat.Format32bppArgb))
            {
                bool captured = false;
                if (usePrintWindow && !target.isDesktop && target.hwnd != 0)
                {
                    using (Graphics g = Graphics.FromImage(rawBmp))
                    {
                        IntPtr hdc = g.GetHdc();
                        try
                        {
                            captured = NativeMethods.PrintWindow((IntPtr)target.hwnd, hdc, NativeMethods.PW_RENDERFULLCONTENT);
                        }
                        finally
                        {
                            g.ReleaseHdc(hdc);
                        }
                    }
                }

                if (!captured)
                {
                    using (Graphics g = Graphics.FromImage(rawBmp))
                    {
                        g.CopyFromScreen(target.left, target.top, 0, 0, new Size(srcWidth, srcHeight), CopyPixelOperation.SourceCopy);
                    }
                }

                NativeMethods.POINT cursorPt;
                bool hasCursor = NativeMethods.GetCursorPos(out cursorPt);
                if (drawCursor && hasCursor)
                {
                    int relCx = cursorPt.X - target.left;
                    int relCy = cursorPt.Y - target.top;
                    if (relCx >= 0 && relCx < srcWidth && relCy >= 0 && relCy < srcHeight)
                    {
                        using (Graphics cg = Graphics.FromImage(rawBmp))
                        {
                            cg.SmoothingMode = SmoothingMode.AntiAlias;
                            using (Pen outer = new Pen(Color.White, 4))
                            using (Pen inner = new Pen(Color.Red, 2))
                            {
                                cg.DrawEllipse(outer, relCx - 8, relCy - 8, 16, 16);
                                cg.DrawEllipse(inner, relCx - 8, relCy - 8, 16, 16);
                            }
                        }
                    }
                }

                int outWidth = srcWidth;
                int outHeight = srcHeight;
                Bitmap outBmp = rawBmp;
                bool ownsOutBmp = false;

                if (maxWidth > 0 && srcWidth > maxWidth)
                {
                    outWidth = maxWidth;
                    outHeight = Math.Max(1, (int)Math.Round((double)srcHeight * maxWidth / srcWidth));
                    outBmp = new Bitmap(outWidth, outHeight, PixelFormat.Format24bppRgb);
                    ownsOutBmp = true;
                    using (Graphics sg = Graphics.FromImage(outBmp))
                    {
                        sg.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        sg.SmoothingMode = SmoothingMode.HighQuality;
                        sg.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        sg.DrawImage(rawBmp, 0, 0, outWidth, outHeight);
                    }
                }

                try
                {
                    string normalizedFmt = string.Equals(format, "png", StringComparison.OrdinalIgnoreCase) ? "png" : "jpeg";
                    byte[] bytes;
                    string mimeType;

                    using (MemoryStream ms = new MemoryStream())
                    {
                        if (normalizedFmt == "png")
                        {
                            outBmp.Save(ms, ImageFormat.Png);
                            mimeType = "image/png";
                        }
                        else
                        {
                            ImageCodecInfo jpegCodec = null;
                            ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
                            foreach (ImageCodecInfo c in codecs)
                            {
                                if (c.FormatID == ImageFormat.Jpeg.Guid)
                                {
                                    jpegCodec = c;
                                    break;
                                }
                            }
                            if (jpegCodec != null)
                            {
                                int clampedQ = Math.Max(20, Math.Min(100, quality));
                                using (EncoderParameters encParams = new EncoderParameters(1))
                                {
                                    encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)clampedQ);
                                    outBmp.Save(ms, jpegCodec, encParams);
                                }
                            }
                            else
                            {
                                outBmp.Save(ms, ImageFormat.Jpeg);
                            }
                            mimeType = "image/jpeg";
                        }
                        bytes = ms.ToArray();
                    }

                    var payload = new Dictionary<string, object>();
                    payload["imageBase64"] = Convert.ToBase64String(bytes);
                    payload["mimeType"] = mimeType;
                    payload["byteLength"] = bytes.Length;
                    payload["capturedWidth"] = outWidth;
                    payload["capturedHeight"] = outHeight;
                    payload["scaleX"] = (double)srcWidth / (double)outWidth;
                    payload["scaleY"] = (double)srcHeight / (double)outHeight;
                    payload["window"] = WindowToDict(target);
                    if (hasCursor)
                    {
                        var cp = new Dictionary<string, object>();
                        cp["screenX"] = cursorPt.X;
                        cp["screenY"] = cursorPt.Y;
                        cp["relX"] = cursorPt.X - target.left;
                        cp["relY"] = cursorPt.Y - target.top;
                        payload["cursor"] = cp;
                    }
                    return payload;
                }
                finally
                {
                    if (ownsOutBmp) outBmp.Dispose();
                }
            }
        }

        private static Dictionary<string, object> HandleScreenshot(Dictionary<string, object> cmd)
        {
            bool focusFirst = GetBool(cmd, "focusFirst", false);
            int delayMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "delayMs", 0)));
            int maxWidth = Math.Max(0, Math.Min(4096, GetInt(cmd, "maxWidth", 1440)));
            string format = GetString(cmd, "format", "jpeg");
            int quality = GetInt(cmd, "quality", 80);
            bool drawCursor = GetBool(cmd, "drawCursor", true);
            bool usePrintWindow = GetBool(cmd, "usePrintWindow", false);

            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (focusFirst && !target.isDesktop && target.hwnd != 0)
            {
                target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
            }
            if (delayMs > 0)
            {
                Thread.Sleep(delayMs);
                target = target.isDesktop
                    ? CreateDesktopWindowInfo()
                    : ReadWindowInfo((IntPtr)target.hwnd, NativeMethods.GetForegroundWindow());
            }

            return CaptureWindowImageDict(target, maxWidth, format, quality, drawCursor, usePrintWindow);
        }

        private static AutomationElement GetAutomationRootWithNudge(IntPtr hwnd)
        {
            AutomationElement root = AutomationElement.FromHandle(hwnd);
            TreeWalker walker = TreeWalker.ControlViewWalker;
            AutomationElement first = null;
            try { first = walker.GetFirstChild(root); } catch { }
            AutomationElement second = null;
            if (first != null)
            {
                try { second = walker.GetNextSibling(first); } catch { }
            }
            if (first == null || second == null)
            {
                Thread.Sleep(150);
                root = AutomationElement.FromHandle(hwnd);
            }
            return root;
        }

        private static string StripControlTypePrefix(ControlType ct)
        {
            if (ct == null || string.IsNullOrEmpty(ct.ProgrammaticName)) return "Unknown";
            string name = ct.ProgrammaticName;
            if (name.StartsWith("ControlType.", StringComparison.Ordinal))
            {
                return name.Substring("ControlType.".Length);
            }
            return name;
        }

        private static bool IsInteractiveControlType(string typeName)
        {
            switch (typeName)
            {
                case "Button":
                case "Edit":
                case "Document":
                case "ComboBox":
                case "CheckBox":
                case "RadioButton":
                case "MenuItem":
                case "TabItem":
                case "ListItem":
                case "TreeItem":
                case "Hyperlink":
                case "Slider":
                case "SplitButton":
                case "Menu":
                case "ToolBar":
                    return true;
                default:
                    return false;
            }
        }

        private static string Truncate(string text, int maxLen)
        {
            if (string.IsNullOrEmpty(text)) return "";
            if (text.Length <= maxLen) return text;
            return text.Substring(0, maxLen) + "...";
        }

        private sealed class UiNodeRecord
        {
            public AutomationElement element;
            public string controlType;
            public string name;
            public string automationId;
            public string className;
            public string value;
            public bool isEnabled;
            public bool isOffscreen;
            public bool patternsLoaded;
            public List<string> patterns;
            public string toggleState;
            public bool? isSelected;
            public string expandState;
            public int left;
            public int top;
            public int width;
            public int height;
        }

        private static string NormalizeRegion(string region)
        {
            string r = (region ?? "all").Trim().ToLowerInvariant();
            switch (r)
            {
                case "sidebar":
                case "left":
                    return "sidebar";
                case "chat":
                case "right":
                    return "chat";
                case "editor":
                case "center":
                    return "editor";
                case "header":
                case "ribbon":
                case "toolbar":
                    return "header";
                case "bottom":
                    return "bottom";
                default:
                    return "all";
            }
        }

        private static void ComputeRegionBounds(WindowInfo win, string region, out int minX, out int maxX, out int minY, out int maxY)
        {
            string norm = NormalizeRegion(region);
            switch (norm)
            {
                case "sidebar":
                    minX = win.left;
                    maxX = win.left + Math.Max(300, (int)Math.Round(win.width * 0.36));
                    minY = win.top + 24;
                    maxY = win.top + win.height;
                    break;
                case "chat":
                    minX = win.left + (int)Math.Round(win.width * 0.24);
                    maxX = win.left + win.width + 20;
                    minY = win.top + Math.Min(110, (int)Math.Round(win.height * 0.10));
                    maxY = win.top + win.height;
                    break;
                case "editor":
                    minX = win.left + (int)Math.Round(win.width * 0.16);
                    maxX = win.left + (int)Math.Round(win.width * 0.78);
                    minY = win.top + 28;
                    maxY = win.top + win.height;
                    break;
                case "header":
                    minX = win.left;
                    maxX = win.left + win.width;
                    minY = win.top;
                    maxY = win.top + Math.Max(140, (int)Math.Round(win.height * 0.20));
                    break;
                case "bottom":
                    minX = win.left;
                    maxX = win.left + win.width;
                    minY = win.top + (int)Math.Round(win.height * 0.65);
                    maxY = win.top + win.height + 20;
                    break;
                default:
                    minX = win.left - 180;
                    maxX = win.left + win.width + 180;
                    minY = win.top - 180;
                    maxY = win.top + win.height + 180;
                    break;
            }
        }

        private static bool RectIntersectsRegion(int l, int t, int w, int h, int minX, int maxX, int minY, int maxY)
        {
            if (w <= 0 || h <= 0) return true;
            return !((l + w) < minX || l > maxX || (t + h) < minY || t > maxY);
        }

        private static bool CenterInRegion(int l, int t, int w, int h, int minX, int maxX, int minY, int maxY)
        {
            if (w <= 0 || h <= 0) return false;
            int cx = l + w / 2;
            int cy = t + h / 2;
            return cx >= minX && cx <= maxX && cy >= minY && cy <= maxY;
        }

        private static void EnsureNodePatterns(UiNodeRecord rec)
        {
            if (rec == null || rec.patternsLoaded) return;
            rec.patternsLoaded = true;
            if (rec.patterns == null) rec.patterns = new List<string>();
            if (rec.element == null) return;

            try
            {
                object patObj;
                if (rec.element.TryGetCurrentPattern(InvokePattern.Pattern, out patObj)) rec.patterns.Add("Invoke");
                if (rec.element.TryGetCurrentPattern(ValuePattern.Pattern, out patObj))
                {
                    rec.patterns.Add("Value");
                    if (string.IsNullOrEmpty(rec.value))
                    {
                        try { rec.value = Truncate(((ValuePattern)patObj).Current.Value ?? "", 180); } catch { }
                    }
                }
                if (rec.element.TryGetCurrentPattern(TogglePattern.Pattern, out patObj))
                {
                    rec.patterns.Add("Toggle");
                    try { rec.toggleState = ((TogglePattern)patObj).Current.ToggleState.ToString(); } catch { }
                }
                if (rec.element.TryGetCurrentPattern(SelectionItemPattern.Pattern, out patObj))
                {
                    rec.patterns.Add("SelectionItem");
                    try { rec.isSelected = ((SelectionItemPattern)patObj).Current.IsSelected; } catch { }
                }
                if (rec.element.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out patObj))
                {
                    rec.patterns.Add("ExpandCollapse");
                    try { rec.expandState = ((ExpandCollapsePattern)patObj).Current.ExpandCollapseState.ToString(); } catch { }
                }
            }
            catch
            {
            }
        }

        private static string TryReadNodeValueFast(AutomationElement el, string typeName)
        {
            if (el == null) return "";
            if (typeName != "Edit" && typeName != "Document" && typeName != "ComboBox") return "";
            try
            {
                object patObj;
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out patObj))
                {
                    return Truncate(((ValuePattern)patObj).Current.Value ?? "", 120);
                }
            }
            catch
            {
            }
            return "";
        }

        private static UiNodeRecord ReadUiNodeBasic(AutomationElement el, bool loadValueFast)
        {
            AutomationElement.AutomationElementInformation cur = el.Current;
            string typeName = StripControlTypePrefix(cur.ControlType);
            System.Windows.Rect rect = cur.BoundingRectangle;

            int l = !rect.IsEmpty && !double.IsInfinity(rect.Left) && !double.IsNaN(rect.Left) ? (int)Math.Round(rect.Left) : 0;
            int t = !rect.IsEmpty && !double.IsInfinity(rect.Top) && !double.IsNaN(rect.Top) ? (int)Math.Round(rect.Top) : 0;
            int w = !rect.IsEmpty && !double.IsInfinity(rect.Width) && !double.IsNaN(rect.Width) ? Math.Max(0, (int)Math.Round(rect.Width)) : 0;
            int h = !rect.IsEmpty && !double.IsInfinity(rect.Height) && !double.IsNaN(rect.Height) ? Math.Max(0, (int)Math.Round(rect.Height)) : 0;

            var rec = new UiNodeRecord();
            rec.element = el;
            rec.controlType = typeName;
            rec.name = cur.Name ?? "";
            rec.automationId = cur.AutomationId ?? "";
            rec.className = cur.ClassName ?? "";
            rec.value = loadValueFast ? TryReadNodeValueFast(el, typeName) : "";
            rec.isEnabled = cur.IsEnabled;
            rec.isOffscreen = cur.IsOffscreen;
            rec.patternsLoaded = false;
            rec.patterns = new List<string>();
            rec.toggleState = null;
            rec.isSelected = null;
            rec.expandState = null;
            rec.left = l;
            rec.top = t;
            rec.width = w;
            rec.height = h;
            return rec;
        }

        private static bool DoesNodeMatchSelector(
            UiNodeRecord n,
            string controlType,
            string automationId,
            string name,
            bool exactMatch
        )
        {
            if (!string.IsNullOrWhiteSpace(controlType) &&
                !string.Equals(n.controlType, controlType, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (!string.IsNullOrWhiteSpace(automationId))
            {
                bool idOk = exactMatch
                    ? string.Equals(n.automationId, automationId, StringComparison.OrdinalIgnoreCase)
                    : n.automationId.IndexOf(automationId, StringComparison.OrdinalIgnoreCase) >= 0;
                if (!idOk) return false;
            }
            if (!string.IsNullOrWhiteSpace(name))
            {
                bool nameOk = exactMatch
                    ? string.Equals(n.name, name, StringComparison.OrdinalIgnoreCase)
                    : n.name.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0;
                if (!nameOk) return false;
            }
            return true;
        }

        private static void TraverseUiNodesBfs(
            IntPtr hwnd,
            WindowInfo winInfo,
            int maxDepth,
            int maxScanned,
            int timeoutMs,
            string region,
            bool loadValueFast,
            Func<UiNodeRecord, bool> onNode
        )
        {
            AutomationElement root = GetAutomationRootWithNudge(hwnd);
            TreeWalker walker = TreeWalker.ControlViewWalker;
            var queue = new Queue<KeyValuePair<AutomationElement, int>>();
            queue.Enqueue(new KeyValuePair<AutomationElement, int>(root, 0));

            string normRegion = NormalizeRegion(region);
            bool hasRegionFilter = normRegion != "all";
            int rMinX, rMaxX, rMinY, rMaxY;
            ComputeRegionBounds(winInfo, normRegion, out rMinX, out rMaxX, out rMinY, out rMaxY);

            int scanned = 0;
            Stopwatch sw = Stopwatch.StartNew();
            while (queue.Count > 0 && scanned < maxScanned && sw.ElapsedMilliseconds < timeoutMs)
            {
                KeyValuePair<AutomationElement, int> item = queue.Dequeue();
                AutomationElement el = item.Key;
                int depth = item.Value;

                try
                {
                    scanned++;
                    UiNodeRecord rec = ReadUiNodeBasic(el, loadValueFast);

                    if (hasRegionFilter && depth > 0 && !RectIntersectsRegion(rec.left, rec.top, rec.width, rec.height, rMinX, rMaxX, rMinY, rMaxY))
                    {
                        continue;
                    }

                    if (!onNode(rec))
                    {
                        break;
                    }

                    if (depth < maxDepth)
                    {
                        AutomationElement child = walker.GetFirstChild(el);
                        while (child != null && sw.ElapsedMilliseconds < timeoutMs)
                        {
                            queue.Enqueue(new KeyValuePair<AutomationElement, int>(child, depth + 1));
                            child = walker.GetNextSibling(child);
                        }
                    }
                }
                catch
                {
                }
            }
        }

        private static List<UiNodeRecord> CollectUiNodes(
            IntPtr hwnd,
            WindowInfo winInfo,
            int maxDepth,
            int maxScanned,
            int timeoutMs,
            string region,
            bool loadValueFast
        )
        {
            var results = new List<UiNodeRecord>();
            TraverseUiNodesBfs(hwnd, winInfo, maxDepth, int.MaxValue, timeoutMs, region, loadValueFast, (rec) =>
            {
                results.Add(rec);
                return results.Count < maxScanned;
            });
            return results;
        }

        private static List<UiNodeRecord> FindMatchingUiNodesFast(
            IntPtr hwnd,
            WindowInfo winInfo,
            string name,
            string automationId,
            string controlType,
            bool exactMatch,
            bool includeOffscreen,
            int maxDepth,
            int stopAfterMatches,
            int timeoutMs,
            string region
        )
        {
            var matches = new List<UiNodeRecord>();
            string normRegion = NormalizeRegion(region);
            bool hasRegionFilter = normRegion != "all";
            int rMinX, rMaxX, rMinY, rMaxY;
            ComputeRegionBounds(winInfo, normRegion, out rMinX, out rMaxX, out rMinY, out rMaxY);

            TraverseUiNodesBfs(hwnd, winInfo, maxDepth, 2500, timeoutMs, region, false, (rec) =>
            {
                bool isMatch = DoesNodeMatchSelector(rec, controlType, automationId, name, exactMatch);
                if (isMatch && !includeOffscreen && (rec.isOffscreen || rec.width <= 0 || rec.height <= 0))
                {
                    isMatch = false;
                }
                if (isMatch && hasRegionFilter && rec.width > 0 && rec.height > 0 && !CenterInRegion(rec.left, rec.top, rec.width, rec.height, rMinX, rMaxX, rMinY, rMaxY))
                {
                    isMatch = false;
                }

                if (isMatch)
                {
                    matches.Add(rec);
                    if (stopAfterMatches > 0 && matches.Count >= stopAfterMatches)
                    {
                        return false;
                    }
                }
                return true;
            });

            return matches;
        }

        private static Dictionary<string, object> UiNodeToDict(UiNodeRecord rec, int index, WindowInfo winInfo, bool compact)
        {
            var d = new Dictionary<string, object>();
            int centerX = rec.left + rec.width / 2;
            int centerY = rec.top + rec.height / 2;

            if (compact)
            {
                d["controlType"] = rec.controlType;
                if (!string.IsNullOrEmpty(rec.name)) d["name"] = Truncate(rec.name, 140);
                if (!string.IsNullOrEmpty(rec.value)) d["value"] = Truncate(rec.value, 120);
                if (!rec.isEnabled) d["disabled"] = true;
                if (rec.isSelected.HasValue) d["isSelected"] = rec.isSelected.Value;
                d["relX"] = centerX - winInfo.left;
                d["relY"] = centerY - winInfo.top;
                d["w"] = rec.width;
                d["h"] = rec.height;
                return d;
            }

            EnsureNodePatterns(rec);
            d["index"] = index;
            d["controlType"] = rec.controlType;
            if (!string.IsNullOrEmpty(rec.name)) d["name"] = Truncate(rec.name, 200);
            if (!string.IsNullOrEmpty(rec.automationId)) d["automationId"] = rec.automationId;
            if (!string.IsNullOrEmpty(rec.className)) d["className"] = rec.className;
            if (!string.IsNullOrEmpty(rec.value)) d["value"] = rec.value;
            d["isEnabled"] = rec.isEnabled;
            d["isOffscreen"] = rec.isOffscreen;
            d["patterns"] = rec.patterns;
            if (rec.toggleState != null) d["toggleState"] = rec.toggleState;
            if (rec.isSelected.HasValue) d["isSelected"] = rec.isSelected.Value;
            if (rec.expandState != null) d["expandState"] = rec.expandState;

            var b = new Dictionary<string, object>();
            b["left"] = rec.left;
            b["top"] = rec.top;
            b["width"] = rec.width;
            b["height"] = rec.height;
            b["centerX"] = centerX;
            b["centerY"] = centerY;
            b["relX"] = centerX - winInfo.left;
            b["relY"] = centerY - winInfo.top;
            d["bounds"] = b;
            return d;
        }

        private static Dictionary<string, object> HandleInspectUi(Dictionary<string, object> cmd)
        {
            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (target.isDesktop || target.hwnd == 0)
            {
                throw new InvalidOperationException("inspect_ui requires a specific or active window rather than virtual desktop mode.");
            }
            bool compact = GetBool(cmd, "compact", true);
            string region = NormalizeRegion(GetString(cmd, "region", "all"));
            int maxDepth = Math.Max(1, Math.Min(45, GetInt(cmd, "maxDepth", 14)));
            int defaultMaxEl = compact ? 90 : 160;
            int maxElements = Math.Max(1, Math.Min(400, GetInt(cmd, "maxElements", defaultMaxEl)));
            int timeoutMs = Math.Max(400, Math.Min(12000, GetInt(cmd, "timeoutMs", 4000)));
            bool interactiveOnly = GetBool(cmd, "interactiveOnly", true);
            bool includeOffscreen = GetBool(cmd, "includeOffscreen", false);
            string search = GetString(cmd, "search", "");
            string controlTypeFilter = GetString(cmd, "controlType", "");

            int rMinX, rMaxX, rMinY, rMaxY;
            ComputeRegionBounds(target, region, out rMinX, out rMaxX, out rMinY, out rMaxY);
            bool hasRegionFilter = region != "all";

            List<UiNodeRecord> allNodes = CollectUiNodes((IntPtr)target.hwnd, target, maxDepth, 3500, timeoutMs, region, true);
            var filtered = new List<object>();
            bool truncated = false;

            for (int i = 0; i < allNodes.Count; i++)
            {
                UiNodeRecord n = allNodes[i];
                if (!includeOffscreen && (n.isOffscreen || n.width <= 0 || n.height <= 0))
                {
                    continue;
                }
                if (hasRegionFilter && n.width > 0 && n.height > 0 && !CenterInRegion(n.left, n.top, n.width, n.height, rMinX, rMaxX, rMinY, rMaxY))
                {
                    continue;
                }
                if (!string.IsNullOrWhiteSpace(controlTypeFilter) &&
                    !string.Equals(n.controlType, controlTypeFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(search))
                {
                    bool hit =
                        (n.name.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (n.automationId.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (n.controlType.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (n.value.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0);
                    if (!hit && !compact)
                    {
                        hit = n.className.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                    if (!hit) continue;
                }
                else if (interactiveOnly)
                {
                    bool interactive = IsInteractiveControlType(n.controlType);
                    if (!interactive)
                    {
                        if (string.IsNullOrWhiteSpace(n.name) && string.IsNullOrWhiteSpace(n.automationId))
                        {
                            continue;
                        }
                        if (!compact)
                        {
                            EnsureNodePatterns(n);
                            interactive = n.patterns.Count > 0;
                        }
                    }
                    if (!interactive) continue;
                    if (string.IsNullOrWhiteSpace(n.name) && string.IsNullOrWhiteSpace(n.automationId) && string.IsNullOrWhiteSpace(n.value) && n.controlType != "Edit" && n.controlType != "Document")
                    {
                        continue;
                    }
                }

                if (filtered.Count >= maxElements)
                {
                    truncated = true;
                    break;
                }

                filtered.Add(UiNodeToDict(n, filtered.Count, target, compact));
            }

            var res = new Dictionary<string, object>();
            res["compact"] = compact;
            res["region"] = region;
            res["scannedCount"] = allNodes.Count;
            res["matchedCount"] = filtered.Count;
            res["truncated"] = truncated;
            res["elements"] = filtered;
            if (!compact)
            {
                res["window"] = WindowToDict(target);
            }
            return res;
        }

        private static void PerformClickAtScreenPoint(int x, int y, string button, bool doubleClick)
        {
            NativeMethods.SetCursorPos(x, y);
            Thread.Sleep(30);

            uint downFlag = NativeMethods.MOUSEEVENTF_LEFTDOWN;
            uint upFlag = NativeMethods.MOUSEEVENTF_LEFTUP;
            if (string.Equals(button, "right", StringComparison.OrdinalIgnoreCase))
            {
                downFlag = NativeMethods.MOUSEEVENTF_RIGHTDOWN;
                upFlag = NativeMethods.MOUSEEVENTF_RIGHTUP;
            }
            else if (string.Equals(button, "middle", StringComparison.OrdinalIgnoreCase))
            {
                downFlag = NativeMethods.MOUSEEVENTF_MIDDLEDOWN;
                upFlag = NativeMethods.MOUSEEVENTF_MIDDLEUP;
            }

            int count = doubleClick ? 2 : 1;
            for (int i = 0; i < count; i++)
            {
                SendMouseInput(downFlag, 0);
                Thread.Sleep(20);
                SendMouseInput(upFlag, 0);
                if (doubleClick && i == 0) Thread.Sleep(50);
            }
        }

        private static void SendMouseInput(uint flags, uint mouseData)
        {
            var inp = new NativeMethods.INPUT();
            inp.type = NativeMethods.INPUT_MOUSE;
            inp.U.mi.dx = 0;
            inp.U.mi.dy = 0;
            inp.U.mi.mouseData = mouseData;
            inp.U.mi.dwFlags = flags;
            inp.U.mi.time = 0;
            inp.U.mi.dwExtraInfo = new IntPtr(unchecked((int)NativeMethods.AGY_INJECTED_EXTRA_INFO));
            NativeMethods.SendInput(1, new NativeMethods.INPUT[] { inp }, Marshal.SizeOf(typeof(NativeMethods.INPUT)));
        }

        private static void WithClipboardRetry(Action action, bool rethrow, int delayMs)
        {
            Exception lastErr = null;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    action();
                    return;
                }
                catch (Exception ex)
                {
                    lastErr = ex;
                    Thread.Sleep(delayMs);
                }
            }
            if (rethrow && lastErr != null) throw lastErr;
        }

        private static void SetClipboardTextSafe(string text)
        {
            WithClipboardRetry(() => Clipboard.SetText(text ?? "", TextDataFormat.UnicodeText), true, 40);
        }

        private static bool IsExtendedKey(ushort vk)
        {
            switch (vk)
            {
                case 0x21: // PGUP
                case 0x22: // PGDN
                case 0x23: // END
                case 0x24: // HOME
                case 0x25: // LEFT
                case 0x26: // UP
                case 0x27: // RIGHT
                case 0x28: // DOWN
                case 0x2D: // INS
                case 0x2E: // DEL
                case 0x5B: // LWIN
                case 0x5C: // RWIN
                case 0xA3: // RCTRL
                case 0xA5: // RALT
                    return true;
                default:
                    return false;
            }
        }

        private static ushort ResolveVirtualKey(string rawKey)
        {
            string k = (rawKey ?? "").Trim().ToLowerInvariant();
            switch (k)
            {
                case "ctrl":
                case "control":
                case "lctrl":
                    return 0x11;
                case "alt":
                case "menu":
                case "lalt":
                    return 0x12;
                case "shift":
                case "lshift":
                    return 0x10;
                case "win":
                case "windows":
                case "lwin":
                case "meta":
                    return 0x5B;
                case "enter":
                case "return":
                    return 0x0D;
                case "tab":
                    return 0x09;
                case "esc":
                case "escape":
                    return 0x1B;
                case "space":
                    return 0x20;
                case "backspace":
                case "back":
                    return 0x08;
                case "delete":
                case "del":
                    return 0x2E;
                case "insert":
                case "ins":
                    return 0x2D;
                case "home":
                    return 0x24;
                case "end":
                    return 0x23;
                case "pageup":
                case "pgup":
                    return 0x21;
                case "pagedown":
                case "pgdn":
                    return 0x22;
                case "left":
                    return 0x25;
                case "up":
                    return 0x26;
                case "right":
                    return 0x27;
                case "down":
                    return 0x28;
                case "f1": return 0x70;
                case "f2": return 0x71;
                case "f3": return 0x72;
                case "f4": return 0x73;
                case "f5": return 0x74;
                case "f6": return 0x75;
                case "f7": return 0x76;
                case "f8": return 0x77;
                case "f9": return 0x78;
                case "f10": return 0x79;
                case "f11": return 0x7A;
                case "f12": return 0x7B;
                case "plus":
                case "equal":
                case "=":
                case "+":
                    return 0xBB;
                case "minus":
                case "-":
                    return 0xBD;
                case "comma":
                case ",":
                    return 0xBC;
                case "period":
                case ".":
                    return 0xBE;
                case "slash":
                case "/":
                    return 0xBF;
                case "backtick":
                case "grave":
                case "`":
                    return 0xC0;
                case "backslash":
                case "\\":
                    return 0xDC;
            }

            if (k.Length == 1)
            {
                short vkScan = NativeMethods.VkKeyScan(k[0]);
                if (vkScan != -1)
                {
                    return (ushort)(vkScan & 0xFF);
                }
            }
            throw new ArgumentException("Unknown key name: " + rawKey);
        }

        private static void SendKeyEvent(ushort vk, bool keyUp)
        {
            var inp = new NativeMethods.INPUT();
            inp.type = NativeMethods.INPUT_KEYBOARD;
            inp.U.ki.wVk = vk;
            inp.U.ki.wScan = (ushort)NativeMethods.MapVirtualKey(vk, 0);
            uint flags = keyUp ? NativeMethods.KEYEVENTF_KEYUP : 0;
            if (IsExtendedKey(vk)) flags |= NativeMethods.KEYEVENTF_EXTENDEDKEY;
            inp.U.ki.dwFlags = flags;
            NativeMethods.SendInput(1, new NativeMethods.INPUT[] { inp }, Marshal.SizeOf(typeof(NativeMethods.INPUT)));
        }

        private static void AssertTargetIsForeground(WindowInfo target, string operation)
        {
            if (target != null && !target.isDesktop && target.hwnd != 0)
            {
                IntPtr currentFg = NativeMethods.GetForegroundWindow();
                if (currentFg != (IntPtr)target.hwnd)
                {
                    throw new InvalidOperationException(
                        string.Format(
                            "Target window lost foreground focus before {0} (expected hwnd={1}, foreground hwnd={2}); aborted to prevent cross-window input leak.",
                            operation,
                            target.hwnd,
                            currentFg.ToInt64()
                        )
                    );
                }
            }
        }

        private static void SendKeyChord(List<string> keys)
        {
            if (keys == null || keys.Count == 0) throw new ArgumentException("keys must not be empty");
            var vks = new List<ushort>();
            foreach (string key in keys)
            {
                vks.Add(ResolveVirtualKey(key));
            }
            int pressedCount = 0;
            try
            {
                for (int i = 0; i < vks.Count; i++)
                {
                    SendKeyEvent(vks[i], false);
                    pressedCount++;
                    Thread.Sleep(15);
                }
            }
            finally
            {
                for (int i = pressedCount - 1; i >= 0; i--)
                {
                    try
                    {
                        SendKeyEvent(vks[i], true);
                        Thread.Sleep(15);
                    }
                    catch
                    {
                    }
                }
            }
        }

        private static void SendUnicodeText(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            foreach (char ch in text)
            {
                if (ch == '\r') continue;
                if (ch == '\n')
                {
                    SendKeyEvent(0x0D, false);
                    SendKeyEvent(0x0D, true);
                    continue;
                }
                var down = new NativeMethods.INPUT();
                down.type = NativeMethods.INPUT_KEYBOARD;
                down.U.ki.wVk = 0;
                down.U.ki.wScan = (ushort)ch;
                down.U.ki.dwFlags = NativeMethods.KEYEVENTF_UNICODE;

                var up = new NativeMethods.INPUT();
                up.type = NativeMethods.INPUT_KEYBOARD;
                up.U.ki.wVk = 0;
                up.U.ki.wScan = (ushort)ch;
                up.U.ki.dwFlags = NativeMethods.KEYEVENTF_UNICODE | NativeMethods.KEYEVENTF_KEYUP;

                NativeMethods.SendInput(2, new NativeMethods.INPUT[] { down, up }, Marshal.SizeOf(typeof(NativeMethods.INPUT)));
                Thread.Sleep(4);
            }
        }

        private static void PasteTextInternal(string text)
        {
            bool hadPreviousText = false;
            string previousText = null;
            try
            {
                if (Clipboard.ContainsText(TextDataFormat.UnicodeText))
                {
                    previousText = Clipboard.GetText(TextDataFormat.UnicodeText);
                    hadPreviousText = true;
                }
            }
            catch
            {
            }

            try
            {
                SetClipboardTextSafe(text);
                Thread.Sleep(40);
                SendKeyChord(new List<string> { "ctrl", "v" });
                Thread.Sleep(60);
            }
            finally
            {
                try
                {
                    if (hadPreviousText && previousText != null)
                    {
                        SetClipboardTextSafe(previousText);
                    }
                    else
                    {
                        Clipboard.Clear();
                    }
                }
                catch
                {
                }
            }
        }

        private static void MaybeAttachScreenshot(WindowInfo target, Dictionary<string, object> cmd, Dictionary<string, object> res, bool defaultInclude)
        {
            if (!GetBool(cmd, "includeScreenshot", defaultInclude)) return;
            int maxWidth = Math.Max(0, Math.Min(4096, GetInt(cmd, "maxWidth", 1440)));
            string format = GetString(cmd, "format", "jpeg");
            int quality = GetInt(cmd, "quality", 80);
            bool drawCursor = GetBool(cmd, "drawCursor", false);
            bool usePrintWindow = GetBool(cmd, "usePrintWindow", false);
            res["screenshot"] = CaptureWindowImageDict(target, maxWidth, format, quality, drawCursor, usePrintWindow);
        }

        private static string PerformUiNodeAction(
            WindowInfo target,
            UiNodeRecord chosen,
            string uiAction,
            string text,
            bool clearFirst
        )
        {
            string normalized = (uiAction ?? "invoke").ToLowerInvariant();
            string methodUsed = normalized;
            object patObj;

            switch (normalized)
            {
                case "invoke":
                    if (chosen.element.TryGetCurrentPattern(InvokePattern.Pattern, out patObj))
                    {
                        ((InvokePattern)patObj).Invoke();
                        methodUsed = "InvokePattern";
                    }
                    else if (chosen.element.TryGetCurrentPattern(TogglePattern.Pattern, out patObj))
                    {
                        ((TogglePattern)patObj).Toggle();
                        methodUsed = "TogglePattern";
                    }
                    else if (chosen.element.TryGetCurrentPattern(SelectionItemPattern.Pattern, out patObj))
                    {
                        ((SelectionItemPattern)patObj).Select();
                        methodUsed = "SelectionItemPattern";
                    }
                    else if (chosen.width > 0 && chosen.height > 0)
                    {
                        PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                        methodUsed = "click_bounds_fallback";
                    }
                    else
                    {
                        throw new InvalidOperationException("Element does not support InvokePattern and has no clickable bounds.");
                    }
                    break;

                case "click":
                    if (chosen.width > 0 && chosen.height > 0)
                    {
                        PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                        methodUsed = "click_bounds";
                    }
                    else if (chosen.element.TryGetCurrentPattern(InvokePattern.Pattern, out patObj))
                    {
                        ((InvokePattern)patObj).Invoke();
                        methodUsed = "InvokePattern";
                    }
                    else if (chosen.element.TryGetCurrentPattern(SelectionItemPattern.Pattern, out patObj))
                    {
                        ((SelectionItemPattern)patObj).Select();
                        methodUsed = "SelectionItemPattern";
                    }
                    else
                    {
                        throw new InvalidOperationException("Matched element has zero clickable bounds and no InvokePattern.");
                    }
                    break;

                case "click_bounds":
                    if (chosen.width <= 0 || chosen.height <= 0)
                    {
                        throw new InvalidOperationException("Matched element has zero clickable bounds.");
                    }
                    PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                    methodUsed = "click_bounds";
                    break;

                case "double_click":
                    if (chosen.width <= 0 || chosen.height <= 0)
                    {
                        throw new InvalidOperationException("Matched element has zero clickable bounds for double_click.");
                    }
                    PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", true);
                    methodUsed = "double_click_bounds";
                    break;

                case "right_click":
                    if (chosen.width <= 0 || chosen.height <= 0)
                    {
                        throw new InvalidOperationException("Matched element has zero clickable bounds for right_click.");
                    }
                    PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "right", false);
                    methodUsed = "right_click_bounds";
                    break;

                case "focus":
                    chosen.element.SetFocus();
                    methodUsed = "SetFocus";
                    break;

                case "toggle":
                    if (chosen.element.TryGetCurrentPattern(TogglePattern.Pattern, out patObj))
                    {
                        ((TogglePattern)patObj).Toggle();
                        methodUsed = "TogglePattern";
                    }
                    else
                    {
                        PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                        methodUsed = "click_bounds_fallback";
                    }
                    break;

                case "select":
                    if (chosen.element.TryGetCurrentPattern(SelectionItemPattern.Pattern, out patObj))
                    {
                        ((SelectionItemPattern)patObj).Select();
                        methodUsed = "SelectionItemPattern";
                    }
                    else
                    {
                        PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                        methodUsed = "click_bounds_fallback";
                    }
                    break;

                case "expand":
                    if (chosen.element.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out patObj))
                    {
                        ((ExpandCollapsePattern)patObj).Expand();
                        methodUsed = "ExpandCollapsePattern.Expand";
                    }
                    else
                    {
                        throw new InvalidOperationException("Matched element does not support ExpandCollapsePattern.");
                    }
                    break;

                case "collapse":
                    if (chosen.element.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out patObj))
                    {
                        ((ExpandCollapsePattern)patObj).Collapse();
                        methodUsed = "ExpandCollapsePattern.Collapse";
                    }
                    else
                    {
                        throw new InvalidOperationException("Matched element does not support ExpandCollapsePattern.");
                    }
                    break;

                case "set_value":
                    bool setViaUia = false;
                    if (chosen.element.TryGetCurrentPattern(ValuePattern.Pattern, out patObj))
                    {
                        ValuePattern vp = (ValuePattern)patObj;
                        if (!vp.Current.IsReadOnly)
                        {
                            try
                            {
                                vp.SetValue(text);
                                setViaUia = true;
                                methodUsed = "ValuePattern";
                            }
                            catch
                            {
                            }
                        }
                    }
                    if (!setViaUia)
                    {
                        if (chosen.width > 0 && chosen.height > 0)
                        {
                            PerformClickAtScreenPoint(chosen.left + chosen.width / 2, chosen.top + chosen.height / 2, "left", false);
                            Thread.Sleep(50);
                        }
                        else
                        {
                            chosen.element.SetFocus();
                        }
                        if (clearFirst)
                        {
                            AssertTargetIsForeground(target, "set_value clear");
                            SendKeyChord(new List<string> { "ctrl", "a" });
                            Thread.Sleep(30);
                        }
                        AssertTargetIsForeground(target, "set_value paste");
                        PasteTextInternal(text);
                        methodUsed = "focus_and_paste";
                    }
                    break;

                default:
                    throw new ArgumentException("Unsupported uiAction: " + uiAction);
            }

            return methodUsed;
        }

        private static bool TryScrollNodeIntoView(UiNodeRecord rec)
        {
            if (rec == null || rec.element == null) return false;
            try
            {
                object patObj;
                if (rec.element.TryGetCurrentPattern(ScrollItemPattern.Pattern, out patObj))
                {
                    ((ScrollItemPattern)patObj).ScrollIntoView();
                    Thread.Sleep(110);
                    UiNodeRecord refreshed = ReadUiNodeBasic(rec.element, false);
                    rec.left = refreshed.left;
                    rec.top = refreshed.top;
                    rec.width = refreshed.width;
                    rec.height = refreshed.height;
                    rec.isOffscreen = refreshed.isOffscreen;
                    return !rec.isOffscreen && rec.width > 0 && rec.height > 0;
                }
            }
            catch
            {
            }
            return false;
        }

        private static Point ResolveScrollPoint(WindowInfo target, Dictionary<string, object> cmd)
        {
            if (HasKey(cmd, "scrollX") && HasKey(cmd, "scrollY"))
            {
                return ResolvePointInAntigravityWindow(
                    target,
                    GetDouble(cmd, "scrollX", 0),
                    GetDouble(cmd, "scrollY", 0),
                    GetString(cmd, "coordSpace", "window"),
                    GetInt(cmd, "imageWidth", 0),
                    GetInt(cmd, "imageHeight", 0)
                );
            }

            string containerName = GetString(cmd, "scrollContainerName", "");
            if (!string.IsNullOrWhiteSpace(containerName))
            {
                List<UiNodeRecord> namedContainers = FindMatchingUiNodesFast(
                    (IntPtr)target.hwnd, target, containerName, "", "", false, false, 12, 1, 1500, "all"
                );
                if (namedContainers.Count > 0 && namedContainers[0].width > 20 && namedContainers[0].height > 20)
                {
                    UiNodeRecord c = namedContainers[0];
                    return new Point(c.left + c.width / 2, c.top + c.height / 2);
                }
            }

            List<UiNodeRecord> trees = FindMatchingUiNodesFast(
                (IntPtr)target.hwnd, target, "", "", "Tree", false, false, 10, 2, 1200, "sidebar"
            );
            foreach (UiNodeRecord tr in trees)
            {
                if (tr.width >= 80 && tr.height >= 120)
                {
                    return new Point(tr.left + tr.width / 2, tr.top + tr.height / 2);
                }
            }

            List<UiNodeRecord> lists = FindMatchingUiNodesFast(
                (IntPtr)target.hwnd, target, "", "", "List", false, false, 10, 2, 1200, "sidebar"
            );
            foreach (UiNodeRecord ls in lists)
            {
                if (ls.width >= 80 && ls.height >= 120)
                {
                    return new Point(ls.left + ls.width / 2, ls.top + ls.height / 2);
                }
            }

            int fallbackX = target.left + Math.Max(80, Math.Min(target.width - 40, (int)Math.Round(target.width * 0.14)));
            int fallbackY = target.top + Math.Max(120, target.height / 2);
            return new Point(fallbackX, fallbackY);
        }

        private static UiNodeRecord FindUiElementWithScroll(
            WindowInfo target,
            Dictionary<string, object> cmd,
            out string findMethod,
            out int scrollsPerformed
        )
        {
            string name = GetString(cmd, "name", "");
            if (string.IsNullOrWhiteSpace(name)) name = GetString(cmd, "targetName", "");
            string automationId = GetString(cmd, "automationId", "");
            if (string.IsNullOrWhiteSpace(automationId)) automationId = GetString(cmd, "targetAutomationId", "");
            string controlType = GetString(cmd, "controlType", "");
            if (string.IsNullOrWhiteSpace(controlType)) controlType = GetString(cmd, "targetControlType", "");
            bool exactMatch = GetBool(cmd, "exactMatch", false);
            int matchIndex = Math.Max(0, GetInt(cmd, "matchIndex", 0));
            int maxDepth = Math.Max(1, Math.Min(25, GetInt(cmd, "maxDepth", 14)));
            string region = NormalizeRegion(GetString(cmd, "region", "all"));
            int maxScrolls = Math.Max(0, Math.Min(30, GetInt(cmd, "maxScrolls", 6)));
            int rawDelta = GetInt(cmd, "scrollDelta", -480);
            if (rawDelta == 0) rawDelta = -480;
            string scrollDirection = GetString(cmd, "scrollDirection", "down").ToLowerInvariant();
            int waitTimeoutMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "waitTimeoutMs", 1500)));

            if (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(automationId) && string.IsNullOrWhiteSpace(controlType))
            {
                throw new ArgumentException("Provide at least one of name/target_name, automationId, or controlType");
            }

            scrollsPerformed = 0;
            int needCount = matchIndex + 1;

            List<UiNodeRecord> visible = FindMatchingUiNodesFast(
                (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, false, maxDepth, needCount, 2500, region
            );
            if (visible.Count > matchIndex)
            {
                findMethod = "uia_direct";
                return visible[matchIndex];
            }

            List<UiNodeRecord> offscreen = FindMatchingUiNodesFast(
                (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, true, maxDepth, needCount, 2500, region
            );
            if (offscreen.Count > matchIndex)
            {
                UiNodeRecord off = offscreen[matchIndex];
                if (!off.isOffscreen && off.width > 0 && off.height > 0)
                {
                    findMethod = "uia_direct";
                    return off;
                }
                if (TryScrollNodeIntoView(off))
                {
                    findMethod = "uia_scroll_into_view";
                    return off;
                }
            }

            if (maxScrolls == 0 && waitTimeoutMs > 0)
            {
                Stopwatch waitSw = Stopwatch.StartNew();
                while (waitSw.ElapsedMilliseconds < waitTimeoutMs)
                {
                    Thread.Sleep(130);
                    visible = FindMatchingUiNodesFast(
                        (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, false, maxDepth, needCount, 1500, region
                    );
                    if (visible.Count > matchIndex)
                    {
                        findMethod = "uia_wait";
                        return visible[matchIndex];
                    }
                }
            }

            if (maxScrolls > 0)
            {
                Point scrollPt = ResolveScrollPoint(target, cmd);
                int downDelta = -Math.Abs(rawDelta);
                int upDelta = Math.Abs(rawDelta);

                var passes = new List<KeyValuePair<int, int>>();
                if (scrollDirection == "up")
                {
                    passes.Add(new KeyValuePair<int, int>(upDelta, maxScrolls));
                }
                else if (scrollDirection == "down_then_up")
                {
                    int downCount = Math.Max(1, maxScrolls / 2);
                    int upCount = maxScrolls;
                    passes.Add(new KeyValuePair<int, int>(downDelta, downCount));
                    passes.Add(new KeyValuePair<int, int>(upDelta, upCount));
                }
                else
                {
                    passes.Add(new KeyValuePair<int, int>(rawDelta < 0 ? downDelta : upDelta, maxScrolls));
                }

                for (int p = 0; p < passes.Count; p++)
                {
                    int stepDelta = passes[p].Key;
                    int stepCount = passes[p].Value;
                    for (int s = 0; s < stepCount; s++)
                    {
                        NativeMethods.SetCursorPos(scrollPt.X, scrollPt.Y);
                        Thread.Sleep(15);
                        SendMouseInput(NativeMethods.MOUSEEVENTF_WHEEL, unchecked((uint)stepDelta));
                        scrollsPerformed++;
                        Thread.Sleep(130);

                        visible = FindMatchingUiNodesFast(
                            (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, false, maxDepth, needCount, 1800, region
                        );
                        if (visible.Count > matchIndex)
                        {
                            findMethod = "uia_scroll_wheel";
                            return visible[matchIndex];
                        }

                        offscreen = FindMatchingUiNodesFast(
                            (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, true, maxDepth, needCount, 1500, region
                        );
                        if (offscreen.Count > matchIndex && TryScrollNodeIntoView(offscreen[matchIndex]))
                        {
                            findMethod = "uia_scroll_wheel_into_view";
                            return offscreen[matchIndex];
                        }
                    }
                }
            }

            if (maxScrolls > 0 && waitTimeoutMs > 0)
            {
                Stopwatch waitSw = Stopwatch.StartNew();
                while (waitSw.ElapsedMilliseconds < waitTimeoutMs)
                {
                    Thread.Sleep(130);
                    visible = FindMatchingUiNodesFast(
                        (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, false, maxDepth, needCount, 1500, region
                    );
                    if (visible.Count > matchIndex)
                    {
                        findMethod = "uia_wait_after_scroll";
                        return visible[matchIndex];
                    }
                }
            }

            throw new GuiHelperException(
                "ELEMENT_NOT_FOUND",
                string.Format(
                    "UI element not found inside Antigravity window after {0} scroll(s) (name=\"{1}\", controlType=\"{2}\", automationId=\"{3}\").",
                    scrollsPerformed, name, controlType, automationId
                )
            );
        }

        private static Dictionary<string, object> HandleUiAction(Dictionary<string, object> cmd)
        {
            string uiAction = GetString(cmd, "uiAction", "invoke").ToLowerInvariant();
            string name = GetString(cmd, "name", "");
            string automationId = GetString(cmd, "automationId", "");
            string controlType = GetString(cmd, "controlType", "");
            bool exactMatch = GetBool(cmd, "exactMatch", false);
            int matchIndex = Math.Max(0, GetInt(cmd, "matchIndex", 0));
            string text = GetString(cmd, "text", "");
            bool clearFirst = GetBool(cmd, "clearFirst", true);
            int maxDepth = Math.Max(1, Math.Min(45, GetInt(cmd, "maxDepth", 14)));
            bool compact = GetBool(cmd, "compact", true);

            if (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(automationId) && string.IsNullOrWhiteSpace(controlType))
            {
                throw new ArgumentException("Provide at least one of name, automationId, or controlType");
            }

            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (target.isDesktop || target.hwnd == 0)
            {
                throw new InvalidOperationException("ui_action requires a real window target.");
            }
            target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);

            List<UiNodeRecord> matches = FindMatchingUiNodesFast(
                (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, true, maxDepth, int.MaxValue, 4500, "all"
            );

            if (matches.Count == 0)
            {
                throw new GuiHelperException(
                    "ELEMENT_NOT_FOUND",
                    "No matching UI element found inside target window (" + target.processName + ")."
                );
            }
            if (matchIndex >= matches.Count)
            {
                throw new InvalidOperationException(
                    string.Format("matchIndex {0} out of range (found {1} matching elements).", matchIndex, matches.Count)
                );
            }

            UiNodeRecord chosen = matches[matchIndex];
            string methodUsed = PerformUiNodeAction(target, chosen, uiAction, text, clearFirst);

            var res = new Dictionary<string, object>();
            res["uiAction"] = uiAction;
            res["methodUsed"] = methodUsed;
            res["totalMatches"] = matches.Count;
            res["element"] = UiNodeToDict(chosen, matchIndex, target, compact);
            res["window"] = WindowToDict(target);
            MaybeAttachScreenshot(target, cmd, res, false);
            return res;
        }

        private static Dictionary<string, object> HandleFindAndAct(Dictionary<string, object> cmd)
        {
            string uiAction = GetString(cmd, "uiAction", "click").ToLowerInvariant();
            string text = GetString(cmd, "text", "");
            bool clearFirst = GetBool(cmd, "clearFirst", true);
            int waitAfterMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "waitAfterMs", 250)));
            bool compact = GetBool(cmd, "compact", true);

            WindowInfo target = ResolveTargetAntigravityWindow(cmd);
            target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);

            string findMethod;
            int scrollsPerformed;
            UiNodeRecord chosen = FindUiElementWithScroll(target, cmd, out findMethod, out scrollsPerformed);
            string methodUsed = PerformUiNodeAction(target, chosen, uiAction, text, clearFirst);

            if (waitAfterMs > 0)
            {
                Thread.Sleep(waitAfterMs);
                if (NativeMethods.IsWindow((IntPtr)target.hwnd))
                {
                    target = ReadWindowInfo((IntPtr)target.hwnd, NativeMethods.GetForegroundWindow());
                }
                else
                {
                    target = ResolveTargetAntigravityWindow(cmd);
                }
            }

            var res = new Dictionary<string, object>();
            res["backendUsed"] = "uia";
            res["uiAction"] = uiAction;
            res["findMethod"] = findMethod;
            res["methodUsed"] = methodUsed;
            res["scrollsPerformed"] = scrollsPerformed;
            res["element"] = UiNodeToDict(chosen, Math.Max(0, GetInt(cmd, "matchIndex", 0)), target, compact);
            res["window"] = WindowToDict(target);
            MaybeAttachScreenshot(target, cmd, res, false);
            return res;
        }

        private static Point ResolvePointInAntigravityWindow(
            WindowInfo win,
            double rawX,
            double rawY,
            string coordSpace,
            int imageWidth,
            int imageHeight
        )
        {
            int popupMarginPx = win.isDesktop ? 8 : 140;
            int sx;
            int sy;

            if (string.Equals(coordSpace, "screen", StringComparison.OrdinalIgnoreCase))
            {
                sx = (int)Math.Round(rawX);
                sy = (int)Math.Round(rawY);
            }
            else
            {
                double scaleX = imageWidth > 0 ? ((double)win.width / (double)imageWidth) : 1.0;
                double scaleY = imageHeight > 0 ? ((double)win.height / (double)imageHeight) : 1.0;
                sx = win.left + (int)Math.Round(rawX * scaleX);
                sy = win.top + (int)Math.Round(rawY * scaleY);
            }

            int minX = win.left - popupMarginPx;
            int maxX = win.left + win.width + popupMarginPx;
            int minY = win.top - popupMarginPx;
            int maxY = win.top + win.height + popupMarginPx;
            if (sx < minX || sx > maxX || sy < minY || sy > maxY)
            {
                throw new InvalidOperationException(
                    string.Format(
                        "Target point ({0}, {1}) is outside the allowed target bounds ({2},{3} {4}x{5}).",
                        sx, sy, win.left, win.top, win.width, win.height
                    )
                );
            }

            return new Point(sx, sy);
        }

        private static Dictionary<string, object> ExecuteMouseCore(WindowInfo target, Dictionary<string, object> cmd)
        {
            string mouseAction = GetString(cmd, "mouseAction", "click").ToLowerInvariant();
            string coordSpace = GetString(cmd, "coordSpace", "window");
            double rawX = GetDouble(cmd, "x", 0);
            double rawY = GetDouble(cmd, "y", 0);
            int imageWidth = GetInt(cmd, "imageWidth", 0);
            int imageHeight = GetInt(cmd, "imageHeight", 0);
            int scrollDelta = GetInt(cmd, "scrollDelta", -360);

            Point pt = ResolvePointInAntigravityWindow(target, rawX, rawY, coordSpace, imageWidth, imageHeight);

            switch (mouseAction)
            {
                case "move":
                    NativeMethods.SetCursorPos(pt.X, pt.Y);
                    break;
                case "click":
                    PerformClickAtScreenPoint(pt.X, pt.Y, "left", false);
                    break;
                case "double_click":
                    PerformClickAtScreenPoint(pt.X, pt.Y, "left", true);
                    break;
                case "right_click":
                    PerformClickAtScreenPoint(pt.X, pt.Y, "right", false);
                    break;
                case "middle_click":
                    PerformClickAtScreenPoint(pt.X, pt.Y, "middle", false);
                    break;
                case "scroll":
                    int scrollHorizontal = GetInt(cmd, "scrollHorizontal", 0);
                    NativeMethods.SetCursorPos(pt.X, pt.Y);
                    Thread.Sleep(25);
                    if (scrollDelta != 0)
                    {
                        SendMouseInput(NativeMethods.MOUSEEVENTF_WHEEL, unchecked((uint)scrollDelta));
                    }
                    if (scrollHorizontal != 0)
                    {
                        SendMouseInput(NativeMethods.MOUSEEVENTF_HWHEEL, unchecked((uint)scrollHorizontal));
                    }
                    break;
                case "drag":
                    double rawEndX = GetDouble(cmd, "endX", rawX);
                    double rawEndY = GetDouble(cmd, "endY", rawY);
                    Point endPt = ResolvePointInAntigravityWindow(target, rawEndX, rawEndY, coordSpace, imageWidth, imageHeight);
                    DesktopGateMonitor.ThrowIfTakeoverRequested(null);
                    NativeMethods.SetCursorPos(pt.X, pt.Y);
                    DesktopGateMonitor.SleepWithTakeoverCheck(35, null);
                    bool leftButtonHeld = false;
                    try
                    {
                        SendMouseInput(NativeMethods.MOUSEEVENTF_LEFTDOWN, 0);
                        leftButtonHeld = true;
                        int steps = 12;
                        for (int s = 1; s <= steps; s++)
                        {
                            DesktopGateMonitor.ThrowIfTakeoverRequested(null);
                            int ix = pt.X + (int)Math.Round(((endPt.X - pt.X) * s) / (double)steps);
                            int iy = pt.Y + (int)Math.Round(((endPt.Y - pt.Y) * s) / (double)steps);
                            NativeMethods.SetCursorPos(ix, iy);
                            DesktopGateMonitor.SleepWithTakeoverCheck(12, null);
                        }
                    }
                    finally
                    {
                        if (leftButtonHeld)
                        {
                            SendMouseInput(NativeMethods.MOUSEEVENTF_LEFTUP, 0);
                        }
                    }
                    break;
                default:
                    throw new ArgumentException("Unsupported mouseAction: " + mouseAction);
            }

            var res = new Dictionary<string, object>();
            res["mouseAction"] = mouseAction;
            res["screenX"] = pt.X;
            res["screenY"] = pt.Y;
            res["relX"] = pt.X - target.left;
            res["relY"] = pt.Y - target.top;
            return res;
        }

        private static Dictionary<string, object> HandleMouse(Dictionary<string, object> cmd)
        {
            string mouseAction = GetString(cmd, "mouseAction", "click").ToLowerInvariant();
            bool focusFirst = GetBool(cmd, "focusFirst", mouseAction != "move");

            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (target.isDesktop)
            {
                focusFirst = false;
            }
            else if (focusFirst && target.hwnd != 0)
            {
                target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
            }
            else if (target.isMinimized)
            {
                throw new InvalidOperationException("Target window is minimized; pass focusFirst: true to restore it before mouse input.");
            }

            Dictionary<string, object> res = ExecuteMouseCore(target, cmd);
            res["window"] = WindowToDict(target);
            MaybeAttachScreenshot(target, cmd, res, false);
            return res;
        }

        private static Dictionary<string, object> ExecuteKeyboardCore(Dictionary<string, object> cmd)
        {
            string kbAction = GetString(cmd, "kbAction", "paste_text").ToLowerInvariant();
            string text = GetString(cmd, "text", "");
            List<string> keys = GetStringList(cmd, "keys");
            int delayAfterMs = Math.Max(0, Math.Min(10000, GetInt(cmd, "delayAfterMs", GetInt(cmd, "waitMs", 120))));

            switch (kbAction)
            {
                case "type_text":
                    SendUnicodeText(text);
                    break;
                case "paste_text":
                    PasteTextInternal(text);
                    break;
                case "press_key":
                case "hotkey":
                    SendKeyChord(keys);
                    break;
                default:
                    throw new ArgumentException("Unsupported kbAction: " + kbAction);
            }

            if (delayAfterMs > 0) Thread.Sleep(delayAfterMs);

            var res = new Dictionary<string, object>();
            res["kbAction"] = kbAction;
            return res;
        }

        private static Dictionary<string, object> HandleKeyboard(Dictionary<string, object> cmd)
        {
            bool restoreFocus = GetBool(cmd, "restoreFocus", false);
            IntPtr prevFg = restoreFocus ? NativeMethods.GetForegroundWindow() : IntPtr.Zero;

            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (!target.isDesktop && target.hwnd != 0)
            {
                target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
            }

            Dictionary<string, object> res = ExecuteKeyboardCore(cmd);
            res["window"] = WindowToDict(target);
            MaybeAttachScreenshot(target, cmd, res, false);
            if (restoreFocus)
            {
                res["focusRestored"] = RestorePreviousForegroundWindow(prevFg, target.hwnd);
            }
            return res;
        }

        private static UiNodeRecord FindBestChatInputNode(WindowInfo win)
        {
            List<UiNodeRecord> nodes = CollectUiNodes((IntPtr)win.hwnd, win, 16, 2500, 3500, "all", false);
            UiNodeRecord bestHint = null;
            int bestHintScore = -1;
            UiNodeRecord lowestEdit = null;
            int lowestY = -1;

            foreach (UiNodeRecord n in nodes)
            {
                if (n.isOffscreen || !n.isEnabled || n.width < 80 || n.height < 16) continue;
                bool isTextControl =
                    string.Equals(n.controlType, "Edit", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n.controlType, "Document", StringComparison.OrdinalIgnoreCase);
                if (!isTextControl) continue;

                string hay = (n.name + " " + n.automationId + " " + n.className).ToLowerInvariant();
                int score = 0;
                if (hay.Contains("ask") || hay.Contains("prompt") || hay.Contains("message") || hay.Contains("chat") || hay.Contains("anything"))
                {
                    score += 100;
                }
                if (n.top > win.top + win.height / 2)
                {
                    score += 25;
                }
                if (score > bestHintScore)
                {
                    bestHintScore = score;
                    bestHint = n;
                }
                if (n.top > lowestY)
                {
                    lowestY = n.top;
                    lowestEdit = n;
                }
            }

            if (bestHintScore >= 100 && bestHint != null) return bestHint;
            return lowestEdit ?? bestHint;
        }

        private static Dictionary<string, object> ExecuteSendPromptCore(
            ref WindowInfo target,
            Dictionary<string, object> cmd,
            string promptKey,
            int defaultWaitMs,
            int defaultChatReadyTimeoutMs
        )
        {
            string prompt = GetString(cmd, promptKey, "");
            if (string.IsNullOrEmpty(prompt) && promptKey != "text")
            {
                prompt = GetString(cmd, "text", "");
            }
            if (string.IsNullOrEmpty(prompt)) throw new ArgumentException("prompt must not be empty");

            bool submit = GetBool(cmd, "submit", true);
            bool clearExisting = GetBool(cmd, "clearExisting", GetBool(cmd, "clearFirst", false));
            int waitMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "waitMs", defaultWaitMs)));
            int chatReadyTimeoutMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "chatReadyTimeoutMs", defaultChatReadyTimeoutMs)));

            string xKey = HasKey(cmd, "chatX") ? "chatX" : "x";
            string yKey = HasKey(cmd, "chatY") ? "chatY" : "y";

            string locatedVia;
            if (HasKey(cmd, xKey) && HasKey(cmd, yKey))
            {
                string coordSpace = GetString(cmd, "coordSpace", "window");
                int imgW = GetInt(cmd, "imageWidth", 0);
                int imgH = GetInt(cmd, "imageHeight", 0);
                Point pt = ResolvePointInAntigravityWindow(target, GetDouble(cmd, xKey, 0), GetDouble(cmd, yKey, 0), coordSpace, imgW, imgH);
                PerformClickAtScreenPoint(pt.X, pt.Y, "left", false);
                locatedVia = "explicit_coordinates";
            }
            else
            {
                UiNodeRecord inputNode = FindBestChatInputNode(target);
                if (inputNode == null && chatReadyTimeoutMs > 0)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    while (inputNode == null && sw.ElapsedMilliseconds < chatReadyTimeoutMs)
                    {
                        Thread.Sleep(140);
                        inputNode = FindBestChatInputNode(target);
                    }
                }
                if (inputNode != null && inputNode.width > 0 && inputNode.height > 0)
                {
                    PerformClickAtScreenPoint(inputNode.left + inputNode.width / 2, inputNode.top + inputNode.height / 2, "left", false);
                    locatedVia = string.Format("uia:{0}:{1}", inputNode.controlType, Truncate(inputNode.name, 60));
                }
                else
                {
                    locatedVia = "focused_window_active_input";
                }
            }

            Thread.Sleep(60);
            if (clearExisting)
            {
                AssertTargetIsForeground(target, "send_prompt clear");
                SendKeyChord(new List<string> { "ctrl", "a" });
                Thread.Sleep(25);
            }
            AssertTargetIsForeground(target, "send_prompt paste");
            PasteTextInternal(prompt);
            if (submit)
            {
                Thread.Sleep(50);
                AssertTargetIsForeground(target, "send_prompt submit Enter");
                SendKeyChord(new List<string> { "enter" });
            }

            if (waitMs > 0)
            {
                Thread.Sleep(waitMs);
                target = ReadWindowInfo((IntPtr)target.hwnd, NativeMethods.GetForegroundWindow());
            }

            var res = new Dictionary<string, object>();
            res["backendUsed"] = "uia";
            res["locatedVia"] = locatedVia;
            res["submitted"] = submit;
            res["promptLength"] = prompt.Length;
            res["window"] = WindowToDict(target);
            return res;
        }

        private static Dictionary<string, object> HandleSendPrompt(Dictionary<string, object> cmd)
        {
            WindowInfo target = ResolveTargetWindow(cmd, "Antigravity");
            target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);

            Dictionary<string, object> res = ExecuteSendPromptCore(ref target, cmd, "prompt", 500, 0);
            MaybeAttachScreenshot(target, cmd, res, false);
            return res;
        }

        private static Dictionary<string, object> HandleOpenAndPrompt(Dictionary<string, object> cmd)
        {
            Stopwatch totalSw = Stopwatch.StartNew();
            string clickMode = GetString(cmd, "clickMode", "click").ToLowerInvariant();
            int settleMs = Math.Max(0, Math.Min(10000, GetInt(cmd, "settleMs", 350)));
            int chatReadyTimeoutMs = Math.Max(0, Math.Min(15000, GetInt(cmd, "chatReadyTimeoutMs", 3000)));
            bool compact = GetBool(cmd, "compact", true);

            WindowInfo target = ResolveTargetWindow(cmd, "Antigravity");
            target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);

            string findMethod;
            int scrollsPerformed;
            UiNodeRecord chosen = FindUiElementWithScroll(target, cmd, out findMethod, out scrollsPerformed);
            string openMethodUsed = PerformUiNodeAction(target, chosen, clickMode, "", true);

            if (settleMs > 0)
            {
                Thread.Sleep(settleMs);
            }
            if (NativeMethods.IsWindow((IntPtr)target.hwnd))
            {
                target = ReadWindowInfo((IntPtr)target.hwnd, NativeMethods.GetForegroundWindow());
            }
            else
            {
                target = ResolveTargetWindow(cmd, "Antigravity");
            }

            Dictionary<string, object> promptRes = ExecuteSendPromptCore(ref target, cmd, "prompt", 500, chatReadyTimeoutMs);
            promptRes["backendUsed"] = "uia";
            promptRes["findMethod"] = findMethod;
            promptRes["openMethodUsed"] = openMethodUsed;
            promptRes["scrollsPerformed"] = scrollsPerformed;
            promptRes["openedElement"] = UiNodeToDict(chosen, Math.Max(0, GetInt(cmd, "matchIndex", 0)), target, compact);
            promptRes["durationMs"] = totalSw.ElapsedMilliseconds;
            MaybeAttachScreenshot(target, cmd, promptRes, false);
            return promptRes;
        }

        private static Dictionary<string, object> ExecuteWaitForUiCore(WindowInfo target, Dictionary<string, object> step)
        {
            string name = GetString(step, "name", "");
            string automationId = GetString(step, "automationId", "");
            string controlType = GetString(step, "controlType", "");
            bool exactMatch = GetBool(step, "exactMatch", false);
            string state = GetString(step, "state", "present").ToLowerInvariant();
            int timeoutMs = Math.Max(100, Math.Min(15000, GetInt(step, "waitMs", 5000)));
            string region = NormalizeRegion(GetString(step, "region", "all"));

            if (string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(automationId) && string.IsNullOrWhiteSpace(controlType))
            {
                throw new ArgumentException("wait_for_ui requires at least one of name, automationId, or controlType");
            }

            Stopwatch sw = Stopwatch.StartNew();
            while (true)
            {
                List<UiNodeRecord> matches = FindMatchingUiNodesFast(
                    (IntPtr)target.hwnd, target, name, automationId, controlType, exactMatch, false, 14, 1, 1500, region
                );

                if (state == "absent")
                {
                    if (matches.Count == 0)
                    {
                        var okRes = new Dictionary<string, object>();
                        okRes["state"] = state;
                        okRes["satisfied"] = true;
                        okRes["waitedMs"] = sw.ElapsedMilliseconds;
                        return okRes;
                    }
                }
                else if (state == "enabled")
                {
                    if (matches.Count > 0 && matches[0].isEnabled)
                    {
                        var okRes = new Dictionary<string, object>();
                        okRes["state"] = state;
                        okRes["satisfied"] = true;
                        okRes["waitedMs"] = sw.ElapsedMilliseconds;
                        okRes["element"] = UiNodeToDict(matches[0], 0, target, true);
                        return okRes;
                    }
                }
                else
                {
                    if (matches.Count > 0)
                    {
                        var okRes = new Dictionary<string, object>();
                        okRes["state"] = state;
                        okRes["satisfied"] = true;
                        okRes["waitedMs"] = sw.ElapsedMilliseconds;
                        okRes["element"] = UiNodeToDict(matches[0], 0, target, true);
                        return okRes;
                    }
                }

                if (sw.ElapsedMilliseconds >= timeoutMs)
                {
                    throw new TimeoutException(
                        string.Format("Timed out after {0}ms waiting for UI condition state={1} (name=\"{2}\").", timeoutMs, state, name)
                    );
                }
                Thread.Sleep(120);
            }
        }

        private static Dictionary<string, object> HandleBatch(Dictionary<string, object> cmd)
        {
            List<Dictionary<string, object>> steps = GetDictList(cmd, "steps");
            if (steps.Count == 0)
            {
                throw new ArgumentException("steps array must contain at least one GUI step");
            }

            bool stopOnError = GetBool(cmd, "stopOnError", true);
            bool includeUiSummary = GetBool(cmd, "includeUiSummary", false);
            bool compact = GetBool(cmd, "compact", true);
            bool restoreFocus = GetBool(cmd, "restoreFocus", false);
            IntPtr prevFg = restoreFocus ? NativeMethods.GetForegroundWindow() : IntPtr.Zero;

            Stopwatch totalSw = Stopwatch.StartNew();
            WindowInfo target = ResolveTargetWindow(cmd, "");
            if (!target.isDesktop && target.hwnd != 0)
            {
                target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
            }

            var stepResults = new List<object>();
            bool allOk = true;

            for (int i = 0; i < steps.Count; i++)
            {
                DesktopGateMonitor.ThrowIfTakeoverRequested(i);
                Dictionary<string, object> step = steps[i];
                string stepType = GetString(step, "type", "").ToLowerInvariant();
                Stopwatch stepSw = Stopwatch.StartNew();
                var entry = new Dictionary<string, object>();
                entry["stepIndex"] = i;
                entry["type"] = stepType;

                try
                {
                    if (HasKey(step, "hwnd") || HasKey(step, "processName") || HasKey(step, "titleContains") || HasKey(step, "desktop"))
                    {
                        target = ResolveTargetWindow(step, "");
                        if (!target.isDesktop && target.hwnd != 0)
                        {
                            target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
                        }
                    }
                    else if (!target.isDesktop && !NativeMethods.IsWindow((IntPtr)target.hwnd))
                    {
                        target = ResolveTargetWindow(cmd, "");
                    }

                    Dictionary<string, object> detail;
                    switch (stepType)
                    {
                        case "focus_window":
                            string ws = GetString(step, "windowState", "focus");
                            target = FocusWindowInternal((IntPtr)target.hwnd, ws, null);
                            detail = new Dictionary<string, object>();
                            detail["isForeground"] = target.isForeground;
                            detail["isMinimized"] = target.isMinimized;
                            break;

                        case "find_and_act":
                            string act = GetString(step, "action", GetString(step, "uiAction", "click")).ToLowerInvariant();
                            string fMethod;
                            int scrolls;
                            UiNodeRecord node = FindUiElementWithScroll(target, step, out fMethod, out scrolls);
                            string mUsed = PerformUiNodeAction(
                                target, node, act, GetString(step, "text", ""), GetBool(step, "clearFirst", true)
                            );
                            int waitAfter = Math.Max(0, Math.Min(15000, GetInt(step, "waitMs", 120)));
                            if (waitAfter > 0) DesktopGateMonitor.SleepWithTakeoverCheck(waitAfter, i);
                            detail = new Dictionary<string, object>();
                            detail["action"] = act;
                            detail["findMethod"] = fMethod;
                            detail["methodUsed"] = mUsed;
                            detail["scrollsPerformed"] = scrolls;
                            detail["element"] = UiNodeToDict(node, 0, target, true);
                            break;

                        case "mouse":
                            if (!HasKey(step, "mouseAction") && HasKey(step, "action"))
                            {
                                step["mouseAction"] = step["action"];
                            }
                            detail = ExecuteMouseCore(target, step);
                            int mouseWait = Math.Max(0, Math.Min(15000, GetInt(step, "waitMs", 60)));
                            if (mouseWait > 0) DesktopGateMonitor.SleepWithTakeoverCheck(mouseWait, i);
                            break;

                        case "keyboard":
                            if (!target.isDesktop && target.hwnd != 0)
                            {
                                if (NativeMethods.GetForegroundWindow() != (IntPtr)target.hwnd)
                                {
                                    target = FocusWindowInternal((IntPtr)target.hwnd, "focus", null);
                                }
                                if (!target.isForeground)
                                {
                                    throw new InvalidOperationException(
                                        "Target window is not in foreground (hwnd=" + target.hwnd + "); aborted keyboard step to prevent misdirected input."
                                    );
                                }
                            }
                            if (!HasKey(step, "kbAction") && HasKey(step, "action"))
                            {
                                step["kbAction"] = step["action"];
                            }
                            detail = ExecuteKeyboardCore(step);
                            break;

                        case "wait_for_ui":
                            detail = ExecuteWaitForUiCore(target, step);
                            break;

                        case "send_prompt":
                            detail = ExecuteSendPromptCore(ref target, step, "text", 300, 1500);
                            break;

                        case "sleep":
                            int sleepMs = Math.Max(0, Math.Min(15000, GetInt(step, "waitMs", GetInt(step, "delayMs", 300))));
                            if (sleepMs > 0) DesktopGateMonitor.SleepWithTakeoverCheck(sleepMs, i);
                            detail = new Dictionary<string, object>();
                            detail["sleptMs"] = sleepMs;
                            break;

                        default:
                            throw new ArgumentException("Unsupported batch step type: " + stepType);
                    }

                    entry["ok"] = true;
                    entry["durationMs"] = stepSw.ElapsedMilliseconds;
                    entry["result"] = detail;
                    stepResults.Add(entry);
                }
                catch (GuiHelperException gex)
                {
                    if (string.Equals(gex.Code, "USER_CONTROL", StringComparison.Ordinal) ||
                        string.Equals(gex.Code, "CONTROL_DENIED", StringComparison.Ordinal))
                    {
                        throw new GuiHelperException(
                            gex.Code,
                            gex.Message,
                            gex.RetryAfterMs,
                            gex.IdleMs,
                            i,
                            i
                        );
                    }
                    allOk = false;
                    entry["ok"] = false;
                    entry["durationMs"] = stepSw.ElapsedMilliseconds;
                    entry["code"] = gex.Code;
                    entry["error"] = gex.Message;
                    stepResults.Add(entry);
                    if (stopOnError) break;
                }
                catch (Exception ex)
                {
                    allOk = false;
                    entry["ok"] = false;
                    entry["durationMs"] = stepSw.ElapsedMilliseconds;
                    entry["error"] = ex.Message;
                    stepResults.Add(entry);
                    if (stopOnError) break;
                }
            }

            if (!target.isDesktop && target.hwnd != 0 && NativeMethods.IsWindow((IntPtr)target.hwnd))
            {
                target = ReadWindowInfo((IntPtr)target.hwnd, NativeMethods.GetForegroundWindow());
            }

            var res = new Dictionary<string, object>();
            res["backendUsed"] = "uia";
            res["allSucceeded"] = allOk;
            res["executedCount"] = stepResults.Count;
            res["totalSteps"] = steps.Count;
            res["durationMs"] = totalSw.ElapsedMilliseconds;
            res["steps"] = stepResults;
            res["window"] = WindowToDict(target);

            if (includeUiSummary && !target.isDesktop && target.hwnd != 0)
            {
                var uiCmd = new Dictionary<string, object>();
                uiCmd["hwnd"] = target.hwnd;
                uiCmd["compact"] = compact;
                uiCmd["region"] = GetString(cmd, "region", "all");
                uiCmd["search"] = GetString(cmd, "search", "");
                uiCmd["maxElements"] = GetInt(cmd, "maxElements", 60);
                Dictionary<string, object> uiRes = HandleInspectUi(uiCmd);
                res["uiMatchedCount"] = uiRes["matchedCount"];
                res["uiElements"] = uiRes["elements"];
            }

            MaybeAttachScreenshot(target, cmd, res, false);
            if (restoreFocus)
            {
                res["focusRestored"] = RestorePreviousForegroundWindow(prevFg, target.hwnd);
            }
            return res;
        }
    }
}

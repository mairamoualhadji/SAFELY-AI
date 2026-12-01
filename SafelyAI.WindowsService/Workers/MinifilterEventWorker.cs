using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SafelyAI.WindowsService.Workers;

/// <summary>
/// Receives best-effort audit events from the development minifilter. It never asks the
/// kernel to block or allow a file operation; a missing driver leaves this worker idle.
/// </summary>
public sealed class MinifilterEventWorker : BackgroundService
{
    private const string PortName = "\\SafelyAIFilePort";
    private const int FilterMessageHeaderSize = 16;
    private const int EventFixedSize = 20;
    private const int PathCapacityBytes = 512 * sizeof(char);
    private const int EventSize = EventFixedSize + PathCapacityBytes;
    private const int MessageSize = FilterMessageHeaderSize + EventSize;
    private const int ErrorIoPendingHResult = unchecked((int)0x800703E5);

    private readonly ILogger<MinifilterEventWorker> _logger;

    public MinifilterEventWorker(ILogger<MinifilterEventWorker> logger) => _logger = logger;

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.Run(() => RunListener(stoppingToken), CancellationToken.None);

    private void RunListener(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            int connectResult = Native.FilterConnectCommunicationPort(
                PortName, 0, IntPtr.Zero, 0, IntPtr.Zero, out SafeFileHandle port);

            if (connectResult < 0 || port.IsInvalid)
            {
                port?.Dispose();
                stoppingToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(10));
                continue;
            }

            _logger.LogInformation("Canal d’observation du minifiltre SAFELY AI connecté.");
            try
            {
                ReceiveUntilDisconnected(port, stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Connexion au minifiltre SAFELY AI interrompue; nouvelle tentative prévue.");
            }
            finally
            {
                port.Dispose();
            }

            if (!stoppingToken.IsCancellationRequested)
            {
                stoppingToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(5));
            }
        }
    }

    private void ReceiveUntilDisconnected(SafeFileHandle port, CancellationToken stoppingToken)
    {
        IntPtr messageBuffer = Marshal.AllocHGlobal(MessageSize);
        IntPtr overlappedMemory = Marshal.AllocHGlobal(Marshal.SizeOf<Native.Overlapped>());
        using var completed = new EventWaitHandle(false, EventResetMode.AutoReset);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                Native.Overlapped overlapped = new() { EventHandle = completed.SafeWaitHandle.DangerousGetHandle() };
                Marshal.StructureToPtr(overlapped, overlappedMemory, false);

                int result = Native.FilterGetMessage(port, messageBuffer, MessageSize, overlappedMemory);
                if (result == ErrorIoPendingHResult)
                {
                    using CancellationTokenRegistration cancellation = stoppingToken.Register(
                        () => Native.CancelIoEx(port, overlappedMemory));
                    completed.WaitOne();
                    if (stoppingToken.IsCancellationRequested)
                    {
                        _ = Native.GetOverlappedResult(port, overlappedMemory, out _, false);
                        return;
                    }
                    if (!Native.GetOverlappedResult(port, overlappedMemory, out _, false))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                }
                else if (result < 0)
                {
                    throw new COMException("FilterGetMessage a échoué.", result);
                }

                ProcessMessage(messageBuffer);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(overlappedMemory);
            Marshal.FreeHGlobal(messageBuffer);
        }
    }

    private void ProcessMessage(IntPtr messageBuffer)
    {
        byte[] bytes = new byte[EventSize];
        Marshal.Copy(IntPtr.Add(messageBuffer, FilterMessageHeaderSize), bytes, 0, bytes.Length);

        uint version = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4));
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4, 4));
        uint processId = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4));
        int createStatus = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(12, 4));
        uint pathLengthBytes = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(16, 4));

        if (version != 1 || size != EventSize || pathLengthBytes > PathCapacityBytes || (pathLengthBytes & 1) != 0)
        {
            _logger.LogWarning("Événement minifiltre ignoré : format de protocole invalide.");
            return;
        }

        string path = System.Text.Encoding.Unicode.GetString(bytes, EventFixedSize, (int)pathLengthBytes);
        _logger.LogDebug(
            "Ouverture fichier observée par le minifiltre : PID={ProcessId}, statut NT=0x{Status:X8}, chemin={Path}",
            processId,
            createStatus,
            path.Length == 0 ? "(nom indisponible)" : path);
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct Overlapped
        {
            public UIntPtr Internal;
            public UIntPtr InternalHigh;
            public uint Offset;
            public uint OffsetHigh;
            public IntPtr EventHandle;
        }

        [DllImport("FltLib.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int FilterConnectCommunicationPort(
            string portName,
            uint options,
            IntPtr context,
            ushort sizeOfContext,
            IntPtr securityAttributes,
            out SafeFileHandle port);

        [DllImport("FltLib.dll", ExactSpelling = true)]
        internal static extern int FilterGetMessage(
            SafeFileHandle port,
            IntPtr messageBuffer,
            int messageBufferSize,
            IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetOverlappedResult(
            SafeFileHandle handle,
            IntPtr overlapped,
            out uint bytesTransferred,
            [MarshalAs(UnmanagedType.Bool)] bool wait);
    }
}

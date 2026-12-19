// AEGIS-PQC C# / .NET 8+ P/Invoke Binding over aegis_pqc.dll / libaegis_pqc.so
using System;
using System.Runtime.InteropServices;

namespace AegisPqc;

public enum SecurityProfile : byte { CryptoWeb = 0, BankingCritical = 1, SingularityEmergency = 2 }
public enum SystemMode : byte { Normal = 0, Degraded = 1, SingularityHashOnly = 2, HaltedFailClosed = 3 }
public enum AlgoId : byte { X25519 = 0, MlKem768 = 1, MlKem1024 = 2, Ed25519 = 3, MlDsa65 = 4, MlDsa87 = 5, SlhDsaShake256f = 6, Aes256Gcm = 7, ChaCha20Poly1305 = 8 }
public enum AlgoStatus : byte { Active = 0, Deprecated = 1, Compromised = 2, Revoked = 3 }

[StructLayout(LayoutKind.Sequential)]
public struct AegisBytes
{
    public IntPtr Ptr;
    public nuint Len;
    public nuint Cap;
}

internal static class Native
{
    private const string Lib = "aegis_pqc";

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern uint aegis_ffi_abi_version();

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern void aegis_bytes_free(AegisBytes buf);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr aegis_policy_create();

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern void aegis_policy_destroy(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern ulong aegis_policy_epoch(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern byte aegis_policy_mode(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern byte aegis_pqc_select_sig_suite(IntPtr handle, byte profile);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern int aegis_policy_apply_algo_update(IntPtr handle, ulong newEpoch, byte algo, byte newStatus);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern int aegis_sig_keygen(IntPtr policy, byte profile, byte suite, out IntPtr outKp);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern void aegis_sig_keypair_destroy(IntPtr kp);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    public static extern int aegis_sig_sign(IntPtr policy, byte profile, IntPtr kp, byte[] msg, nuint msgLen, out AegisBytes outEnv);
}

public sealed class AegisPolicyClient : IDisposable
{
    private IntPtr _handle = Native.aegis_policy_create();

    public ulong Epoch => Native.aegis_policy_epoch(_handle);
    public SystemMode Mode => (SystemMode)Native.aegis_policy_mode(_handle);
    public byte SelectSigSuite(SecurityProfile profile) => Native.aegis_pqc_select_sig_suite(_handle, (byte)profile);

    public void ApplyAlgoUpdate(ulong epoch, AlgoId algo, AlgoStatus status)
    {
        int rc = Native.aegis_policy_apply_algo_update(_handle, epoch, (byte)algo, (byte)status);
        if (rc != 0) throw new InvalidOperationException($"AEGIS-PQC error {rc}");
    }

    public byte[] Sign(SecurityProfile profile, IntPtr kp, byte[] message)
    {
        int rc = Native.aegis_sig_sign(_handle, (byte)profile, kp, message, (nuint)message.Length, out var buf);
        if (rc != 0) throw new InvalidOperationException($"AEGIS-PQC sign denied/failed ({rc})");
        try
        {
            var result = new byte[(int)buf.Len];
            Marshal.Copy(buf.Ptr, result, 0, result.Length);
            return result;
        }
        finally
        {
            Native.aegis_bytes_free(buf);
        }
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            Native.aegis_policy_destroy(_handle);
            _handle = IntPtr.Zero;
        }
        GC.SuppressFinalize(this);
    }
}

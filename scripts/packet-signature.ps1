# SPDX-License-Identifier: AGPL-3.0-only
# Shared offline Authenticode policy; the caller owns the open file handle.
if (-not ('Pc13FileTrust' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class Pc13FileTrust {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfo {
        public uint Size;
        public string Path;
        public IntPtr Handle, Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData {
        public uint Size;
        public IntPtr Policy, Client;
        public uint UI, Revocation, Choice;
        public IntPtr File;
        public uint Action;
        public IntPtr State, Url;
        public uint Flags, Context;
        public IntPtr Signature;
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrustEx(IntPtr window, ref Guid action, ref TrustData data);
    public static int Inspect(FileStream file) {
        var action = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
        var info = new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), Path = file.Name,
                                  Handle = file.SafeFileHandle.DangerousGetHandle() };
        var data = new TrustData {
            Size = (uint)Marshal.SizeOf<TrustData>(), UI = 2, Choice = 1, Action = 1,
            Flags = 0x1000 | 0x2000 | 0x80,
            File = Marshal.AllocHGlobal((int)info.Size)
        };
        try {
            Marshal.StructureToPtr(info, data.File, false);
            try { return WinVerifyTrustEx(new IntPtr(-1), ref action, ref data); }
            finally {
                data.Action = 2;
                WinVerifyTrustEx(new IntPtr(-1), ref action, ref data);
                Marshal.DestroyStructure<FileInfo>(data.File);
                GC.KeepAlive(file);
            }
        } finally { Marshal.FreeHGlobal(data.File); }
    }
}
'@
}

function Read-VerifiedPacketHelper([string]$Path, [string]$SignerPin, [byte[]]$Unsigned) {
    $result = Read-PacketSignature $Path $SignerPin $Unsigned
    if ($result.Trust -ne 0) { throw ('Packet helper offline WinVerifyTrust rejected: 0x{0:X8}' -f $result.Trust) }
    return $result
}

# Signature integrity and system trust are separate facts. Only the external
# handoff above can be accepted as trusted on the build machine.
function Read-PacketSignature([string]$Path, [string]$SignerPin, [byte[]]$Unsigned) {
    if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Windows x64 verification required' }
    if ($SignerPin -cnotmatch '^[0-9A-Fa-f]{64}$') { throw 'Signer fingerprint must be 64 hexadecimal SHA-256 digits' }
    $full = [IO.Path]::GetFullPath($Path, $root)
    $relative = [IO.Path]::GetRelativePath($root, $full)
    if ([IO.Path]::IsPathRooted($relative) -or $relative -eq '..' -or $relative.StartsWith("..$([IO.Path]::DirectorySeparatorChar)")) {
        throw 'Signed helper must be inside the checkout'
    }
    $current = $root
    foreach ($part in $relative.Split([IO.Path]::DirectorySeparatorChar)) {
        $current = [IO.Path]::Combine($current, $part)
        if ([IO.File]::GetAttributes($current).HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'Redirected signed helper input' }
    }
    $file = [IO.File]::Open($full, 'Open', 'Read', 'Read')
    try {
        if ($file.Length -gt 16MB -or $file.Length -le $Unsigned.Length) { throw 'Invalid signed helper size' }
        $signed = [byte[]]::new($file.Length)
        $file.ReadExactly($signed, 0, $signed.Length)
        $file.Position = 0
        $pe = [Reflection.PortableExecutable.PEReader]::new($file, [Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen)
        try {
            $headers = $pe.PEHeaders
            if ($headers.PEHeader.Magic -ne [Reflection.PortableExecutable.PEMagic]::PE32Plus) { throw 'Signed helper is not PE32+' }
            $directory = $headers.PEHeader.CertificateTableDirectory
        } finally { $pe.Dispose() }
        $header = [BitConverter]::ToInt32($Unsigned, 60)
        $checksum = $header + 24 + 64
        $security = $header + 24 + 112 + 8 * 4
        if ($header -lt 0 -or $security + 8 -gt $Unsigned.Length -or
            [BitConverter]::ToUInt64($Unsigned, $security) -ne 0) { throw 'Compiled helper is not an unsigned PE32+' }
        $offset = [long]$directory.RelativeVirtualAddress
        $size = [long]$directory.Size
        $aligned = ([long]$Unsigned.Length + 7) -band -8
        if ($offset -ne $aligned -or $size -lt 8 -or $offset + $size -ne $signed.Length) { throw 'Invalid appended certificate table' }
        for ($i = 0; $i -lt $Unsigned.Length; $i++) {
            if (($i -ge $checksum -and $i -lt $checksum + 4) -or ($i -ge $security -and $i -lt $security + 8)) { continue }
            if ($signed[$i] -ne $Unsigned[$i]) { throw 'Signed helper differs from compiled helper' }
        }
        for ($i = $Unsigned.Length; $i -lt $offset; $i++) {
            if ($signed[$i] -ne 0) { throw 'Nonzero pre-certificate padding' }
        }
        $length = [long][BitConverter]::ToUInt32($signed, [int]$offset)
        if ($length -le 8 -or (($length + 7) -band -8) -ne $size -or
            [BitConverter]::ToUInt16($signed, [int]$offset + 4) -ne 0x200 -or
            [BitConverter]::ToUInt16($signed, [int]$offset + 6) -ne 2) { throw 'Invalid embedded PKCS#7 certificate' }
        for ($i = $offset + $length; $i -lt $offset + $size; $i++) {
            if ($signed[$i] -ne 0) { throw 'Nonzero certificate padding' }
        }
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode([byte[]]$signed[($offset + 8)..($offset + $length - 1)])
        if ($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate) { throw 'Ambiguous packet helper signer' }
        $cms.CheckSignature($true)
        $signer = $cms.SignerInfos[0].Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        if ($signer -ne $SignerPin) { throw 'Packet helper signer fingerprint mismatch' }
        $file.Position = 0
        $status = [Pc13FileTrust]::Inspect($file)
        return @{ Bytes = $signed; Signer = $signer; Trust = $status; SHA256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($signed)) }
    } finally { $file.Dispose() }
}

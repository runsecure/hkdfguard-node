<#
.SYNOPSIS
    Provisions the KEK the native integration tests use on Windows.

.DESCRIPTION
    Runs the installed HkdfGuard tool's "provision" command for the test service name, which creates
    a machine-wide KEK for it in the Platform Crypto Provider (TPM), or re-verifies it if it already
    exists. Safe to run repeatedly. It never wraps a DEK and never touches a key file.

    It also makes the folder the tests write key files in. The library reads a key file only
    beneath a key file root (HKLM\Software\Policies\HkdfGuard\KeyRootPaths; by default
    %SystemDrive%\HkdfGuardKeys), and only an administrator can make a folder there. So the script
    creates <first root>\<test account>-tests - and the default root itself, writable by SYSTEM and
    Administrators only, if it does not exist - with an ACL granting SYSTEM, Administrators and the
    test account full control and nobody else anything. Each is created with that security
    descriptor in place, never left for a moment with inherited permissions, and the test folder is
    then checked to hold exactly that ACL, owned by Administrators. A test folder that already
    exists is deleted, with the test key files in it, and made again; one owned by anyone but
    SYSTEM, Administrators, TrustedInstaller or the test account is refused instead. It never changes
    KeyRootPaths, the SecurityModel, or an existing root's ACL: it refuses a root it can't trust -
    one owned by anyone but SYSTEM, Administrators or TrustedInstaller, one anybody else may write
    (beyond the create-only access the admin guide gives HkdfGuardDeployers),
    or one reached through a junction or symbolic link - since any user can make a folder at the
    root of the system drive before an administrator does.

    The test account has full control of its folder, so everything in it is that account's to
    change, at any moment - even through a handle it opened earlier. Run elevated, the script never
    follows a link there: it refuses the folder itself if it is a junction or symbolic link, and
    removes it (on every run, and with -Remove) by handle - each folder opened as itself, checked
    and listed through that handle, and each entry opened relative to it, a link as the link - so a
    link swapped in mid-delete is deleted as a link, never followed to what it points to.

    The library trusts the test account's own folders and key files only under the developer
    security model (SecurityModel = 1), or, under the production model (the default), when the
    account is a direct member of HkdfGuardDeployers. Under the production model the script offers
    to add it there, after asking.

    Must run from an elevated PowerShell: creating a machine-wide KEK requires administrator rights.

    Before running the tool, the script checks that it is the signed HkdfGuard tool from the fixed
    install location - the same publisher, pinned root and Artifact Signing profile the library's
    own loader requires - so an elevated session never runs an impostor.

    Once provisioned, the native tests - native-interop's, the native crypto provider's and the
    end-to-end ones - run automatically on this machine instead of being reported as skipped. From
    the hkdfguard-node repository root:

        npm test --workspace packages/native-interop --workspace packages/native --workspace packages/integration

.PARAMETER ServiceName
    The service whose KEK to provision. Defaults to the name the tests use.

.PARAMETER Remove
    Retires (deletes) the test KEK instead of provisioning it, and the legacy test KEK
    com.hkdfguard.native.windows.test too if this machine still has it, removes the test
    account's key file folder, and takes the test account out of HkdfGuardDeployers if it is a
    direct member (asking first). It leaves the key file root and HkdfGuardUsers alone. Each KEK is deleted only
    after "hkdfguard status" reports its fingerprint, which "hkdfguard retire" must match; a key
    status reports as corrupt is retired with --corrupt. Asks before deleting each one (pass
    -Confirm:$false to skip the prompt, or -WhatIf to see what would be deleted).

.PARAMETER TestAccount
    The account that runs the tests, which gets the key file folder. Defaults to the account running
    this script: from an elevated prompt that is still your own account.

.PARAMETER KeepLegacyKey
    Leaves the legacy test KEK com.hkdfguard.native.windows.test in place. By default a provisioning
    run retires it, after asking: every HkdfGuard port now shares com.hkdfguard.integration.test.221,
    so the old one is no longer used.

.EXAMPLE
    # From an elevated PowerShell at the repository root:
    ./scripts/provision-windows-test-key.ps1
.EXAMPLE
    # Remove this machine's test KEKs - the current one and, if present, the legacy one:
    ./provision-windows-test-key.ps1 -Remove

.EXAMPLE
    # Provision without retiring the legacy test KEK:
    ./provision-windows-test-key.ps1 -KeepLegacyKey
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^(?!\.)(?!.*\.\.)[A-Za-z0-9.]{1,128}$')]
    [string] $ServiceName = 'com.hkdfguard.integration.test.221',

    [switch] $Remove,

    [ValidateNotNullOrEmpty()]
    [string] $TestAccount = [Security.Principal.WindowsIdentity]::GetCurrent().Name,

    [switch] $KeepLegacyKey
)

# The per-platform test KEK every port used before they shared com.hkdfguard.integration.test.221.
$LegacyServiceName = 'com.hkdfguard.native.windows.test'

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The same publisher, root and Artifact Signing profile native-interop's Windows loader requires of
# HkdfGuard.dll (ExpectedPublisher, ExpectedRootSha256, ExpectedProfileEku). Only the root is
# pinned: Artifact Signing reissues the leaf every few days and rotates its intermediates.
$ExpectedPublisher = 'CN=Torin Blair, O=Torin Blair, L=Littleton, S=co, C=US'
$ExpectedRootSha256 = '5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270'
$ExpectedProfileEku = '1.3.6.1.4.1.311.97.492781510.305179978.413069662.611988563'
$CodeSigningEku = '1.3.6.1.5.5.7.3.3'

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    throw 'This script provisions a Windows KEK and must run on Windows.'
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Creating a machine-wide KEK requires an elevated process. Re-run this script from an elevated PowerShell ("Run as administrator").'
}

# The known-folder location, not the ProgramFiles environment variable, which any process can change.
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$tool = Join-Path $programFiles 'HkdfGuard\v1\hkdfguard.exe'
if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
    throw "The HkdfGuard provisioning tool is not installed at '$tool'. Install the HkdfGuard native package first."
}

$signature = Get-AuthenticodeSignature -LiteralPath $tool
if ($signature.Status -ne 'Valid') {
    throw "'$tool' does not carry a valid Authenticode signature (status: $($signature.Status)). Refusing to run it elevated."
}
if ($signature.SignerCertificate.Subject -ne $ExpectedPublisher) {
    throw "'$tool' is signed by '$($signature.SignerCertificate.Subject)', not the HkdfGuard publisher. Refusing to run it elevated."
}

# Get-AuthenticodeSignature has checked the chain is trusted, but any trusted root could issue that
# subject. Rebuild the chain offline from the certificates embedded in the signature to see which
# root it ends at. Expiry is ignored: the leaf lives only days, and the signature's timestamp,
# already verified above, is what keeps it valid.
$embedded = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
$embedded.Import($tool)
$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $policy = $chain.ChainPolicy
    $policy.RevocationMode = 'NoCheck'
    $policy.VerificationFlags = 'IgnoreNotTimeValid'
    $policy.ExtraStore.AddRange($embedded)
    if ($policy.PSObject.Properties['DisableCertificateDownloads']) {
        $policy.DisableCertificateDownloads = $true # not in Windows PowerShell's .NET Framework
    }
    if (-not $chain.Build($signature.SignerCertificate)) {
        throw "'$tool' has no complete, trusted certificate chain ($(($chain.ChainStatus | ForEach-Object Status) -join ', ')). Refusing to run it elevated."
    }
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $rootSha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($root.RawData)) -replace '-', ''
}
finally {
    $chain.Dispose()
}
if ($rootSha256 -ne $ExpectedRootSha256) {
    throw "'$tool' chains to '$($root.Subject)' (SHA-256 $rootSha256), not the Artifact Signing root HkdfGuard is signed under. Refusing to run it elevated."
}

$ekus = @($signature.SignerCertificate.EnhancedKeyUsageList | ForEach-Object ObjectId)
if ($ekus -cnotcontains $CodeSigningEku -or $ekus -cnotcontains $ExpectedProfileEku) {
    throw "'$tool' is not signed for code signing under HkdfGuard's Artifact Signing profile (EKUs: $($ekus -join ', ')). Refusing to run it elevated."
}

# What "hkdfguard status" reports for a service: State is present, absent, corrupt or unusable,
# and Fingerprint the 64 hex characters retire needs (when the KEK has one). Read-only.
function Get-KekStatus([string] $Service) {
    $output = @(& $tool status --service-name $Service 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        throw "hkdfguard status could not tell whether '$Service' has a KEK (exit code $LASTEXITCODE):`n$($output -join "`n")"
    }
    $state = ($output | Where-Object { $_ -match '^kek:\s*(\S+)' } | Select-Object -First 1) -replace '^kek:\s*', ''
    $fingerprint = ($output | Where-Object { $_ -match '^fingerprint:\s*[0-9a-fA-F]{64}\s*$' } | Select-Object -First 1) -replace '^fingerprint:\s*', ''
    if (-not $state) {
        throw "Could not read the KEK state for '$Service' from hkdfguard status:`n$($output -join "`n")"
    }
    [pscustomobject]@{ State = $state.Trim(); Fingerprint = "$fingerprint".Trim(); Output = $output }
}

# Retires a service's KEK after checking which key it is, asking first (ShouldProcess). Returns
# whether a KEK was deleted.
function Remove-TestKek([string] $Service) {
    $status = Get-KekStatus $Service
    switch ($status.State) {
        'absent' {
            Write-Host "Service '$Service' has no KEK; nothing to remove."
            return $false
        }
        'corrupt' {
            $arguments = @('retire', '--service-name', $Service, '--corrupt')
            $what = "the corrupt key under '$Service'"
        }
        default {
            if ($status.Fingerprint -notmatch '^[0-9a-fA-F]{64}$') {
                throw "hkdfguard status reported '$Service' as $($status.State) without a fingerprint; retire it by hand:`n$($status.Output -join "`n")"
            }
            $arguments = @('retire', '--service-name', $Service, '--fingerprint', $status.Fingerprint)
            $what = "the KEK for '$Service' (fingerprint $($status.Fingerprint))"
        }
    }

    if (-not $PSCmdlet.ShouldProcess($what, 'Retire (permanently delete)')) {
        return $false
    }
    & $tool @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "hkdfguard retire failed for '$Service' with exit code $LASTEXITCODE. If both key stores hold a key for it, run hkdfguard status and retire it by hand with --provider tpm or --provider software."
    }
    Write-Host "Retired $what."
    return $true
}

$PolicyKey = 'HKLM:\Software\Policies\HkdfGuard'
$DeployersGroup = 'HkdfGuardDeployers'
$UsersGroup = 'HkdfGuardUsers'

# The key file roots the library reads, by the rule test-support's windowsKeyFileRoots applies:
# KeyRootPaths, each entry trimmed, '/' read as '\' and trailing separators dropped; or, when the
# value is absent, %SystemDrive%\HkdfGuardKeys, the drive taken from the Windows folder.
function Get-KeyFileRoots {
    $key = Get-Item -LiteralPath $PolicyKey -ErrorAction SilentlyContinue
    if ($null -eq $key -or $key.GetValueNames() -notcontains 'KeyRootPaths') {
        $windows = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        return $windows.Substring(0, 3).ToUpperInvariant() + 'HkdfGuardKeys'
    }
    if ($key.GetValueKind('KeyRootPaths') -ne [Microsoft.Win32.RegistryValueKind]::MultiString) {
        throw "$PolicyKey\KeyRootPaths is not a REG_MULTI_SZ, so the library refuses every key file. Fix it first."
    }
    $roots = @($key.GetValue('KeyRootPaths', $null, 'DoNotExpandEnvironmentNames') |
        ForEach-Object { $_.Trim().Replace('/', '\').TrimEnd('\') } | Where-Object { $_ })
    if ($roots.Count -eq 0) {
        throw "$PolicyKey\KeyRootPaths lists no folder, so the library refuses every key file. Fix it first."
    }
    return $roots
}

# SYSTEM, Administrators and TrustedInstaller: the principals the library itself always trusts with
# a key file root, and the only ones the script accepts as a root's owner or writer.
$TrustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# Rights that let a principal change a folder or what is in it: add, replace, rename or delete an
# entry, or change who may. GENERIC_WRITE and GENERIC_ALL, which an inherit-only ACE may hold raw,
# are counted too.
$WriteRights = [long][Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x40000000 -bor 0x10000000

# The attributes of the entry at $Path itself - a link, not what it points to - or $null if there is
# no entry. (Test-Path follows a link, so it calls a junction to nowhere missing.)
function Get-EntryAttributes([string] $Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return $null }
}

# Refuses $Path if it, or any folder between its drive root and it, is a reparse point (a junction,
# a symbolic link, a mount point), even one to nowhere: an elevated run must act on the folder
# named, not on wherever a link points.
function Assert-NoReparsePoint([string] $Path) {
    $current = $Path
    while ($current -and $current -ne [IO.Path]::GetPathRoot($current)) {
        $attributes = Get-EntryAttributes $current
        if ($null -ne $attributes) {
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "'$current' is a junction, symbolic link or mount point. Refusing to act through it elevated; remove it, or point $PolicyKey\KeyRootPaths at a real folder."
            }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}

# Refuses a key file root the script didn't make unless it can be trusted as one it had: no link on
# the way to it, owned by SYSTEM, Administrators or TrustedInstaller, and no one else allowed to
# write it. Anyone may create a folder at the root of the system drive, so finding one there proves
# nothing.
function Assert-TrustedKeyRoot([string] $Root) {
    Assert-NoReparsePoint $Root
    $acl = Get-Acl -LiteralPath $Root
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) {
        throw "The key file root '$Root' is owned by $owner, not SYSTEM, Administrators or TrustedInstaller, so whoever made it controls every key file in it. Refusing to use it. Remove it (after checking what is in it) and rerun, or make it as the native library's admin guide describes."
    }
    # The admin guide's root lets HkdfGuardDeployers create files and folders in it (WD, AD) but not
    # delete, rename or re-permission anything; that, and nothing more, is accepted from that group.
    $deployers = $null
    try { $deployers = ([Security.Principal.NTAccount]::new($DeployersGroup)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    $createOnly = [long][Security.AccessControl.FileSystemRights]'ReadAndExecute, WriteData, AppendData, Synchronize'
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        $rights = [long]$rule.FileSystemRights
        if ($rule.AccessControlType -ne 'Allow' -or $TrustedSids -contains $sid -or -not ($rights -band $WriteRights)) { continue }
        if ($sid -eq $deployers -and -not ($rights -band -bnot $createOnly)) { continue }
        # CREATOR OWNER, inherit-only, gives each new entry's creator rights on that entry; since only
        # the accounts accepted above can create entries here, that is one of them.
        if ($sid -eq 'S-1-3-0' -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        throw "The key file root '$Root' lets $sid write it ($($rule.FileSystemRights)), so that account could replace any key file in it. Refusing to use it. Give write access to SYSTEM and Administrators only (and create-only access to $DeployersGroup, as the admin guide does)."
    }
}

# Creates the folder $Path, if it doesn't exist, with its security descriptor in place from the
# start: owned by Administrators, no inherited permissions, and $Grants (SID = rights, inherited by
# everything beneath). There is no moment when it has the parent's permissions.
function New-ProtectedFolder([string] $Path, [hashtable] $Grants) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in $Grants.Keys) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]$Grants[$sid],
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        # PowerShell 7 (.NET): creates it with the descriptor, or does nothing if it exists.
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $security)
    }
    else {
        # Windows PowerShell (.NET Framework): the same.
        $null = [IO.Directory]::CreateDirectory($Path, $security)
    }
}

# Deletes a tree by handle (C# 5, which Windows PowerShell's Add-Type compiles): each folder opened
# with a link opened as itself (FILE_OPEN_REPARSE_POINT), checked and listed through that handle, and
# each entry in it opened relative to the handle (NtOpenFile with RootDirectory) - never by a path
# that could be re-resolved - then deleted through its own handle. An entry the test account swaps
# for a junction between the listing and the open is opened as the junction and deleted as one.
$treeDeleteSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class HkdfGuardTreeDelete
{
    const uint DELETE = 0x00010000, SYNCHRONIZE = 0x00100000, FILE_LIST_DIRECTORY = 0x0001;
    const uint FILE_READ_ATTRIBUTES = 0x0080, FILE_WRITE_ATTRIBUTES = 0x0100;
    const uint SHARE_ALL = 0x7;
    const uint OPEN_EXISTING = 3, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    const uint FILE_OPEN_REPARSE_POINT = 0x00200000, FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020;
    const uint OBJ_CASE_INSENSITIVE = 0x40;
    const uint FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_NORMAL = 0x80;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
    // HIDDEN, SYSTEM, ARCHIVE, TEMPORARY, OFFLINE, NOT_CONTENT_INDEXED: what FileBasicInfo may set.
    const uint SETTABLE_ATTRIBUTES = 0x2 | 0x4 | 0x20 | 0x100 | 0x1000 | 0x2000;
    const int FileBasicInfo = 0, FileDispositionInfo = 4, FileAttributeTagInfo = 9;
    const int FileIdBothDirectoryInfo = 10, FileIdBothDirectoryRestartInfo = 11, FileDispositionInfoEx = 21;
    const uint FILE_DISPOSITION_DELETE = 0x1, FILE_DISPOSITION_POSIX_SEMANTICS = 0x2, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE = 0x10;
    const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_NO_MORE_FILES = 18, ERROR_DIR_NOT_EMPTY = 145;
    const int ERROR_INVALID_FUNCTION = 1, ERROR_NOT_SUPPORTED = 50, ERROR_INVALID_PARAMETER = 87;
    // FILE_ID_BOTH_DIR_INFO: where each member is.
    const int NextEntryOffset = 0, FileAttributesOffset = 56, FileNameLengthOffset = 60, FileNameOffset = 104;
    const int MaxDepth = 256, MaxAttempts = 8, ListBufferSize = 64 * 1024;

    [StructLayout(LayoutKind.Sequential)]
    struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IO_STATUS_BLOCK
    {
        public IntPtr Status;
        public IntPtr Information;
    }

    [DllImport("ntdll.dll")]
    static extern int NtOpenFile(out SafeFileHandle handle, uint access, ref OBJECT_ATTRIBUTES attributes, out IO_STATUS_BLOCK status,
        uint share, uint options);

    [DllImport("ntdll.dll")]
    static extern int RtlNtStatusToDosError(int status);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags,
        IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, IntPtr info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, IntPtr info, uint size);

    /// Deletes path and everything beneath it; a link, wherever it is met, is deleted as the link.
    public static void Remove(string path)
    {
        using (SafeFileHandle handle = CreateFileW(path, DELETE | SYNCHRONIZE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero))
        {
            if (handle.IsInvalid) throw Failure("open", path, Marshal.GetLastWin32Error());
            RemoveOpened(handle, path, 0);
        }
    }

    // Deletes what handle refers to: a link or a file as itself, a folder once what is in it is deleted.
    static void RemoveOpened(SafeFileHandle handle, string path, int depth)
    {
        uint attributes = Attributes(handle, path);
        bool folder = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        for (int attempt = 0; ; attempt++)
        {
            if (folder)
            {
                if (depth >= MaxDepth) throw new InvalidOperationException("'" + path + "' is nested more than " + MaxDepth + " folders deep.");
                foreach (KeyValuePair<string, uint> entry in Entries(handle, path))
                {
                    string child = path + "\\" + entry.Key;
                    uint access = DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
                    // Listing rights only for what was listed as a folder; if it is one now but wasn't then, listing it fails.
                    if ((entry.Value & FILE_ATTRIBUTE_DIRECTORY) != 0 && (entry.Value & FILE_ATTRIBUTE_REPARSE_POINT) == 0) access |= FILE_LIST_DIRECTORY;
                    SafeFileHandle opened = OpenRelative(handle, entry.Key, access, child);
                    if (opened == null) continue; // deleted meanwhile
                    using (opened)
                    {
                        RemoveOpened(opened, child, depth + 1);
                    }
                }
            }
            int error = Delete(handle, attributes);
            if (error == 0) return;
            // Something was added meanwhile (through a handle opened earlier): list it again.
            if (!folder || error != ERROR_DIR_NOT_EMPTY || attempt + 1 >= MaxAttempts) throw Failure("delete", path, error);
        }
    }

    // The entry name in directory, opened as itself (a link as the link); null if it no longer exists.
    static SafeFileHandle OpenRelative(SafeFileHandle directory, string name, uint access, string path)
    {
        IntPtr text = Marshal.StringToHGlobalUni(name);
        IntPtr unicode = IntPtr.Zero;
        bool referenced = false;
        try
        {
            directory.DangerousAddRef(ref referenced);
            UNICODE_STRING objectName = new UNICODE_STRING();
            objectName.Length = (ushort)(name.Length * 2);
            objectName.MaximumLength = (ushort)(name.Length * 2 + 2);
            objectName.Buffer = text;
            unicode = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(objectName, unicode, false);
            OBJECT_ATTRIBUTES attributes = new OBJECT_ATTRIBUTES();
            attributes.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            attributes.RootDirectory = directory.DangerousGetHandle();
            attributes.ObjectName = unicode;
            attributes.Attributes = OBJ_CASE_INSENSITIVE;
            SafeFileHandle handle;
            IO_STATUS_BLOCK status;
            int result = NtOpenFile(out handle, access, ref attributes, out status, SHARE_ALL, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT);
            if (result >= 0) return handle;
            handle.Dispose();
            int error = RtlNtStatusToDosError(result);
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return null;
            throw Failure("open", path, error);
        }
        finally
        {
            if (referenced) directory.DangerousRelease();
            if (unicode != IntPtr.Zero) Marshal.FreeHGlobal(unicode);
            Marshal.FreeHGlobal(text);
        }
    }

    // Every entry in directory, listed through its handle from the start, with the attributes listed.
    static List<KeyValuePair<string, uint>> Entries(SafeFileHandle directory, string path)
    {
        List<KeyValuePair<string, uint>> entries = new List<KeyValuePair<string, uint>>();
        IntPtr buffer = Marshal.AllocHGlobal(ListBufferSize);
        try
        {
            for (bool first = true; ; first = false)
            {
                if (!GetFileInformationByHandleEx(directory, first ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo, buffer, ListBufferSize))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_NO_MORE_FILES) return entries;
                    throw Failure("list", path, error);
                }
                for (long offset = 0; ; )
                {
                    IntPtr entry = new IntPtr(buffer.ToInt64() + offset);
                    int next = Marshal.ReadInt32(entry, NextEntryOffset);
                    uint attributes = (uint)Marshal.ReadInt32(entry, FileAttributesOffset);
                    int length = Marshal.ReadInt32(entry, FileNameLengthOffset);
                    string name = Marshal.PtrToStringUni(new IntPtr(entry.ToInt64() + FileNameOffset), length / 2);
                    if (name != "." && name != "..") entries.Add(new KeyValuePair<string, uint>(name, attributes));
                    if (next == 0) break;
                    offset += next;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    static uint Attributes(SafeFileHandle handle, string path)
    {
        IntPtr info = Marshal.AllocHGlobal(8);
        try
        {
            if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, info, 8)) throw Failure("examine", path, Marshal.GetLastWin32Error());
            return (uint)Marshal.ReadInt32(info, 0);
        }
        finally
        {
            Marshal.FreeHGlobal(info);
        }
    }

    // Deletes handle's file - a link as itself - read-only or not: 0, or the Windows error.
    static int Delete(SafeFileHandle handle, uint attributes)
    {
        IntPtr info = Marshal.AllocHGlobal(40);
        try
        {
            Marshal.WriteInt32(info, 0, (int)(FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE));
            if (SetFileInformationByHandle(handle, FileDispositionInfoEx, info, 4)) return 0;
            int error = Marshal.GetLastWin32Error();
            // Before Windows 10 1809, or on a filesystem without POSIX deletes: clear read-only, then the older delete.
            if (error != ERROR_INVALID_FUNCTION && error != ERROR_NOT_SUPPORTED && error != ERROR_INVALID_PARAMETER) return error;
            if ((attributes & FILE_ATTRIBUTE_READONLY) != 0)
            {
                for (int i = 0; i < 40; i++) Marshal.WriteByte(info, i, 0);
                uint kept = attributes & SETTABLE_ATTRIBUTES;
                Marshal.WriteInt32(info, 32, (int)(kept == 0 ? FILE_ATTRIBUTE_NORMAL : kept));
                if (!SetFileInformationByHandle(handle, FileBasicInfo, info, 40)) return Marshal.GetLastWin32Error();
            }
            Marshal.WriteInt32(info, 0, 1);
            if (SetFileInformationByHandle(handle, FileDispositionInfo, info, 1)) return 0;
            return Marshal.GetLastWin32Error();
        }
        finally
        {
            Marshal.FreeHGlobal(info);
        }
    }

    static Win32Exception Failure(string what, string path, int error)
    {
        return new Win32Exception(error, "Couldn't " + what + " '" + path + "': " + new Win32Exception(error).Message);
    }
}
'@

# Deletes $Path and everything beneath it without following a link, by handle (HkdfGuardTreeDelete
# above): a junction or symbolic link is deleted as the link wherever it is met, even one swapped in
# mid-delete, so a link the test account plants in its folder can't turn an elevated delete onto
# what it points to. (Remove-Item -Recurse in Windows PowerShell follows directory junctions, and
# checking a path before listing it can be raced.)
function Remove-TreeWithoutFollowingLinks([string] $Path) {
    if (-not ('HkdfGuardTreeDelete' -as [type])) {
        Add-Type -TypeDefinition $treeDeleteSource -Language CSharp
    }
    [HkdfGuardTreeDelete]::Remove($Path)
}

# Refuses $Path unless it is as New-ProtectedFolder makes it: owned by Administrators, no inherited
# permissions, and exactly $Grants (SID = rights), each inherited by everything beneath - so a folder
# someone else made first, or gave themselves access to, is never used.
function Assert-ProtectedFolder([string] $Path, [hashtable] $Grants) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-32-544') {
        throw "'$Path' is owned by $owner, not Administrators: someone else made it before this script could. Refusing to use it. Check what is in it, remove it, and rerun."
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "'$Path' inherits permissions from its parent. Refusing to use it; remove it and rerun."
    }
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $seen = @{}
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        $expected = $Grants[$sid]
        if ($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $null -eq $expected -or
            $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]$expected -or $rule.InheritanceFlags -ne $inherit -or
            $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) {
            throw "'$Path' holds an entry this script didn't make ($sid, $($rule.AccessControlType) $($rule.FileSystemRights)). Refusing to use it. Check what is in it, remove it, and rerun."
        }
        $seen[$sid] = $true
    }
    foreach ($sid in $Grants.Keys) {
        if (-not $seen.ContainsKey($sid)) { throw "'$Path' doesn't grant $sid $($Grants[$sid]). Refusing to use it; remove it and rerun." }
    }
}

# Whether $Sid is a direct member of the local group $Group (false if the group doesn't exist).
function Test-DirectMember([string] $Group, [Security.Principal.SecurityIdentifier] $Sid) {
    try {
        $members = @(Get-LocalGroupMember -Group $Group -ErrorAction Stop)
    }
    catch {
        return $false
    }
    return [bool]($members | Where-Object { $_.SID -eq $Sid })
}

$testSid = ([Security.Principal.NTAccount] $TestAccount).Translate([Security.Principal.SecurityIdentifier])
# os.userInfo().username, which nativeKeyFileDirectory (test-support) names the folder after: the name
# without its domain.
$testUserName = ($TestAccount -split '\\')[-1]
# @() keeps a single root a one-element array: PowerShell unrolls what a function returns, and
# indexing a lone string would give its first character.
$keyRoots = @(Get-KeyFileRoots)
# The library accepts only local drive paths; anything else here would make the script create
# folders relative to the current directory.
foreach ($keyRoot in $keyRoots) {
    if ($keyRoot -notmatch '^[A-Za-z]:\\.') {
        throw "Key file root '$keyRoot' is not a full local path (like C:\HkdfGuardKeys). Fix $PolicyKey\KeyRootPaths first."
    }
}
$testFolder = Join-Path $keyRoots[0] "$testUserName-tests"

if ($Remove) {
    $null = Remove-TestKek $ServiceName
    if ($ServiceName -ne $LegacyServiceName) {
        $null = Remove-TestKek $LegacyServiceName
    }
    if ($null -ne (Get-EntryAttributes $testFolder)) {
        # The folder itself must be the real one under a trusted root; what is in it is the test
        # account's, and is deleted without following any link.
        Assert-TrustedKeyRoot $keyRoots[0]
        Assert-NoReparsePoint $testFolder
        if ($PSCmdlet.ShouldProcess($testFolder, 'Remove the test key file folder and everything in it')) {
            Remove-TreeWithoutFollowingLinks $testFolder
            Write-Host "Removed $testFolder."
        }
    }
    if ((Test-DirectMember $DeployersGroup $testSid) -and
        $PSCmdlet.ShouldProcess($TestAccount, "Remove from the local group $DeployersGroup (added for the tests under the production security model)")) {
        Remove-LocalGroupMember -Group $DeployersGroup -Member $testSid.Value
        Write-Host "Removed $TestAccount from $DeployersGroup."
    }
    return
}

Write-Host "Provisioning the KEK for service '$ServiceName'..."
& $tool provision --service-name $ServiceName
if ($LASTEXITCODE -ne 0) {
    throw "hkdfguard provision failed with exit code $LASTEXITCODE."
}

# The key file folder. A missing root is made as docs/admin-guide.md of the native library makes
# one: no inherited permissions (a folder under C:\ would inherit Authenticated Users: Modify),
# owned by Administrators, writable by SYSTEM and Administrators only, readable by Users. Made or
# found, it is then checked: if someone else made it first, between the test and the creation,
# the creation does nothing and the check refuses it.
$root = $keyRoots[0]
Assert-NoReparsePoint $root
if ($null -eq (Get-EntryAttributes $root)) {
    Write-Host "Creating the key file root $root (SYSTEM and Administrators may write in it)..."
    New-ProtectedFolder $root @{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; 'S-1-5-32-545' = 'ReadAndExecute' }
}
Assert-TrustedKeyRoot $root

# A member of HkdfGuardDeployers - the test account, or any other deployer - can create entries in
# the root, so the folder may already exist: made by an older run, by the test account, or by
# another deployer with an ACL of their own (which merging grants into it would keep) or as a
# junction to somewhere else. A link is refused before anything is done; a folder owned by anyone
# but SYSTEM, Administrators, TrustedInstaller or the test account is refused; any other is
# deleted by handle, never following a link in it, with the test key files in it. The folder is
# then made afresh with its descriptor in place, and checked: if someone else made it first,
# between the deletion and the creation, the creation does nothing and the check refuses it.
Assert-NoReparsePoint $testFolder
$testGrants = @{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; $testSid.Value = 'FullControl' }
if ($null -ne (Get-EntryAttributes $testFolder)) {
    $owner = (Get-Acl -LiteralPath $testFolder).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (($TrustedSids + $testSid.Value) -notcontains $owner) {
        throw "The test key file folder '$testFolder' already exists, owned by $owner - not SYSTEM, Administrators, TrustedInstaller or $TestAccount - so whoever made it may have given themselves access to the test key files. Refusing to use it. Check what is in it, remove it, and rerun."
    }
    Write-Host "Replacing $testFolder and the test key files in it..."
    Remove-TreeWithoutFollowingLinks $testFolder
}
New-ProtectedFolder $testFolder $testGrants
Assert-NoReparsePoint $testFolder
Assert-ProtectedFolder $testFolder $testGrants
Write-Host "The tests write key files in $testFolder."

# Who the library trusts to own a key file and the folders above it, besides SYSTEM,
# Administrators and TrustedInstaller: under the developer model the calling account, under the
# production model only a direct member of a deployer group.
$securityModel = (Get-ItemProperty -LiteralPath $PolicyKey -Name SecurityModel -ErrorAction SilentlyContinue).SecurityModel
if ($securityModel -eq 1) {
    Write-Host 'SecurityModel is 1 (developer): the library trusts the test account''s own key files.'
}
elseif (Test-DirectMember $DeployersGroup $testSid) {
    Write-Host "$TestAccount is a direct member of ${DeployersGroup}: the library trusts its key files under the production security model."
}
else {
    Write-Host ''
    Write-Host "Under the production security model the library trusts the key files $TestAccount writes only if it is a direct member of $DeployersGroup; otherwise every key file test fails with FILE_UNTRUSTED (-39)."
    if ($PSCmdlet.ShouldProcess($TestAccount, "Add to the local group $DeployersGroup (it may then wrap under every KEK that grants the group)")) {
        # The SID as a string: Windows PowerShell 5.1 can't convert a SecurityIdentifier to a
        # LocalPrincipal, but converts a SID string.
        Add-LocalGroupMember -Group $DeployersGroup -Member $testSid.Value
        Write-Host "Added $TestAccount to $DeployersGroup."
    }
    else {
        Write-Warning "Not added. Add it yourself (net localgroup $DeployersGroup `"$TestAccount`" /add), or set $PolicyKey\SecurityModel to 1 on a development machine."
    }
}

# Using the KEK from an unelevated test host needs a group the KEK grants.
if (-not (Test-DirectMember $UsersGroup $testSid) -and -not (Test-DirectMember $DeployersGroup $testSid)) {
    Write-Warning "$TestAccount is in neither $UsersGroup nor $DeployersGroup, so unelevated tests can't use the KEK: net localgroup $UsersGroup `"$TestAccount`" /add, then sign out and in."
}

Write-Host ''
Write-Host "Service '$ServiceName' is provisioned. The native integration tests now run on this machine:"
Write-Host '    npm test --workspace packages/native-interop --workspace packages/native --workspace packages/integration'

# Every port now shares one test KEK; retire the per-platform one an earlier version of this script
# provisioned, unless asked to keep it. Nothing is said when it isn't there.
if (-not $KeepLegacyKey -and $ServiceName -ne $LegacyServiceName -and (Get-KekStatus $LegacyServiceName).State -ne 'absent') {
    Write-Host ''
    Write-Host "This machine still has the legacy test KEK '$LegacyServiceName', which no test uses any more."
    $null = Remove-TestKek $LegacyServiceName
}

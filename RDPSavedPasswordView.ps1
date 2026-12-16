Add-Type -Namespace Win32 -Name Cred -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CredEnumerateW(string filter, int flag, out int count, out IntPtr pCredentials);

[DllImport("advapi32.dll", SetLastError = true)]
public static extern void CredFree(IntPtr buffer);

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct CREDENTIAL {
    public int Flags;
    public int Type;
    public string TargetName;
    public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public int CredentialBlobSize;
    public IntPtr CredentialBlob;
    public int Persist;
    public int AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
}
'@

$count = 0
$ptr = [IntPtr]::Zero
if ([Win32.Cred]::CredEnumerateW("TERMSRV/*", 0, [ref]$count, [ref]$ptr)) {
    for ($i = 0; $i -lt $count; $i++) {
        $credPtr = [System.Runtime.InteropServices.Marshal]::ReadIntPtr($ptr, $i * [IntPtr]::Size)
        $cred = [System.Runtime.InteropServices.Marshal]::PtrToStructure($credPtr, [Type][Win32.Cred+CREDENTIAL])
        $pass = ""
        if ($cred.CredentialBlobSize -gt 0 -and $cred.CredentialBlob -ne [IntPtr]::Zero) {
            $pass = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($cred.CredentialBlob, $cred.CredentialBlobSize / 2)
        }
        [PSCustomObject]@{
            Target   = $cred.TargetName
            UserName = $cred.UserName
            Password = $pass
        }
    }
    [Win32.Cred]::CredFree($ptr)
} else {
    Write-Warning ("CredEnumerateW failed with Win32 error: " + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error())
}
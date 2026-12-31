# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Bytes of arguments that 32-bit functions remove from the stack, for functions whose code is not in the image.

With a wrong number, all that follows in a trace would be made up.  So each one was checked twice: with the declaration in
the public documentation of Microsoft, and with the code of the function itself in build 26100.

A call that is cut short returns 0.  So only functions are here that say with 0 that they failed or found nothing.  Others
would claim a success that nobody knows of: RegOpenKeyExA, WSAStartup, connect, URLDownloadToFileA.
"""

_BY_SIZE = {
    "user32.dll": {
        0: "CloseClipboard EmptyClipboard GetForegroundWindow",
        4: "GetAsyncKeyState GetClipboardData GetCursorPos GetDC GetLastInputInfo GetSystemMetrics GetWindowDC "
        "GetWindowTextLengthA GetWindowTextLengthW IsWindowVisible OpenClipboard RegisterClassExA "
        "RegisterClassExW UnhookWindowsHookEx",
        8: "EnumWindows ExitWindowsEx FindWindowA FindWindowW GetWindowThreadProcessId KillTimer SetClipboardData",
        12: "GetClassNameA GetClassNameW GetWindowTextA GetWindowTextW SendInput",
        16: "EnumDisplayDevicesA EnumDisplayDevicesW EnumDisplayMonitors FindWindowExA FindWindowExW MessageBoxA "
        "MessageBoxW PostMessageA PostMessageW SetTimer SetWindowsHookExA SetWindowsHookExW SystemParametersInfoA "
        "SystemParametersInfoW",
        48: "CreateWindowExA CreateWindowExW",
    },
    "wininet.dll": {
        4: "InternetCloseHandle",
        8: "InternetGetConnectedState",
        12: "InternetCheckConnectionA InternetCheckConnectionW",
        16: "HttpAddRequestHeadersA HttpAddRequestHeadersW InternetCrackUrlA InternetCrackUrlW "
        "InternetQueryDataAvailable InternetQueryOptionA InternetQueryOptionW InternetReadFile InternetSetOptionA "
        "InternetSetOptionW",
        20: "HttpQueryInfoA HttpQueryInfoW HttpSendRequestA HttpSendRequestW InternetOpenA InternetOpenW",
        24: "InternetOpenUrlA InternetOpenUrlW",
        32: "HttpOpenRequestA HttpOpenRequestW InternetConnectA InternetConnectW",
    },
    "winhttp.dll": {
        4: "WinHttpCloseHandle",
        8: "WinHttpQueryDataAvailable WinHttpReceiveResponse",
        16: "WinHttpAddRequestHeaders WinHttpConnect WinHttpCrackUrl WinHttpReadData WinHttpSetOption",
        20: "WinHttpOpen",
        24: "WinHttpQueryHeaders",
        28: "WinHttpOpenRequest WinHttpSendRequest",
    },
    "shell32.dll": {
        0: "IsUserAnAdmin",
        4: "ShellExecuteExA ShellExecuteExW",
        8: "CommandLineToArgvW",
        16: "SHGetSpecialFolderPathA SHGetSpecialFolderPathW",
        24: "ShellExecuteA ShellExecuteW",
    },
    "advapi32.dll": {
        4: "CloseServiceHandle CryptDestroyHash CryptDestroyKey",
        8: "CryptReleaseContext GetUserNameA GetUserNameW",
        12: "CheckTokenMembership CryptGenRandom LookupPrivilegeValueA LookupPrivilegeValueW OpenProcessToken "
        "OpenSCManagerA OpenSCManagerW OpenServiceA OpenServiceW StartServiceA StartServiceW",
        16: "CryptHashData",
        20: "CryptAcquireContextA CryptAcquireContextW CryptCreateHash CryptDeriveKey CryptGetHashParam "
        "GetTokenInformation",
        24: "AdjustTokenPrivileges CryptDecrypt CryptImportKey",
        28: "CryptEncrypt",
        52: "CreateServiceA CreateServiceW",
    },
}  # fmt: skip
# "module!function" -> bytes
SIZES = {
    f"{module}!{name}": size for module, sizes in _BY_SIZE.items() for size, names in sizes.items() for name in names.split()
}

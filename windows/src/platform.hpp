#pragma once

#include "config.hpp"
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ipifcons.h>
#include <ws2tcpip.h>
#include <initguid.h>
#include <fwpmu.h>
#include <sddl.h>
#include <objbase.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <setupapi.h>
#include <tlhelp32.h>
#include <devguid.h>
#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <system_error>
#include <vector>

namespace guard {

inline void check(DWORD error, const char* operation) {
    if (error == ERROR_SUCCESS) return;
    char code[16]{};
    snprintf(code, sizeof(code), "0x%08lX", static_cast<unsigned long>(error));
    throw std::runtime_error(std::string(operation) + " failed (" + code + ")");
}

inline void checked(BOOL success, const char* operation) {
    if (!success) check(GetLastError(), operation);
}

inline std::wstring utf16(const std::string& value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                         static_cast<int>(value.size()), nullptr, 0);
    checked(size != 0, "UTF-8 conversion");
    std::wstring result(size, L'\0');
    checked(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                static_cast<int>(value.size()), result.data(), size) != 0, "UTF-8 conversion");
    return result;
}

inline std::filesystem::path home() {
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    checked(length && length < path.size(), "GetModuleFileNameW");
    path.resize(length);
    return std::filesystem::path(path).parent_path();
}

inline Settings load(const std::filesystem::path& path) {
    if (std::filesystem::file_size(path) > 32768) throw std::runtime_error("Configuration is too large");
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open configuration");
    return readSettings(input);
}

struct Handle {
    HANDLE value{};
    explicit Handle(HANDLE handle = nullptr) : value(handle) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

struct LocalMemory {
    void* value{};
    ~LocalMemory() { LocalFree(value); }
    LocalMemory(const LocalMemory&) = delete;
    LocalMemory& operator=(const LocalMemory&) = delete;
    LocalMemory() = default;
};

struct FileLock {
    Handle handle;
    OVERLAPPED range{};

    explicit FileLock(const std::filesystem::path& path)
        : handle(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
        checked(handle.value != INVALID_HANDLE_VALUE, "open lifecycle lock");
        // CloseHandle releases the lock even if the process is killed.
        for (int attempt = 0; attempt < 200; ++attempt) {
            if (LockFileEx(handle.value, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &range)) return;
            const DWORD error = GetLastError();
            if (error != ERROR_LOCK_VIOLATION) check(error, "LockFileEx");
            Sleep(50);
        }
        throw std::runtime_error("Timed out waiting for the lifecycle lock");
    }
};

inline std::filesystem::path state() { return home() / L"state"; }

inline bool armed() {
    return std::filesystem::exists(state() / L"enabled");
}

inline void writeIntent(bool enable) {
    const auto path = state() / L"enabled";
    if (!enable) {
        std::filesystem::remove(path);
        return;
    }
    Handle marker(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checked(marker.value != INVALID_HANDLE_VALUE, "create enabled marker");
    checked(FlushFileBuffers(marker.value), "flush enabled marker");
}

inline SOCKADDR_INET address(ADDRESS_FAMILY family, const wchar_t* text) {
    SOCKADDR_INET result{};
    result.si_family = family;
    void* bytes = family == AF_INET ? static_cast<void*>(&result.Ipv4.sin_addr)
                                     : static_cast<void*>(&result.Ipv6.sin6_addr);
    if (InetPtonW(family, text, bytes) != 1) throw std::runtime_error("Invalid literal IP address");
    return result;
}

struct Profile {
    Settings settings;
    GUID adapter{};
    UINT32 peer{};
    std::vector<UINT8> appId;
};

template <typename T>
struct WfpMemory {
    T* value{};
    ~WfpMemory() {
        void* allocation = value;
        FwpmFreeMemory0(&allocation);
    }
    WfpMemory() = default;
    WfpMemory(const WfpMemory&) = delete;
    WfpMemory& operator=(const WfpMemory&) = delete;
};

inline bool protectedExecutable(const std::filesystem::path& app) {
    PWSTR folder = nullptr;
    if (SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT_PATH, nullptr, &folder) != S_OK) {
        return false;
    }
    const std::filesystem::path programFiles(folder);
    CoTaskMemFree(folder);
    const auto relative = app.lexically_relative(programFiles);
    if (relative.empty() || relative.is_absolute() || *relative.begin() == L"..") return false;
    auto current = programFiles;
    for (const auto& component : relative) {
        current /= component;
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    }
    return true;
}

inline Profile validate(Settings settings) {
    Profile profile{};
    profile.settings = std::move(settings);
    const auto guid = utf16(profile.settings.adapterGuid);
    if (guid.size() != 38 || CLSIDFromString(guid.c_str(), &profile.adapter) != S_OK ||
        IsEqualGUID(profile.adapter, GUID{})) {
        throw std::runtime_error("adapter_guid must be a nonzero GUID in braces");
    }
    const std::filesystem::path app(utf16(profile.settings.executable));
    const auto root = app.root_name().native();
    if (!app.is_absolute() || root.size() != 2 || root[1] != L':' || root[0] < L'A' ||
        (root[0] > L'Z' && (root[0] < L'a' || root[0] > L'z')) ||
        app.lexically_normal() != app || _wcsicmp(app.filename().c_str(), L"openvpn.exe") != 0 ||
        GetDriveTypeW(app.root_path().c_str()) != DRIVE_FIXED ||
        !std::filesystem::is_regular_file(app) || !protectedExecutable(app)) {
        throw std::runtime_error("Set openvpn_exe to the installed OpenVPN binary under Program Files");
    }
    const auto peer = address(AF_INET, utf16(profile.settings.endpoint).c_str());
    profile.peer = ntohl(peer.Ipv4.sin_addr.s_addr);
    if ((profile.peer >> 24) == 0 || (profile.peer >> 24) == 127 || (profile.peer >> 24) >= 224 ||
        (profile.peer >> 16) == 0xA9FE) {
        throw std::runtime_error("endpoint_ipv4 must be a non-loopback unicast IPv4 address");
    }
    WfpMemory<FWP_BYTE_BLOB> appId;
    check(FwpmGetAppIdFromFileName0(app.c_str(), &appId.value), "FwpmGetAppIdFromFileName0");
    profile.appId.assign(appId.value->data, appId.value->data + appId.value->size);
    return profile;
}

struct Link {
    UINT64 luid{};
    NET_IFINDEX index{};
    bool operator==(const Link&) const = default;
};

struct Network {
    Link transport;
    Link tunnel4;
    Link tunnel6;
    NET_IF_COMPARTMENT_ID compartment{};
    bool operator==(const Network&) const = default;
};

inline std::optional<MIB_IF_ROW2> route(const SOCKADDR_INET& target) {
    MIB_IPFORWARD_ROW2 best{};
    SOCKADDR_INET source{};
    if (GetBestRoute2(nullptr, 0, nullptr, &target, 0, &best, &source) != NO_ERROR) return std::nullopt;
    MIB_IF_ROW2 row{};
    row.InterfaceLuid = best.InterfaceLuid;
    if (GetIfEntry2(&row) != NO_ERROR || row.OperStatus != IfOperStatusUp ||
        row.InterfaceIndex != best.InterfaceIndex) return std::nullopt;
    return row;
}

inline bool sameTunnel(const std::optional<MIB_IF_ROW2>& row, const Profile& profile) {
    return row && IsEqualGUID(row->InterfaceGuid, profile.adapter) &&
           !row->InterfaceAndOperStatusFlags.HardwareInterface &&
           utf16(profile.settings.adapterDescription) == row->Description;
}

inline bool supportedTunnelDriver(const GUID& adapter) {
    struct Devices {
        HDEVINFO value = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
        ~Devices() { if (value != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(value); }
    } devices;
    if (devices.value == INVALID_HANDLE_VALUE) return false;
    for (DWORD index = 0;; ++index) {
        SP_DEVINFO_DATA info{};
        info.cbSize = sizeof(info);
        if (!SetupDiEnumDeviceInfo(devices.value, index, &info)) return false;
        const auto key = SetupDiOpenDevRegKey(devices.value, &info, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
        if (key == INVALID_HANDLE_VALUE) continue;
        std::array<wchar_t, 64> instance{};
        DWORD length = sizeof(instance);
        const auto result = RegGetValueW(key, nullptr, L"NetCfgInstanceId", RRF_RT_REG_SZ,
                                         nullptr, instance.data(), &length);
        RegCloseKey(key);
        GUID found{};
        if (result != ERROR_SUCCESS || CLSIDFromString(instance.data(), &found) != S_OK ||
            !IsEqualGUID(adapter, found)) continue;
        std::array<wchar_t, 64> service{};
        if (!SetupDiGetDeviceRegistryPropertyW(devices.value, &info, SPDRP_SERVICE, nullptr,
                                               reinterpret_cast<PBYTE>(service.data()), sizeof(service), nullptr)) {
            return false;
        }
        return _wcsicmp(service.data(), L"wintun") == 0 || _wcsicmp(service.data(), L"tap0901") == 0;
    }
}

inline bool openVpnRunning(const Profile& profile) {
    const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snapshot.value == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.value, &entry)) return false;
    const auto expected = utf16(profile.settings.executable);
    do {
        if (_wcsicmp(entry.szExeFile, L"openvpn.exe") != 0) continue;
        const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID));
        if (!process.value) continue;
        std::wstring path(32768, L'\0');
        DWORD length = static_cast<DWORD>(path.size());
        if (QueryFullProcessImageNameW(process.value, 0, path.data(), &length)) {
            path.resize(length);
            if (_wcsicmp(path.c_str(), expected.c_str()) == 0) return true;
        }
    } while (Process32NextW(snapshot.value, &entry));
    return false;
}

inline Link link(const MIB_IF_ROW2& row) {
    return {row.InterfaceLuid.Value, row.InterfaceIndex};
}

inline Network discover(const Profile& profile) {
    Network result{};
    result.compartment = GetCurrentThreadCompartmentId();
    const auto first4 = route(address(AF_INET, L"1.0.0.1"));
    const auto second4 = route(address(AF_INET, L"208.67.222.222"));
    const auto first6 = route(address(AF_INET6, L"2606:4700:4700::1111"));
    const auto second6 = route(address(AF_INET6, L"3000::1"));
    if (sameTunnel(first4, profile) && sameTunnel(second4, profile) && link(*first4) == link(*second4)) {
        result.tunnel4 = link(*first4);
    }
    if (sameTunnel(first6, profile) && sameTunnel(second6, profile) && link(*first6) == link(*second6)) {
        result.tunnel6 = link(*first6);
    }
    const auto peerRoute = route(address(AF_INET, utf16(profile.settings.endpoint).c_str()));
    if (peerRoute && peerRoute->InterfaceAndOperStatusFlags.HardwareInterface &&
        !IsEqualGUID(peerRoute->InterfaceGuid, profile.adapter) &&
        (peerRoute->Type == IF_TYPE_ETHERNET_CSMACD || peerRoute->Type == IF_TYPE_IEEE80211)) {
        result.transport = link(*peerRoute);
    }
    if (result.transport.luid == 0 ||
        ((result.tunnel4.luid || result.tunnel6.luid) &&
         (!supportedTunnelDriver(profile.adapter) || !openVpnRunning(profile)))) {
        result.tunnel4 = {};
        result.tunnel6 = {};
    }
    return result;
}

} // namespace guard

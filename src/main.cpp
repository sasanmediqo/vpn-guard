#include "firewall.hpp"
#include <atomic>
#include <memory>

namespace guard {

const auto configName = L"vpn-guard.conf";
SERVICE_STATUS_HANDLE statusHandle{};
HANDLE stopEvent{};
HANDLE changeEvent{};
std::atomic<bool> suspended{false};

void log(const std::wstring& message, WORD severity = EVENTLOG_INFORMATION_TYPE) {
    const HANDLE source = RegisterEventSourceW(nullptr, serviceName);
    if (!source) return;
    const wchar_t* text = message.c_str();
    ReportEventW(source, severity, 0, 1000, nullptr, 1, 0, &text, nullptr);
    DeregisterEventSource(source);
}

void reportService(DWORD state, DWORD code = NO_ERROR, DWORD waitHint = 0) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = code;
    status.dwWaitHint = waitHint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) status.dwCheckPoint = 1;
    if (state == SERVICE_RUNNING) {
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
                                    SERVICE_ACCEPT_PARAMCHANGE | SERVICE_ACCEPT_POWEREVENT;
    }
    SetServiceStatus(statusHandle, &status);
}

DWORD WINAPI serviceControl(DWORD control, DWORD event, void*, void*) {
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        SetEvent(stopEvent);
        return NO_ERROR;
    case SERVICE_CONTROL_PARAMCHANGE:
        SetEvent(changeEvent);
        return NO_ERROR;
    case SERVICE_CONTROL_POWEREVENT:
        if (event == PBT_APMSUSPEND) suspended.store(true);
        if (event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND) suspended.store(false);
        SetEvent(changeEvent);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI interfaceChanged(void* context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<HANDLE>(context));
}

void WINAPI routesChanged(void* context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<HANDLE>(context));
}

void WINAPI addressChanged(void* context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
    SetEvent(static_cast<HANDLE>(context));
}

struct Notifications {
    HANDLE interfaces{};
    HANDLE routes{};
    HANDLE addresses{};

    explicit Notifications(HANDLE event) {
        const auto interfaceResult = NotifyIpInterfaceChange(AF_UNSPEC, interfaceChanged, event, FALSE, &interfaces);
        const auto routeResult = NotifyRouteChange2(AF_UNSPEC, routesChanged, event, FALSE, &routes);
        const auto addressResult = NotifyUnicastIpAddressChange(AF_UNSPEC, addressChanged, event, FALSE, &addresses);
        if (interfaceResult != NO_ERROR || routeResult != NO_ERROR || addressResult != NO_ERROR) {
            log(L"Some IP Helper subscriptions failed. Periodic reconciliation remains active.", EVENTLOG_WARNING_TYPE);
        }
    }

    ~Notifications() {
        if (interfaces) CancelMibChangeNotify2(interfaces);
        if (routes) CancelMibChangeNotify2(routes);
        if (addresses) CancelMibChangeNotify2(addresses);
    }
};

std::wstring links(const Network& network) {
    return L"tunnel IPv4 ifIndex=" + std::to_wstring(network.tunnel4.index) +
           L", tunnel IPv6 ifIndex=" + std::to_wstring(network.tunnel6.index) +
           L", peer route ifIndex=" + std::to_wstring(network.transport.index);
}

void monitor() {
    Notifications watch(changeEvent);
    std::unique_ptr<Engine> session;
    std::optional<Settings> lastSettings;
    std::optional<Network> lastNetwork;
    std::wstring lastMessage;
    const auto publish = [&](const std::wstring& message, WORD severity = EVENTLOG_INFORMATION_TYPE) {
        if (message == lastMessage) return;
        log(message, severity);
        lastMessage = message;
    };

    HANDLE events[]{stopEvent, changeEvent};
    DWORD event = WAIT_TIMEOUT;
    do {
        try {
            FileLock lock(state() / L"policy.lock");
            if (!armed()) {
                session.reset();
                lastNetwork.reset();
                publish(L"VPN Guard is disabled.");
            } else {
                Engine permanent;
                if (!baselineHealthy(permanent)) {
                    session.reset();
                    installBaseline(permanent);
                    log(L"Restored missing or modified baseline rules.", EVENTLOG_WARNING_TYPE);
                }
                if (suspended.load()) {
                    session.reset();
                    lastNetwork.reset();
                    publish(L"Suspend detected. Persistent baseline is active.");
                } else {
                    auto profile = validate(load(state() / configName));
                    const Network network = discover(profile);
                    if (!session) session = std::make_unique<Engine>(true);
                    if (lastSettings != profile.settings || lastNetwork != network ||
                        !dynamicHealthy(*session, network, profile.settings.dhcp)) {
                        installDynamic(*session, profile, network);
                        lastSettings = profile.settings;
                        lastNetwork = network;
                    }
                    publish(L"Policy reconciled. " + links(network));
                }
            }
        } catch (const std::exception& error) {
            session.reset();
            lastNetwork.reset();
            publish(L"Policy reconciliation failed. Dynamic permits were closed. " + utf16(error.what()),
                    EVENTLOG_ERROR_TYPE);
        }
        event = WaitForMultipleObjects(static_cast<DWORD>(std::size(events)), events, FALSE, 5000);
        if (event == WAIT_FAILED) check(GetLastError(), "WaitForMultipleObjects");
    } while (event != WAIT_OBJECT_0);
    reportService(SERVICE_STOP_PENDING, NO_ERROR, 5000);
    session.reset();
}

void WINAPI serviceMain(DWORD, wchar_t**) {
    Handle stopped(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    Handle changed(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    stopEvent = stopped.value;
    changeEvent = changed.value;
    statusHandle = RegisterServiceCtrlHandlerExW(serviceName, serviceControl, nullptr);
    if (!statusHandle) return;
    reportService(SERVICE_START_PENDING, NO_ERROR, 5000);
    try {
        checked(stopEvent && changeEvent, "CreateEventW");
        reportService(SERVICE_RUNNING);
        monitor();
        reportService(SERVICE_STOPPED);
    } catch (const std::exception& error) {
        log(utf16(error.what()), EVENTLOG_ERROR_TYPE);
        reportService(SERVICE_STOPPED, ERROR_GEN_FAILURE);
    }
}

bool activeRules(HANDLE engine, UINT32 slot) {
    for (UINT32 item = slot; item < slot + 4; ++item) {
        WfpMemory<FWPM_FILTER0> filter;
        if (!lookup(engine, item, filter) || filter.value->flags != 0 ||
            filter.value->action.type != FWP_ACTION_PERMIT) return false;
    }
    return true;
}

void showStatus(bool requireConnected) {
    Engine engine;
    Transaction snapshot(engine, true);
    const bool enabled = armed();
    const bool healthy = baselineHealthy(engine);
    unsigned present = 0;
    for (const auto& rule : baseline()) {
        WfpMemory<FWPM_FILTER0> filter;
        if (lookup(engine, rule.slot, filter)) ++present;
    }

    std::wcout << L"Kill switch: " << (healthy && enabled ? L"armed" :
                 present || enabled ? L"degraded or incomplete" : L"disabled") << L'\n'
               << L"BFE: reachable\nWFP baseline: " << (healthy ? L"verified in filter store" : L"incomplete or absent")
               << L" (" << present << L"/" << baseline().size() << L")\n";
    bool ready = false;
    if (std::filesystem::exists(state() / configName)) {
        auto profile = validate(load(state() / configName));
        const auto network = discover(profile);
        const bool v4 = healthy && network.tunnel4.luid && activeRules(engine, 100);
        const bool v6 = healthy && network.tunnel6.luid && activeRules(engine, 108);
        const bool transport = healthy && network.transport.luid && activeRules(engine, 120);
        ready = enabled && transport && v4 && dynamicHealthy(engine, network, profile.settings.dhcp);
        std::wcout << L"Client: OpenVPN Community (configured)\n"
                   << L"Tunnel adapter: " << utf16(profile.settings.adapterGuid) << L" ("
                   << utf16(profile.settings.adapterDescription) << L")\n"
                   << L"Endpoint: " << utf16(profile.settings.endpoint) << L':' << profile.settings.port
                   << (profile.settings.udp ? L"/udp\n" : L"/tcp\n")
                   << L"Routes: " << links(network) << L'\n'
                   << L"VPN path: " << (ready ? L"routes and IPv4 rules ready; handshake unverified" :
                                                     L"unverified or unavailable") << L'\n'
                   << L"IPv4: " << (v4 ? L"tunnel permitted" : healthy ? L"no tunnel permit" : L"unverified") << L'\n'
                   << L"IPv6: " << (v6 ? L"tunnel permitted" : healthy ? L"no tunnel permit" : L"unverified") << L'\n';
    }
    std::wcout << L"DNS: " << (healthy ? L"subject to egress policy; leak tests required" : L"unverified") << L'\n'
               << L"Internet: unknown (status sends no network traffic)\n";
    snapshot.commit();
    if (requireConnected && !ready) throw std::runtime_error("No verified IPv4 tunnel path with active WFP permits");
}

void preflight(const std::filesystem::path& path) {
    auto profile = validate(load(path));
    const auto network = discover(profile);
    if (!network.tunnel4.luid || !network.transport.luid) {
        throw std::runtime_error("Connect OpenVPN first and verify its adapter GUID, description and peer route");
    }
    FileLock lock(state() / L"policy.lock");
    if (armed()) throw std::runtime_error("Preflight requires an unarmed installation");
    Engine engine;
    Transaction transaction(engine);
    ensureObjects(engine);
    for (const auto& rule : baseline()) {
        if (matches(engine, rule)) continue;
        erase(engine, rule.slot);
        if (rule.action == FWP_ACTION_BLOCK) add(engine, rule);
        else add(engine, rule, {loopback()});
    }
    addDynamic(engine, profile, network);
    // Intentionally abort. This validates object admission without committing policies.
}

int run(int argc, wchar_t** argv) {
    if (argc < 2) throw std::runtime_error("Missing VPN Guard command");
    const std::wstring command = argv[1];
    if (command == L"service") {
        SERVICE_TABLE_ENTRYW services[]{{const_cast<wchar_t*>(serviceName), serviceMain}, {nullptr, nullptr}};
        checked(StartServiceCtrlDispatcherW(services), "StartServiceCtrlDispatcherW");
    } else if (command == L"validate") {
        const auto path = argc == 3 ? std::filesystem::path(argv[2]) : state() / configName;
        const auto profile = validate(load(path));
        std::wcout << L"Configuration valid. " << links(discover(profile)) << L'\n';
    } else if (command == L"preflight") {
        preflight(state() / configName);
        std::wcout << L"WFP candidate accepted in an uncommitted transaction.\n";
    } else if (command == L"status" || command == L"require-tunnel") {
        showStatus(command == L"require-tunnel");
    } else if (command == L"arm") {
        FileLock lock(state() / L"policy.lock");
        const auto profile = validate(load(state() / configName));
        const auto network = discover(profile);
        if (!network.tunnel4.luid || !network.transport.luid) throw std::runtime_error("IPv4 tunnel or peer route missing");
        if (!std::filesystem::is_regular_file(state() / L"trial")) throw std::runtime_error("Start a watchdog-backed trial via vpn-guard enable");
        Engine permanent;
        installBaseline(permanent);
        writeIntent(true);
    } else if (command == L"disarm" || command == L"purge") {
        FileLock lock(state() / L"policy.lock");
        writeIntent(false);
        removeBaseline(command == L"purge");
    } else {
        throw std::runtime_error("Unknown VPN Guard command");
    }
    return 0;
}
} // namespace guard

int wmain(int argc, wchar_t** argv) {
    WSADATA data{};
    const int startup = WSAStartup(MAKEWORD(2, 2), &data);
    if (startup) {
        std::cerr << "WSAStartup failed: " << startup << '\n';
        return 1;
    }
    int result = 1;
    try {
        result = guard::run(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    WSACleanup();
    return result;
}

#pragma once

#include "platform.hpp"
#include <array>
#include <initializer_list>

namespace guard {

inline GUID provider{0xd112d855, 0x8ca1, 0x46c9, {0xbc, 0xa2, 0x39, 0xfe, 0xb9, 0xf0, 0x70, 0x45}};
inline GUID sublayer{0x2cc2f894, 0xa0f9, 0x4eed, {0x8e, 0x53, 0xda, 0x16, 0x1e, 0x99, 0xfa, 0x48}};
inline constexpr UINT8 blockWeight = 1;
inline constexpr UINT8 allowWeight = 12;

inline GUID ruleKey(UINT32 slot) {
    return {0xb009c000u + slot, 0xc36a, 0x49b8, {0x91, 0x30, 0xe9, 0x33, 0x47, 0xaa, 0x04, 0xbd}};
}

inline constexpr wchar_t serviceName[] = L"VpnGuard";
inline wchar_t displayName[] = L"VPN Guard";

class Engine {
    HANDLE handle_{};

public:
    explicit Engine(bool dynamic = false) {
        FWPM_SESSION0 session{};
        session.txnWaitTimeoutInMSec = 3000;
        if (dynamic) session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &handle_), "FwpmEngineOpen0");
    }
    ~Engine() { if (handle_) FwpmEngineClose0(handle_); }
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    operator HANDLE() const { return handle_; }
};

class Transaction {
    HANDLE engine_;
    bool open_ = true;

public:
    explicit Transaction(HANDLE engine, bool readOnly = false) : engine_(engine) {
        check(FwpmTransactionBegin0(engine, readOnly ? FWPM_TXN_READ_ONLY : 0), "FwpmTransactionBegin0");
    }
    ~Transaction() { if (open_) FwpmTransactionAbort0(engine_); }
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    void commit() {
        check(FwpmTransactionCommit0(engine_), "FwpmTransactionCommit0");
        open_ = false;
    }
};

inline void adminDescriptor(LocalMemory& descriptor) {
    checked(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor.value, nullptr),
            "build WFP object ACL");
}

inline void ensureObjects(HANDLE engine) {
    LocalMemory descriptor;
    adminDescriptor(descriptor);
    FWPM_PROVIDER0 owner{};
    owner.providerKey = provider;
    owner.displayData.name = displayName;
    owner.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    // Leave serviceName unset so persistent policy does not depend on SCM startup.
    const DWORD ownerStatus = FwpmProviderAdd0(engine, &owner, descriptor.value);
    if (ownerStatus != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) check(ownerStatus, "FwpmProviderAdd0");

    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = sublayer;
    sub.displayData.name = displayName;
    sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.providerKey = &provider;
    sub.weight = 0xff00;
    const DWORD subStatus = FwpmSubLayerAdd0(engine, &sub, descriptor.value);
    if (subStatus != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) check(subStatus, "FwpmSubLayerAdd0");

    WfpMemory<FWPM_PROVIDER0> installedProvider;
    WfpMemory<FWPM_SUBLAYER0> installedSublayer;
    check(FwpmProviderGetByKey0(engine, &provider, &installedProvider.value), "lookup VPN Guard provider");
    check(FwpmSubLayerGetByKey0(engine, &sublayer, &installedSublayer.value), "lookup VPN Guard sublayer");
    if (installedProvider.value->flags != FWPM_PROVIDER_FLAG_PERSISTENT ||
        installedProvider.value->serviceName || installedSublayer.value->flags != FWPM_SUBLAYER_FLAG_PERSISTENT ||
        installedSublayer.value->weight != sub.weight || !installedSublayer.value->providerKey ||
        !IsEqualGUID(*installedSublayer.value->providerKey, provider)) {
        throw std::runtime_error("VPN Guard provider or sublayer differs from expected policy");
    }
}

inline FWPM_FILTER_CONDITION0 u32(const GUID& field, UINT32 value, FWP_MATCH_TYPE match = FWP_MATCH_EQUAL) {
    FWPM_FILTER_CONDITION0 condition{field, match, {}};
    condition.conditionValue.type = FWP_UINT32;
    condition.conditionValue.uint32 = value;
    return condition;
}

inline FWPM_FILTER_CONDITION0 u16(const GUID& field, UINT16 value) {
    FWPM_FILTER_CONDITION0 condition{field, FWP_MATCH_EQUAL, {}};
    condition.conditionValue.type = FWP_UINT16;
    condition.conditionValue.uint16 = value;
    return condition;
}

inline FWPM_FILTER_CONDITION0 u8(const GUID& field, UINT8 value) {
    FWPM_FILTER_CONDITION0 condition{field, FWP_MATCH_EQUAL, {}};
    condition.conditionValue.type = FWP_UINT8;
    condition.conditionValue.uint8 = value;
    return condition;
}

inline FWPM_FILTER_CONDITION0 luid(const GUID& field, UINT64& value) {
    FWPM_FILTER_CONDITION0 condition{field, FWP_MATCH_EQUAL, {}};
    condition.conditionValue.type = FWP_UINT64;
    condition.conditionValue.uint64 = &value;
    return condition;
}

inline FWPM_FILTER_CONDITION0 blob(const GUID& field, FWP_BYTE_BLOB& value, FWP_DATA_TYPE type) {
    FWPM_FILTER_CONDITION0 condition{field, FWP_MATCH_EQUAL, {}};
    condition.conditionValue.type = type;
    if (type == FWP_SECURITY_DESCRIPTOR_TYPE) condition.conditionValue.sd = &value;
    else condition.conditionValue.byteBlob = &value;
    return condition;
}

inline FWPM_FILTER_CONDITION0 loopback() {
    return u32(FWPM_CONDITION_FLAGS, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_FLAGS_ALL_SET);
}

struct Rule {
    UINT32 slot;
    const GUID* layer;
    UINT32 flags;
    FWP_ACTION_TYPE action;
    UINT8 weight;
    const wchar_t* name;
};

inline Rule allow(UINT32 slot, const GUID& layer, const wchar_t* name, UINT32 flags = 0) {
    return {slot, &layer, flags, FWP_ACTION_PERMIT, allowWeight, name};
}

inline Rule block(UINT32 slot, const GUID& layer, UINT32 flags) {
    return {slot, &layer, flags | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWP_ACTION_BLOCK,
            blockWeight, L"VPN Guard default block"};
}

inline void add(HANDLE engine, const Rule& rule, std::initializer_list<FWPM_FILTER_CONDITION0> conditions = {}) {
    LocalMemory descriptor;
    adminDescriptor(descriptor);
    auto fields = std::vector<FWPM_FILTER_CONDITION0>(conditions);
    FWPM_FILTER0 filter{};
    filter.filterKey = ruleKey(rule.slot);
    filter.displayData.name = const_cast<wchar_t*>(rule.name);
    filter.flags = rule.flags;
    filter.providerKey = &provider;
    filter.layerKey = *rule.layer;
    filter.subLayerKey = sublayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = rule.weight;
    filter.action.type = rule.action;
    filter.numFilterConditions = static_cast<UINT32>(fields.size());
    filter.filterCondition = fields.data();
    check(FwpmFilterAdd0(engine, &filter, descriptor.value, nullptr), "FwpmFilterAdd0");
}

inline bool lookup(HANDLE engine, UINT32 slot, WfpMemory<FWPM_FILTER0>& filter) {
    const auto key = ruleKey(slot);
    const DWORD status = FwpmFilterGetByKey0(engine, &key, &filter.value);
    if (status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) return false;
    check(status, "FwpmFilterGetByKey0");
    if (!filter.value->providerKey || !IsEqualGUID(*filter.value->providerKey, provider) ||
        !IsEqualGUID(filter.value->subLayerKey, sublayer)) {
        throw std::runtime_error("Filter key is occupied by a foreign provider or sublayer");
    }
    return true;
}

inline void erase(HANDLE engine, UINT32 slot) {
    WfpMemory<FWPM_FILTER0> filter;
    if (lookup(engine, slot, filter)) {
        check(FwpmFilterDeleteByKey0(engine, &filter.value->filterKey), "FwpmFilterDeleteByKey0");
    }
}

struct Layers {
    const GUID& packet;
    const GUID& transport;
    const GUID& connect;
    const GUID& receive;
    const GUID& forward;
};

inline const std::array<Layers, 2> layers{{
    {FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
     FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_IPFORWARD_V4},
    {FWPM_LAYER_OUTBOUND_IPPACKET_V6, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
     FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_IPFORWARD_V6},
}};

inline std::vector<Rule> baseline() {
    std::vector<Rule> rules;
    for (UINT32 family = 0; family < layers.size(); ++family) {
        const auto& ip = layers[family];
        const UINT32 base = 1 + family * 32;
        UINT32 slot = base;
        for (const GUID* layer : {&ip.packet, &ip.transport, &ip.connect, &ip.receive}) {
            rules.push_back(block(slot++, *layer, FWPM_FILTER_FLAG_PERSISTENT));
            rules.push_back(allow(slot++, *layer, L"VPN Guard loopback", FWPM_FILTER_FLAG_PERSISTENT));
        }
        rules.push_back(block(slot++, ip.forward, FWPM_FILTER_FLAG_PERSISTENT));
        rules.push_back(block(slot++, ip.packet, FWPM_FILTER_FLAG_BOOTTIME));
        rules.push_back(allow(slot++, ip.packet, L"VPN Guard boot loopback", FWPM_FILTER_FLAG_BOOTTIME));
        rules.push_back(block(slot, ip.forward, FWPM_FILTER_FLAG_BOOTTIME));
    }
    return rules;
}

inline bool matches(HANDLE engine, const Rule& rule) {
    WfpMemory<FWPM_FILTER0> filter;
    if (!lookup(engine, rule.slot, filter)) return false;
    const auto& actual = *filter.value;
    if (!IsEqualGUID(actual.layerKey, *rule.layer) || actual.action.type != rule.action ||
        actual.flags != rule.flags || actual.weight.type != FWP_UINT8 || actual.weight.uint8 != rule.weight) {
        return false;
    }
    if (rule.action == FWP_ACTION_BLOCK) return actual.numFilterConditions == 0;
    if (actual.numFilterConditions != 1) return false;
    const auto& condition = actual.filterCondition[0];
    return IsEqualGUID(condition.fieldKey, FWPM_CONDITION_FLAGS) &&
           condition.matchType == FWP_MATCH_FLAGS_ALL_SET && condition.conditionValue.type == FWP_UINT32 &&
           condition.conditionValue.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK;
}

inline bool baselineHealthy(HANDLE engine) {
    const auto rules = baseline();
    for (const auto& rule : rules) {
        if (!matches(engine, rule)) return false;
    }
    return true;
}

inline void installBaseline(HANDLE engine) {
    Transaction transaction(engine);
    ensureObjects(engine);
    for (const auto& rule : baseline()) {
        if (matches(engine, rule)) continue;
        erase(engine, rule.slot);
        if (rule.action == FWP_ACTION_BLOCK) add(engine, rule);
        else add(engine, rule, {loopback()});
    }
    transaction.commit();
}

inline void removeBaseline(bool removeObjects) {
    Engine engine;
    Transaction transaction(engine);
    for (const auto& rule : baseline()) erase(engine, rule.slot);
    if (removeObjects) {
        const auto subStatus = FwpmSubLayerDeleteByKey0(engine, &sublayer);
        if (subStatus != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) check(subStatus, "remove VPN Guard sublayer");
        const auto providerStatus = FwpmProviderDeleteByKey0(engine, &provider);
        if (providerStatus != static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) check(providerStatus, "remove VPN Guard provider");
    }
    transaction.commit();
}

inline void tunnelRules(HANDLE engine, unsigned family, Link adapter, const FWPM_FILTER_CONDITION0& compartment) {
    if (!adapter.luid) return;
    const auto& ip = layers[family];
    const UINT32 slot = 100 + family * 8;
    const auto interfaceCondition = luid(FWPM_CONDITION_IP_LOCAL_INTERFACE, adapter.luid);
    const auto index = u32(FWPM_CONDITION_INTERFACE_INDEX, adapter.index);
    add(engine, allow(slot, ip.packet, L"VPN Guard tunnel packet"), {compartment, interfaceCondition, index});
    add(engine, allow(slot + 1, ip.transport, L"VPN Guard tunnel transport"), {compartment, interfaceCondition, index});
    add(engine, allow(slot + 2, ip.connect, L"VPN Guard tunnel connection"),
        {compartment, luid(FWPM_CONDITION_IP_NEXTHOP_INTERFACE, adapter.luid)});
    add(engine, allow(slot + 3, ip.receive, L"VPN Guard tunnel receive"),
        {compartment, luid(FWPM_CONDITION_IP_ARRIVAL_INTERFACE, adapter.luid)});
}

inline void transportRules(HANDLE engine, Profile& profile, Link adapter, const FWPM_FILTER_CONDITION0& compartment) {
    if (!adapter.luid) return;
    const auto& ip = layers[0];
    FWP_BYTE_BLOB app{static_cast<UINT32>(profile.appId.size()), profile.appId.data()};
    const auto application = blob(FWPM_CONDITION_ALE_APP_ID, app, FWP_BYTE_BLOB_TYPE);
    const auto remote = u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, profile.peer);
    const auto port = u16(FWPM_CONDITION_IP_REMOTE_PORT, static_cast<UINT16>(profile.settings.port));
    const auto protocol = u8(FWPM_CONDITION_IP_PROTOCOL, profile.settings.udp ? IPPROTO_UDP : IPPROTO_TCP);
    const auto interfaceCondition = luid(FWPM_CONDITION_IP_LOCAL_INTERFACE, adapter.luid);
    const auto index = u32(FWPM_CONDITION_INTERFACE_INDEX, adapter.index);

    add(engine, allow(120, ip.packet, L"VPN Guard OpenVPN peer packet"), {compartment, interfaceCondition, index, remote});
    add(engine, allow(121, ip.transport, L"VPN Guard OpenVPN peer transport"),
        {compartment, interfaceCondition, index, remote, port, protocol});
    add(engine, allow(122, ip.connect, L"VPN Guard OpenVPN app connection"),
        {compartment, luid(FWPM_CONDITION_IP_NEXTHOP_INTERFACE, adapter.luid), remote, port, protocol, application});
    add(engine, allow(123, ip.receive, L"VPN Guard OpenVPN app receive"),
        {compartment, luid(FWPM_CONDITION_IP_ARRIVAL_INTERFACE, adapter.luid), remote, port, protocol, application});
}

inline void dhcpRules(HANDLE engine, const FWPM_FILTER_CONDITION0& compartment) {
    DWORD sidSize = 0;
    DWORD domainSize = 0;
    SID_NAME_USE kind{};
    LookupAccountNameW(nullptr, L"NT SERVICE\\Dhcp", nullptr, &sidSize, nullptr, &domainSize, &kind);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) check(GetLastError(), "look up DHCP service SID");
    std::vector<BYTE> sid(sidSize);
    std::vector<wchar_t> domain(domainSize);
    checked(LookupAccountNameW(nullptr, L"NT SERVICE\\Dhcp", sid.data(), &sidSize, domain.data(), &domainSize, &kind),
            "look up DHCP service SID");
    LocalMemory sidText;
    PWSTR stringSid = nullptr;
    checked(ConvertSidToStringSidW(sid.data(), &stringSid), "format DHCP service SID");
    sidText.value = stringSid;

    LocalMemory descriptor;
    ULONG descriptorSize{};
    const auto sddl = std::wstring(L"D:(A;;CC;;;") + static_cast<const wchar_t*>(sidText.value) + L")";
    checked(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                                 &descriptor.value, &descriptorSize),
            "build DHCP service identity condition");
    FWP_BYTE_BLOB security{descriptorSize, static_cast<UINT8*>(descriptor.value)};

    const auto& ip = layers[0];
    const auto service = blob(FWPM_CONDITION_ALE_USER_ID, security, FWP_SECURITY_DESCRIPTOR_TYPE);
    const auto broadcast = u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, 0xffffffffu);
    const auto localPort = u16(FWPM_CONDITION_IP_LOCAL_PORT, 68);
    const auto remotePort = u16(FWPM_CONDITION_IP_REMOTE_PORT, 67);
    const auto udp = u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP);
    add(engine, allow(130, ip.packet, L"VPN Guard IPv4 DHCP broadcast"), {compartment, broadcast});
    add(engine, allow(131, ip.transport, L"VPN Guard IPv4 DHCP transport"),
        {compartment, broadcast, localPort, remotePort, udp});
    add(engine, allow(132, ip.connect, L"VPN Guard DHCP service request"),
        {compartment, broadcast, localPort, remotePort, udp, service});
    add(engine, allow(133, ip.receive, L"VPN Guard DHCP service response"),
        {compartment, localPort, remotePort, udp, service});
}

inline constexpr std::array<UINT32, 16> dynamicSlots{
    100, 101, 102, 103, 108, 109, 110, 111, 120, 121, 122, 123, 130, 131, 132, 133
};

inline void addDynamic(HANDLE engine, Profile& profile, const Network& network) {
    const auto compartment = u32(FWPM_CONDITION_COMPARTMENT_ID, network.compartment);
    tunnelRules(engine, 0, network.tunnel4, compartment);
    tunnelRules(engine, 1, network.tunnel6, compartment);
    transportRules(engine, profile, network.transport, compartment);
    if (profile.settings.dhcp) dhcpRules(engine, compartment);
}

inline void installDynamic(HANDLE engine, Profile& profile, const Network& network) {
    Transaction transaction(engine);
    for (const auto slot : dynamicSlots) erase(engine, slot);
    addDynamic(engine, profile, network);
    transaction.commit();
}

inline bool dynamicHealthy(HANDLE engine, const Network& network, bool dhcp) {
    for (const auto slot : dynamicSlots) {
        const bool expected = slot < 108 ? network.tunnel4.luid != 0 :
                              slot < 120 ? network.tunnel6.luid != 0 :
                              slot < 130 ? network.transport.luid != 0 : dhcp;
        WfpMemory<FWPM_FILTER0> value;
        if (lookup(engine, slot, value) != expected) return false;
        if (expected && (value.value->flags != 0 || value.value->action.type != FWP_ACTION_PERMIT)) return false;
    }
    return true;
}

} // namespace guard

#pragma once

#include <charconv>
#include <istream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>

namespace guard {

struct Settings {
    std::string executable;
    std::string adapterGuid;
    std::string adapterDescription;
    std::string endpoint;
    unsigned port;
    bool udp;
    bool dhcp;

    bool operator==(const Settings&) const = default;
};

inline std::string trim(std::string_view input) {
    constexpr std::string_view spaces = " \r\t";
    const auto first = input.find_first_not_of(spaces);
    if (first == std::string_view::npos) return {};
    return std::string(input.substr(first, input.find_last_not_of(spaces) - first + 1));
}

inline Settings readSettings(std::istream& input) {
    std::map<std::string, std::string> entries;
    std::string line;
    unsigned lines = 0;
    while (std::getline(input, line)) {
        if (++lines > 128 || line.size() > 4096 || line.find('\0') != std::string::npos) {
            throw std::runtime_error("Configuration exceeds supported limits");
        }
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        const auto separator = line.find('=');
        if (separator == std::string::npos) throw std::runtime_error("Expected key=value");
        if (!entries.emplace(trim(line.substr(0, separator)), trim(line.substr(separator + 1))).second) {
            throw std::runtime_error("Duplicate configuration key");
        }
    }
    if (input.bad()) throw std::runtime_error("Cannot read configuration");
    const auto take = [&](const char* key) {
        auto item = entries.extract(key);
        if (item.empty() || item.mapped().empty()) throw std::runtime_error(std::string("Missing ") + key);
        return std::move(item.mapped());
    };

    Settings settings{};
    settings.executable = take("openvpn_exe");
    settings.adapterGuid = take("adapter_guid");
    settings.adapterDescription = take("adapter_description");
    settings.endpoint = take("endpoint_ipv4");
    const auto port = take("endpoint_port");
    const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), settings.port);
    if (error != std::errc{} || end != port.data() + port.size() || settings.port == 0 || settings.port > 65535) {
        throw std::runtime_error("Invalid endpoint_port");
    }
    const auto protocol = take("endpoint_protocol");
    if (protocol != "udp" && protocol != "tcp") throw std::runtime_error("Expected udp or tcp");
    settings.udp = protocol == "udp";
    const auto dhcp = take("dhcp_broadcast");
    if (dhcp != "yes" && dhcp != "no") throw std::runtime_error("Expected yes or no for dhcp_broadcast");
    settings.dhcp = dhcp == "yes";
    if (!entries.empty()) throw std::runtime_error("Unknown configuration key: " + entries.begin()->first);
    return settings;
}

} // namespace guard

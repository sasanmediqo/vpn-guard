#include "../src/config.hpp"

#include <cassert>
#include <sstream>

namespace {
const std::string sample =
    "# example\r\n"
    "openvpn_exe=C:\\Program Files\\OpenVPN\\bin\\openvpn.exe\r\n"
    "adapter_guid={c80c3197-fd65-48df-a376-d66dff773065}\r\n"
    "adapter_description=TAP-Windows Adapter V9\r\n"
    "endpoint_ipv4=192.0.2.10\r\n"
    "endpoint_port = 1194\r\n"
    "endpoint_protocol=udp\r\n"
    "dhcp_broadcast=yes\r\n";

guard::Settings parse(const std::string& data) {
    std::istringstream input(data);
    return guard::readSettings(input);
}

std::string change(std::string text, std::string_view from, std::string_view to) {
    const auto offset = text.find(from);
    assert(offset != std::string::npos);
    text.replace(offset, from.size(), to);
    return text;
}

void rejects(const std::string& data) {
    try {
        (void)parse(data);
    } catch (const std::runtime_error&) {
        return;
    }
    assert(false && "invalid configuration parsed successfully");
}
} // namespace

int main() {
    const auto conf = parse(sample);
    assert(conf.port == 1194 && conf.udp && conf.dhcp);
    assert(conf.adapterDescription == "TAP-Windows Adapter V9");
    assert(conf.endpoint == "192.0.2.10");
    assert(parse(change(sample, "1194", "1")).port == 1);
    assert(parse(change(sample, "1194", "65535")).port == 65535);
    assert(!parse(change(sample, "udp", "tcp")).udp);
    assert(!parse(change(sample, "dhcp_broadcast=yes", "dhcp_broadcast=no")).dhcp);
    rejects(change(sample, "1194", "0"));
    rejects(change(sample, "1194", "65536"));
    rejects(change(sample, "1194", "1junk"));
    rejects(change(sample, "1194", "-1"));
    rejects(change(sample, "1194", "999999999999999999999"));
    rejects(change(sample, "udp", "icmp"));
    rejects(change(sample, "endpoint_protocol=udp\r\n", ""));
    rejects(change(sample, "adapter_description=TAP-Windows Adapter V9", "adapter_description=   "));
    rejects(sample + "endpoint_port=42\n");
    rejects(sample + "unknown=42\n");
    rejects(sample + "invalid line\n");
    rejects(sample + std::string("abc\0def", 7));
    rejects(sample + std::string(4097, 'x'));
    rejects(sample + std::string(129, '\n'));
}

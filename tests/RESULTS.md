# Verification results

| Check | Result |
|---|---|
| Portable C++20 configuration parser, strict compiler warnings, AddressSanitizer and UndefinedBehaviorSanitizer | Passed on macOS |
| Windows-native build and installer | Not executed. The host runs macOS and both attempts to download a temporary cross-compiler failed or timed out. |
| WFP preflight and live filtering, IPv4/IPv6/DNS packet captures, existing-flow and reconnection tests | Not executed |
| SCM, startup/shutdown, watchdog expiry and offline rollback | Not executed |

Reproduce the portable test from this directory:

    clang++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined tests/config_test.cpp -o /tmp/vpn-guard-config-test
    /tmp/vpn-guard-config-test

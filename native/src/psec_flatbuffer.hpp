#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace psec {

enum class FilterAction : int8_t {
  kDeny = 0,
  kAllow = 1,
};

struct SpecInput {
  std::optional<uint16_t> version_minor;
  std::vector<std::string> capabilities;
  bool disallow_win32k_system_calls = false;
  uint64_t ui_restrictions = 0;
  std::vector<std::string> fs_read_write;
  std::vector<std::string> fs_read_only;
  std::vector<std::string> fs_deny;
  std::vector<std::string> fs_enumerate;

  // NetworkPolicy fields
  bool include_network_policy = true;
  std::optional<FilterAction> egress_default;
  std::optional<std::string> allowed_appcontainer_peer;
  std::optional<FilterAction> ingress_default;
  std::optional<FilterAction> ingress_host_loopback;
};

std::vector<uint8_t> BuildPsecFlatBuffer(const SpecInput& input);

}  // namespace psec

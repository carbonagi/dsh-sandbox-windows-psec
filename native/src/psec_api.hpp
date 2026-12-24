#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace psec {

inline constexpr uint64_t kPseSupportFsDeny = 0x0000000000000001ULL;
inline constexpr uint64_t kPseSupportNetworkProxy = 0x0000000000000002ULL;
inline constexpr uint64_t kPseSupportFsEnumerate = 0x0000000000000004ULL;
inline constexpr uint64_t kPseSupportNetworkIngress = 0x0000000000000008ULL;

struct HostCapabilities {
  bool v1_supported = false;
  uint32_t major_version = 1;
  uint32_t minor_version = 0;
  uint64_t support_flags = 0;
  bool fs_deny = false;
  bool fs_enumerate = false;
  bool network_ingress = false;
};

class SecurityEnvironmentHandle {
 public:
  SecurityEnvironmentHandle() = default;
  explicit SecurityEnvironmentHandle(HANDLE handle) noexcept : handle_(handle) {}

  ~SecurityEnvironmentHandle() noexcept;

  SecurityEnvironmentHandle(const SecurityEnvironmentHandle&) = delete;
  SecurityEnvironmentHandle& operator=(const SecurityEnvironmentHandle&) = delete;

  SecurityEnvironmentHandle(SecurityEnvironmentHandle&& other) noexcept;
  SecurityEnvironmentHandle& operator=(SecurityEnvironmentHandle&& other) noexcept;

  [[nodiscard]] HANDLE get() const noexcept { return handle_; }
  [[nodiscard]] bool valid() const noexcept {
    return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
  }

  void reset() noexcept;

 private:
  HANDLE handle_ = nullptr;
};

HostCapabilities ProbeHostCapabilities();
SecurityEnvironmentHandle CreateSecurityEnvironment(std::span<const uint8_t> spec_bytes, uint32_t flags = 0);

}  // namespace psec

#include "psec_api.hpp"

#include <format>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>

namespace psec {
namespace {

using PfnCreateProcessSecurityEnvironment = HRESULT(WINAPI*)(
    const void* specification,
    DWORD specification_size_bytes,
    uint32_t creation_flags,
    HANDLE* security_environment);

using PfnCloseProcessSecurityEnvironment = void(WINAPI*)(HANDLE security_environment);

using PfnQueryProcessSecurityEnvironmentSupport = HRESULT(WINAPI*)(uint64_t* support_flags);

using PfnIsProcessSecurityEnvironmentVersionSupported = HRESULT(WINAPI*)(
    DWORD major,
    BOOLEAN* available,
    DWORD* minor);

struct PsecDispatch {
  PfnCreateProcessSecurityEnvironment create_env = nullptr;
  PfnCloseProcessSecurityEnvironment close_env = nullptr;
  PfnQueryProcessSecurityEnvironmentSupport query_support = nullptr;
  PfnIsProcessSecurityEnvironmentVersionSupported is_version_supported = nullptr;
};

std::string FormatHResultError(const char* api_name, HRESULT hr) {
  const auto code = static_cast<uint32_t>(hr);
  return std::format("{} failed with HRESULT 0x{:08X}", api_name, code);
}

std::string FormatWin32Error(const char* api_name, DWORD err) {
  return std::format("{} failed with Win32 error {} (0x{:08X})", api_name, err, err);
}

template <typename Fn>
Fn ResolveExport(HMODULE module, const char* name) {
  const FARPROC proc = GetProcAddress(module, name);
  if (proc == nullptr) {
    throw std::runtime_error(std::format(
        "Required processmodel.dll export '{}' not found (Win32 {})",
        name,
        GetLastError()));
  }
  return reinterpret_cast<Fn>(proc);
}

const PsecDispatch& LoadPsecApi() {
  static std::once_flag init_once;
  static PsecDispatch dispatch;
  static std::string init_error;

  std::call_once(init_once, []() {
    const HMODULE module = LoadLibraryExW(L"processmodel.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) {
      init_error = FormatWin32Error("LoadLibraryExW(processmodel.dll)", GetLastError());
      return;
    }

    try {
      dispatch.create_env = ResolveExport<PfnCreateProcessSecurityEnvironment>(
          module, "CreateProcessSecurityEnvironment");
      dispatch.close_env = ResolveExport<PfnCloseProcessSecurityEnvironment>(
          module, "CloseProcessSecurityEnvironment");
      dispatch.query_support = ResolveExport<PfnQueryProcessSecurityEnvironmentSupport>(
          module, "QueryProcessSecurityEnvironmentSupport");
      dispatch.is_version_supported = ResolveExport<PfnIsProcessSecurityEnvironmentVersionSupported>(
          module, "IsProcessSecurityEnvironmentVersionSupported");
    } catch (const std::exception& ex) {
      init_error = ex.what();
    }
  });

  if (!init_error.empty()) {
    throw std::runtime_error(init_error);
  }
  return dispatch;
}

}  // namespace

SecurityEnvironmentHandle::~SecurityEnvironmentHandle() noexcept {
  reset();
}

SecurityEnvironmentHandle::SecurityEnvironmentHandle(SecurityEnvironmentHandle&& other) noexcept
    : handle_(other.handle_) {
  other.handle_ = nullptr;
}

SecurityEnvironmentHandle& SecurityEnvironmentHandle::operator=(
    SecurityEnvironmentHandle&& other) noexcept {
  if (this != &other) {
    reset();
    handle_ = other.handle_;
    other.handle_ = nullptr;
  }
  return *this;
}

void SecurityEnvironmentHandle::reset() noexcept {
  if (handle_ == nullptr || handle_ == INVALID_HANDLE_VALUE) {
    handle_ = nullptr;
    return;
  }
  const HANDLE to_close = handle_;
  handle_ = nullptr;
  try {
    const auto& api = LoadPsecApi();
    if (api.close_env != nullptr) {
      api.close_env(to_close);
    }
  } catch (...) {
    // Destructor/reset must remain noexcept.
  }
}

HostCapabilities ProbeHostCapabilities() {
  const auto& api = LoadPsecApi();

  BOOLEAN available = 0;
  DWORD minor = 0;
  const HRESULT ver_hr = api.is_version_supported(1, &available, &minor);
  if (FAILED(ver_hr)) {
    throw std::runtime_error(FormatHResultError("IsProcessSecurityEnvironmentVersionSupported", ver_hr));
  }

  uint64_t support_flags = 0;
  const HRESULT sup_hr = api.query_support(&support_flags);
  if (FAILED(sup_hr)) {
    throw std::runtime_error(FormatHResultError("QueryProcessSecurityEnvironmentSupport", sup_hr));
  }

  HostCapabilities caps{};
  caps.v1_supported = (available != 0);
  caps.major_version = 1;
  caps.minor_version = minor;
  caps.support_flags = support_flags;
  caps.fs_deny = (support_flags & kPseSupportFsDeny) != 0;
  caps.fs_enumerate = (support_flags & kPseSupportFsEnumerate) != 0;
  caps.network_ingress = (support_flags & kPseSupportNetworkIngress) != 0;
  return caps;
}

SecurityEnvironmentHandle CreateSecurityEnvironment(
    std::span<const uint8_t> spec_bytes,
    uint32_t flags) {
  const auto& api = LoadPsecApi();

  if (spec_bytes.empty()) {
    throw std::runtime_error("CreateProcessSecurityEnvironment received an empty specification");
  }
  if (spec_bytes.size() > std::numeric_limits<DWORD>::max()) {
    throw std::runtime_error("CreateProcessSecurityEnvironment specification exceeds DWORD size");
  }

  HANDLE raw_handle = nullptr;
  const HRESULT hr = api.create_env(
      spec_bytes.data(),
      static_cast<DWORD>(spec_bytes.size()),
      flags,
      &raw_handle);

  SecurityEnvironmentHandle env(raw_handle);
  if (FAILED(hr)) {
    throw std::runtime_error(FormatHResultError("CreateProcessSecurityEnvironment", hr));
  }
  if (!env.valid()) {
    throw std::runtime_error(
        "CreateProcessSecurityEnvironment returned S_OK with a null security environment handle");
  }
  return env;
}

}  // namespace psec

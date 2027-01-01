#include "process_launch.hpp"

#include <userenv.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <format>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace psec {
namespace {

// ProcThreadAttributeSecurityEnvironment (enum value 35) | PROC_THREAD_ATTRIBUTE_INPUT
constexpr DWORD_PTR kProcThreadAttributeSecurityEnvironment = 35U | 0x00020000U;

// MSVC CRT fd flag bits for STARTUPINFOW.lpReserved2
constexpr uint8_t kCrtFopen = 0x01;
constexpr uint8_t kCrtFpipe = 0x08;
constexpr uint8_t kCrtFdev = 0x40;

std::string FormatWin32(const char* api_name, DWORD code, std::string_view detail = {}) {
  if (detail.empty()) {
    return std::format("{} failed (Win32 {} / 0x{:08X})", api_name, code, code);
  }
  return std::format("{} failed (Win32 {} / 0x{:08X}): {}", api_name, code, code, detail);
}

std::wstring Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int required = MultiByteToWideChar(
      CP_UTF8,
      MB_ERR_INVALID_CHARS,
      utf8.data(),
      static_cast<int>(utf8.size()),
      nullptr,
      0);
  if (required <= 0) {
    throw std::runtime_error(FormatWin32("MultiByteToWideChar(size)", GetLastError()));
  }
  std::wstring wide(static_cast<size_t>(required), L'\0');
  const int written = MultiByteToWideChar(
      CP_UTF8,
      MB_ERR_INVALID_CHARS,
      utf8.data(),
      static_cast<int>(utf8.size()),
      wide.data(),
      required);
  if (written <= 0) {
    throw std::runtime_error(FormatWin32("MultiByteToWideChar", GetLastError()));
  }
  return wide;
}

std::string WideToUtf8(std::wstring_view wide) {
  if (wide.empty()) {
    return {};
  }
  const int required = WideCharToMultiByte(
      CP_UTF8,
      WC_ERR_INVALID_CHARS,
      wide.data(),
      static_cast<int>(wide.size()),
      nullptr,
      0,
      nullptr,
      nullptr);
  if (required <= 0) {
    throw std::runtime_error(FormatWin32("WideCharToMultiByte(size)", GetLastError()));
  }
  std::string utf8(static_cast<size_t>(required), '\0');
  const int written = WideCharToMultiByte(
      CP_UTF8,
      WC_ERR_INVALID_CHARS,
      wide.data(),
      static_cast<int>(wide.size()),
      utf8.data(),
      required,
      nullptr,
      nullptr);
  if (written <= 0) {
    throw std::runtime_error(FormatWin32("WideCharToMultiByte", GetLastError()));
  }
  return utf8;
}

std::wstring QuoteWindowsArg(std::wstring_view arg) {
  const bool needs_quotes =
      arg.empty() ||
      arg.find_first_of(L" \t\n\v\"") != std::wstring_view::npos;
  if (!needs_quotes) {
    return std::wstring(arg);
  }

  std::wstring out;
  out.reserve(arg.size() + 4);
  out.push_back(L'"');

  size_t backslashes = 0;
  for (const wchar_t ch : arg) {
    if (ch == L'\\') {
      ++backslashes;
    } else if (ch == L'"') {
      out.append(backslashes * 2 + 1, L'\\');
      out.push_back(L'"');
      backslashes = 0;
    } else {
      if (backslashes > 0) {
        out.append(backslashes, L'\\');
        backslashes = 0;
      }
      out.push_back(ch);
    }
  }
  if (backslashes > 0) {
    out.append(backslashes * 2, L'\\');
  }
  out.push_back(L'"');
  return out;
}

std::wstring BuildCommandLine(
    const std::string& command,
    const std::vector<std::string>& args) {
  std::wstring cmd = QuoteWindowsArg(Utf8ToWide(command));
  for (const auto& arg : args) {
    cmd.push_back(L' ');
    cmd.append(QuoteWindowsArg(Utf8ToWide(arg)));
  }
  return cmd;
}

bool EqualsIgnoreCase(std::wstring_view a, std::wstring_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  return CompareStringOrdinal(
             a.data(),
             static_cast<int>(a.size()),
             b.data(),
             static_cast<int>(b.size()),
             TRUE) == CSTR_EQUAL;
}

std::optional<std::wstring> ReadWindowsDirectory() {
  const UINT needed = GetWindowsDirectoryW(nullptr, 0);
  if (needed == 0) {
    return std::nullopt;
  }
  std::wstring value(needed, L'\0');
  const UINT copied = GetWindowsDirectoryW(value.data(), needed);
  if (copied == 0 || copied >= needed) {
    return std::nullopt;
  }
  value.resize(copied);
  return value;
}

std::vector<std::pair<std::wstring, std::wstring>> ParseEnvironmentBlock(const wchar_t* raw_block) {
  std::vector<std::pair<std::wstring, std::wstring>> entries;
  if (raw_block == nullptr) {
    return entries;
  }
  const wchar_t* cursor = raw_block;
  while (*cursor != L'\0') {
    const std::wstring_view entry(cursor);
    cursor += entry.size() + 1;

    // Skip empty entries; preserve drive-letter cwd entries like "=C:=C:\..." by searching from index 1.
    const size_t eq_pos = entry.find(L'=', 1);
    if (eq_pos == std::wstring_view::npos) {
      continue;
    }
    entries.emplace_back(
        std::wstring(entry.substr(0, eq_pos)),
        std::wstring(entry.substr(eq_pos + 1)));
  }
  return entries;
}

std::vector<std::pair<std::wstring, std::wstring>> ReadDefaultUserEnvironment() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return {};
  }
  struct TokenGuard {
    HANDLE h = nullptr;
    ~TokenGuard() noexcept {
      if (h != nullptr) {
        CloseHandle(h);
      }
    }
  } token_guard{token};

  LPVOID raw_block = nullptr;
  if (!CreateEnvironmentBlock(&raw_block, token, FALSE) || raw_block == nullptr) {
    return {};
  }
  struct DefaultEnvGuard {
    LPVOID ptr = nullptr;
    ~DefaultEnvGuard() noexcept {
      if (ptr != nullptr) {
        DestroyEnvironmentBlock(ptr);
      }
    }
  } env_guard{raw_block};

  return ParseEnvironmentBlock(static_cast<const wchar_t*>(raw_block));
}

std::optional<std::wstring> FindEnvValue(
    const std::vector<std::pair<std::wstring, std::wstring>>& entries,
    std::wstring_view name) {
  for (const auto& [k, v] : entries) {
    if (EqualsIgnoreCase(k, name) && !v.empty()) {
      return v;
    }
  }
  return std::nullopt;
}

std::vector<wchar_t> EncodeEnvironmentBlock(
    std::vector<std::pair<std::wstring, std::wstring>> entries) {
  std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
    return CompareStringOrdinal(
               a.first.data(),
               static_cast<int>(a.first.size()),
               b.first.data(),
               static_cast<int>(b.first.size()),
               TRUE) == CSTR_LESS_THAN;
  });

  std::vector<wchar_t> block;
  for (const auto& [k, v] : entries) {
    block.insert(block.end(), k.begin(), k.end());
    block.push_back(L'=');
    block.insert(block.end(), v.begin(), v.end());
    block.push_back(L'\0');
  }
  block.push_back(L'\0');
  if (block.size() == 1) {
    block.push_back(L'\0');
  }
  return block;
}

struct PreparedEnvironment {
  std::vector<std::pair<std::wstring, std::wstring>> entries;
  bool synthesized_localappdata = false;
  bool synthesized_systemroot = false;
};

PreparedEnvironment PrepareEnvironmentEntries(
    const std::unordered_map<std::string, std::string>& overrides) {
  struct EnvBlockGuard {
    LPWCH ptr = nullptr;
    ~EnvBlockGuard() noexcept {
      if (ptr != nullptr) {
        FreeEnvironmentStringsW(ptr);
      }
    }
  };

  EnvBlockGuard raw{GetEnvironmentStringsW()};
  if (raw.ptr == nullptr) {
    throw std::runtime_error(FormatWin32("GetEnvironmentStringsW", GetLastError()));
  }

  PreparedEnvironment result{};
  result.entries = ParseEnvironmentBlock(raw.ptr);

  auto upsert = [&entries = result.entries](std::wstring key, std::wstring value) {
    for (auto& existing : entries) {
      if (EqualsIgnoreCase(existing.first, key)) {
        existing.first = std::move(key);
        existing.second = std::move(value);
        return;
      }
    }
    entries.emplace_back(std::move(key), std::move(value));
  };

  for (const auto& [k, v] : overrides) {
    upsert(Utf8ToWide(k), Utf8ToWide(v));
  }

  // Windows CreateProcessW with PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT requires both
  // SYSTEMROOT and LOCALAPPDATA to be present in the child environment block (otherwise
  // CreateProcessW fails with ERROR_ENVVAR_NOT_FOUND / 203 before the child starts).
  // Callers such as PTC intentionally strip LOCALAPPDATA (and other profile vars) before
  // spawning the sandbox runner.
  std::optional<std::vector<std::pair<std::wstring, std::wstring>>> default_env;
  auto ensure_default_env = [&default_env]() -> const std::vector<std::pair<std::wstring, std::wstring>>& {
    if (!default_env.has_value()) {
      default_env = ReadDefaultUserEnvironment();
    }
    return *default_env;
  };

  const auto sysroot_it = std::find_if(
      result.entries.begin(),
      result.entries.end(),
      [](const auto& kv) { return EqualsIgnoreCase(kv.first, L"SYSTEMROOT"); });
  if (sysroot_it == result.entries.end() || sysroot_it->second.empty()) {
    const bool was_absent = (sysroot_it == result.entries.end());
    std::optional<std::wstring> fallback = ReadWindowsDirectory();
    if (!fallback.has_value() || fallback->empty()) {
      fallback = FindEnvValue(ensure_default_env(), L"SYSTEMROOT");
    }
    if (fallback.has_value() && !fallback->empty()) {
      upsert(L"SYSTEMROOT", std::move(*fallback));
      result.synthesized_systemroot = was_absent;
    } else {
      throw std::runtime_error("PSEC requires non-empty environment variable 'SYSTEMROOT'");
    }
  }

  const auto localappdata_it = std::find_if(
      result.entries.begin(),
      result.entries.end(),
      [](const auto& kv) { return EqualsIgnoreCase(kv.first, L"LOCALAPPDATA"); });
  if (localappdata_it == result.entries.end() || localappdata_it->second.empty()) {
    const bool was_absent = (localappdata_it == result.entries.end());
    // Windows PSEC uses LOCALAPPDATA to derive the container's AppContainer storage and
    // TEMP/TMP paths (%LOCALAPPDATA%\Packages\sandbox.{guid}\AC\Temp). Supplying an empty
    // value produces broken drive-relative TEMP/TMP paths, so resolve the default user's
    // LOCALAPPDATA via CreateEnvironmentBlock when callers (such as PTC) strip it.
    std::optional<std::wstring> fallback = FindEnvValue(ensure_default_env(), L"LOCALAPPDATA");
    if (fallback.has_value() && !fallback->empty()) {
      upsert(L"LOCALAPPDATA", std::move(*fallback));
      result.synthesized_localappdata = was_absent;
    } else if (was_absent) {
      // Last-resort fallback if CreateEnvironmentBlock has no LOCALAPPDATA (e.g. minimal service token).
      upsert(L"LOCALAPPDATA", L"");
      result.synthesized_localappdata = true;
    }
  }

  return result;
}

bool IsValidHandle(HANDLE h) noexcept {
  return h != nullptr && h != INVALID_HANDLE_VALUE;
}

HANDLE ResolveControlPipeHandle(int control_fd) {
  if (control_fd < 0) {
    throw std::runtime_error(std::format("Invalid control file descriptor: {}", control_fd));
  }

  using PfnUvGetOsfhandle = intptr_t (*)(int fd);
  const HMODULE host_module = GetModuleHandleW(nullptr);
  if (host_module == nullptr) {
    throw std::runtime_error(FormatWin32("GetModuleHandleW(nullptr)", GetLastError()));
  }

  auto* fn = reinterpret_cast<PfnUvGetOsfhandle>(
      GetProcAddress(host_module, "uv_get_osfhandle"));
  if (fn == nullptr) {
    throw std::runtime_error(
        "Failed to resolve uv_get_osfhandle from host Node.js executable");
  }

  const intptr_t raw = fn(control_fd);
  if (raw == -1 || raw == -2 || raw == 0) {
    throw std::runtime_error(std::format(
        "uv_get_osfhandle returned invalid handle for control fd {}",
        control_fd));
  }

  const HANDLE handle = reinterpret_cast<HANDLE>(raw);
  const DWORD file_type = GetFileType(handle);
  if (file_type != FILE_TYPE_PIPE) {
    throw std::runtime_error(std::format(
        "subprocess control descriptor fd {} is not a Windows pipe (GetFileType={})",
        control_fd,
        file_type));
  }
  return handle;
}

std::vector<uint8_t> BuildCrtReserved2(
    HANDLE h_stdin,
    HANDLE h_stdout,
    HANDLE h_stderr,
    int control_fd,
    HANDLE h_control) {
  const uint32_t count = static_cast<uint32_t>(control_fd + 1);
  const size_t handle_offset = sizeof(uint32_t) + count;
  const size_t total_size = handle_offset + static_cast<size_t>(count) * sizeof(uint64_t);
  if (total_size > std::numeric_limits<WORD>::max()) {
    throw std::runtime_error("CRT lpReserved2 table exceeds WORD cbReserved2 limit");
  }

  std::vector<uint8_t> bytes(total_size, 0);
  std::memcpy(bytes.data(), &count, sizeof(count));

  constexpr uint64_t kInvalidHandle = 0xFFFFFFFFFFFFFFFFULL;
  for (uint32_t i = 0; i < count; ++i) {
    std::memcpy(
        bytes.data() + handle_offset + static_cast<size_t>(i) * sizeof(uint64_t),
        &kInvalidHandle,
        sizeof(kInvalidHandle));
  }

  const std::pair<int, HANDLE> entries[] = {
      {0, h_stdin},
      {1, h_stdout},
      {2, h_stderr},
      {control_fd, h_control},
  };

  for (const auto& [fd, handle] : entries) {
    if (!IsValidHandle(handle)) {
      continue;
    }
    const DWORD kind = GetFileType(handle);
    if (fd == control_fd && kind != FILE_TYPE_PIPE) {
      throw std::runtime_error("subprocess control descriptor is not a Windows pipe");
    }
    const uint8_t flags = static_cast<uint8_t>(
        kCrtFopen |
        (kind == FILE_TYPE_PIPE ? kCrtFpipe : (kind == FILE_TYPE_CHAR ? kCrtFdev : 0)));
    bytes[sizeof(uint32_t) + static_cast<size_t>(fd)] = flags;
    const uint64_t raw_handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(handle));
    std::memcpy(
        bytes.data() + handle_offset + static_cast<size_t>(fd) * sizeof(uint64_t),
        &raw_handle,
        sizeof(raw_handle));
  }

  return bytes;
}

class InheritHandleGuard {
 public:
  InheritHandleGuard() = default;
  ~InheritHandleGuard() noexcept { Restore(); }

  InheritHandleGuard(const InheritHandleGuard&) = delete;
  InheritHandleGuard& operator=(const InheritHandleGuard&) = delete;

  void Enable(HANDLE handle) {
    if (!IsValidHandle(handle)) {
      return;
    }
    for (const auto& [existing, _] : saved_) {
      if (existing == handle) {
        return;
      }
    }
    DWORD old_flags = 0;
    if (!GetHandleInformation(handle, &old_flags)) {
      throw std::runtime_error(FormatWin32("GetHandleInformation", GetLastError()));
    }
    if ((old_flags & HANDLE_FLAG_INHERIT) == 0) {
      if (!SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        throw std::runtime_error(FormatWin32("SetHandleInformation(enable inherit)", GetLastError()));
      }
    }
    saved_.emplace_back(handle, old_flags);
  }

  [[nodiscard]] std::vector<HANDLE> Handles() const {
    std::vector<HANDLE> out;
    out.reserve(saved_.size());
    for (const auto& [h, _] : saved_) {
      out.push_back(h);
    }
    return out;
  }

  void Restore() noexcept {
    for (const auto& [handle, old_flags] : saved_) {
      if ((old_flags & HANDLE_FLAG_INHERIT) == 0) {
        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
      }
    }
    saved_.clear();
  }

 private:
  std::vector<std::pair<HANDLE, DWORD>> saved_;
};

class ProcThreadAttrList {
 public:
  explicit ProcThreadAttrList(DWORD attribute_count) {
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, attribute_count, 0, &size);
    const DWORD err = GetLastError();
    if (err != ERROR_INSUFFICIENT_BUFFER || size == 0) {
      throw std::runtime_error(FormatWin32("InitializeProcThreadAttributeList(size)", err));
    }

    const size_t words = (size + sizeof(uintptr_t) - 1) / sizeof(uintptr_t);
    storage_.resize(words, 0);
    list_ = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());

    if (!InitializeProcThreadAttributeList(list_, attribute_count, 0, &size)) {
      list_ = nullptr;
      throw std::runtime_error(FormatWin32("InitializeProcThreadAttributeList", GetLastError()));
    }
  }

  ~ProcThreadAttrList() noexcept {
    if (list_ != nullptr) {
      DeleteProcThreadAttributeList(list_);
      list_ = nullptr;
    }
  }

  ProcThreadAttrList(const ProcThreadAttrList&) = delete;
  ProcThreadAttrList& operator=(const ProcThreadAttrList&) = delete;

  void Update(DWORD_PTR attribute, void* value, SIZE_T size) {
    if (!UpdateProcThreadAttribute(list_, 0, attribute, value, size, nullptr, nullptr)) {
      throw std::runtime_error(FormatWin32("UpdateProcThreadAttribute", GetLastError()));
    }
  }

  [[nodiscard]] LPPROC_THREAD_ATTRIBUTE_LIST get() const noexcept { return list_; }

 private:
  std::vector<uintptr_t> storage_;
  LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
};

struct UniqueHandle {
  HANDLE h = nullptr;
  UniqueHandle() = default;
  explicit UniqueHandle(HANDLE handle) noexcept : h(handle) {}
  ~UniqueHandle() noexcept { reset(); }

  UniqueHandle(const UniqueHandle&) = delete;
  UniqueHandle& operator=(const UniqueHandle&) = delete;

  UniqueHandle(UniqueHandle&& other) noexcept : h(other.h) { other.h = nullptr; }
  UniqueHandle& operator=(UniqueHandle&& other) noexcept {
    if (this != &other) {
      reset();
      h = other.h;
      other.h = nullptr;
    }
    return *this;
  }

  void reset() noexcept {
    if (IsValidHandle(h)) {
      CloseHandle(h);
    }
    h = nullptr;
  }

  HANDLE release() noexcept {
    HANDLE out = h;
    h = nullptr;
    return out;
  }
};

UniqueHandle CreateKillOnCloseJob() {
  UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
  if (!IsValidHandle(job.h)) {
    throw std::runtime_error(FormatWin32("CreateJobObjectW", GetLastError()));
  }

  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!SetInformationJobObject(
          job.h,
          JobObjectExtendedLimitInformation,
          &limits,
          sizeof(limits))) {
    throw std::runtime_error(FormatWin32("SetInformationJobObject", GetLastError()));
  }
  return job;
}

void WaitForJobEmpty(HANDLE job_handle) noexcept {
  if (!IsValidHandle(job_handle)) {
    return;
  }
  for (int attempt = 0; attempt < 500; ++attempt) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct{};
    DWORD returned = 0;
    if (!QueryInformationJobObject(
            job_handle,
            JobObjectBasicAccountingInformation,
            &acct,
            sizeof(acct),
            &returned)) {
      break;
    }
    if (acct.ActiveProcesses == 0) {
      break;
    }
    Sleep(10);
  }
}

}  // namespace

PsecProcessSession::PsecProcessSession(
    DWORD pid,
    HANDLE process_handle,
    HANDLE job_handle,
    SecurityEnvironmentHandle security_env) noexcept
    : pid_(pid),
      process_handle_(process_handle),
      job_handle_(job_handle),
      security_env_(std::move(security_env)) {}

PsecProcessSession::~PsecProcessSession() noexcept {
  Close();
}

uint32_t PsecProcessSession::WaitAndTeardown() {
  HANDLE h_proc = nullptr;
  HANDLE h_job = nullptr;
  {
    std::scoped_lock lock(mu_);
    if (exited_) {
      return exit_code_;
    }
    h_proc = process_handle_;
    h_job = job_handle_;
  }

  if (!IsValidHandle(h_proc)) {
    throw std::runtime_error("Cannot wait on closed PSEC process handle");
  }

  const DWORD wait_rc = WaitForSingleObject(h_proc, INFINITE);
  if (wait_rc != WAIT_OBJECT_0) {
    const DWORD err = GetLastError();
    std::scoped_lock lock(mu_);
    CleanupLocked();
    throw std::runtime_error(FormatWin32("WaitForSingleObject", err));
  }

  DWORD raw_exit_code = 0;
  if (!GetExitCodeProcess(h_proc, &raw_exit_code)) {
    const DWORD err = GetLastError();
    std::scoped_lock lock(mu_);
    CleanupLocked();
    throw std::runtime_error(FormatWin32("GetExitCodeProcess", err));
  }

  if (IsValidHandle(h_job)) {
    TerminateJobObject(h_job, 1);
    WaitForJobEmpty(h_job);
  }

  {
    std::scoped_lock lock(mu_);
    exit_code_ = raw_exit_code;
    exited_ = true;
    CleanupLocked();
  }
  return raw_exit_code;
}

void PsecProcessSession::Terminate(uint32_t exit_code) {
  std::scoped_lock lock(mu_);
  if (IsValidHandle(job_handle_)) {
    if (!TerminateJobObject(job_handle_, exit_code)) {
      const DWORD err = GetLastError();
      if (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE) {
        throw std::runtime_error(FormatWin32("TerminateJobObject", err));
      }
    }
  } else if (IsValidHandle(process_handle_)) {
    TerminateProcess(process_handle_, exit_code);
  }
}

void PsecProcessSession::Close() noexcept {
  std::scoped_lock lock(mu_);
  if (!exited_ && IsValidHandle(job_handle_)) {
    TerminateJobObject(job_handle_, 1);
    WaitForJobEmpty(job_handle_);
  }
  CleanupLocked();
}

void PsecProcessSession::CleanupLocked() noexcept {
  if (IsValidHandle(process_handle_)) {
    CloseHandle(process_handle_);
    process_handle_ = nullptr;
  }
  if (IsValidHandle(job_handle_)) {
    CloseHandle(job_handle_);
    job_handle_ = nullptr;
  }
  // Close PSEC security environment only after all processes & job are torn down.
  security_env_.reset();
}

void IgnoreConsoleCtrlC() {
  if (!SetConsoleCtrlHandler(nullptr, TRUE)) {
    throw std::runtime_error(FormatWin32("SetConsoleCtrlHandler", GetLastError()));
  }
}

std::vector<std::string> GetReadyDriveRoots() {
  struct ThreadErrorModeGuard {
    DWORD old_mode = 0;
    bool active = false;
    ThreadErrorModeGuard() noexcept {
      active = SetThreadErrorMode(
                   SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX,
                   &old_mode) != 0;
    }
    ~ThreadErrorModeGuard() noexcept {
      if (active) {
        SetThreadErrorMode(old_mode, nullptr);
      }
    }
    ThreadErrorModeGuard(const ThreadErrorModeGuard&) = delete;
    ThreadErrorModeGuard& operator=(const ThreadErrorModeGuard&) = delete;
  } error_mode_guard;

  const DWORD needed = GetLogicalDriveStringsW(0, nullptr);
  if (needed == 0) {
    return {};
  }

  std::vector<wchar_t> buffer(static_cast<size_t>(needed) + 1, L'\0');
  DWORD copied = GetLogicalDriveStringsW(needed, buffer.data());
  if (copied == 0) {
    return {};
  }
  if (copied > needed) {
    buffer.assign(static_cast<size_t>(copied) + 1, L'\0');
    copied = GetLogicalDriveStringsW(copied, buffer.data());
    if (copied == 0 || copied >= buffer.size()) {
      return {};
    }
  }

  std::vector<std::string> roots;
  const wchar_t* cursor = buffer.data();
  const wchar_t* end = buffer.data() + copied;
  while (cursor < end && *cursor != L'\0') {
    const std::wstring_view root(cursor);
    cursor += root.size() + 1;

    const UINT drive_type = GetDriveTypeW(root.data());
    if (drive_type != DRIVE_FIXED &&
        drive_type != DRIVE_RAMDISK &&
        drive_type != DRIVE_REMOVABLE &&
        drive_type != DRIVE_CDROM) {
      continue;
    }

    constexpr DWORD kFsNameLen = 64;
    wchar_t fs_name[kFsNameLen] = {};
    if (GetVolumeInformationW(
            root.data(),
            nullptr,
            0,
            nullptr,
            nullptr,
            nullptr,
            fs_name,
            kFsNameLen) == 0) {
      continue;
    }
    if (fs_name[0] == L'\0') {
      continue;
    }

    roots.push_back(WideToUtf8(root));
  }
  return roots;
}

constexpr uint32_t kBootstrapStripLocalAppData = 1U << 0;

struct BootstrapPayload {
  uint64_t child_stdin = 0;
  uint64_t child_control = 0;
  uint32_t flags = 0;
  uint32_t reserved = 0;
};

bool WriteAll(HANDLE handle, const void* data, size_t size) {
  const auto* ptr = static_cast<const uint8_t*>(data);
  size_t remaining = size;
  while (remaining > 0) {
    DWORD written = 0;
    if (!WriteFile(handle, ptr, static_cast<DWORD>(remaining), &written, nullptr) || written == 0) {
      return false;
    }
    ptr += written;
    remaining -= written;
  }
  return true;
}

bool ReadAll(HANDLE handle, void* data, size_t size) {
  auto* ptr = static_cast<uint8_t*>(data);
  size_t remaining = size;
  while (remaining > 0) {
    DWORD read = 0;
    if (!ReadFile(handle, ptr, static_cast<DWORD>(remaining), &read, nullptr) || read == 0) {
      return false;
    }
    ptr += read;
    remaining -= read;
  }
  return true;
}

std::shared_ptr<PsecProcessSession> SpawnInSecurityEnvironment(const SpawnOptions& options) {
  if (options.command.empty()) {
    throw std::runtime_error("SpawnInSecurityEnvironment requires a non-empty command");
  }

  SecurityEnvironmentHandle security_env = CreateSecurityEnvironment(options.spec_bytes, 0);

  const HANDLE h_stdin = GetStdHandle(STD_INPUT_HANDLE);
  const HANDLE h_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
  const HANDLE h_stderr = GetStdHandle(STD_ERROR_HANDLE);

  HANDLE h_control = nullptr;
  UniqueHandle boot_read;
  UniqueHandle boot_write;
  const bool has_control = options.control_fd.has_value();
  if (has_control) {
    h_control = ResolveControlPipeHandle(*options.control_fd);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE r = nullptr;
    HANDLE w = nullptr;
    if (!CreatePipe(&r, &w, &sa, 0)) {
      throw std::runtime_error(FormatWin32("CreatePipe(fd7 bootstrap)", GetLastError()));
    }
    boot_read.h = r;
    boot_write.h = w;
    SetHandleInformation(boot_write.h, HANDLE_FLAG_INHERIT, 0);
  }

  const HANDLE effective_stdin = has_control ? boot_read.h : h_stdin;

  InheritHandleGuard inherit_guard;
  inherit_guard.Enable(effective_stdin);
  inherit_guard.Enable(h_stdout);
  inherit_guard.Enable(h_stderr);
  std::vector<HANDLE> inherited_handles = inherit_guard.Handles();

  const DWORD attr_count = inherited_handles.empty() ? 1U : 2U;
  ProcThreadAttrList attr_list(attr_count);

  HANDLE raw_sec_env = security_env.get();
  attr_list.Update(
      kProcThreadAttributeSecurityEnvironment,
      &raw_sec_env,
      sizeof(raw_sec_env));

  if (!inherited_handles.empty()) {
    attr_list.Update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited_handles.data(),
        inherited_handles.size() * sizeof(HANDLE));
  }

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.StartupInfo.wShowWindow = SW_HIDE;
  si.StartupInfo.hStdInput = effective_stdin;
  si.StartupInfo.hStdOutput = h_stdout;
  si.StartupInfo.hStdError = h_stderr;
  si.lpAttributeList = attr_list.get();

  UniqueHandle job = CreateKillOnCloseJob();
  std::wstring command_line = BuildCommandLine(options.command, options.args);
  PreparedEnvironment prepared_env = PrepareEnvironmentEntries(options.env_overrides);
  std::vector<wchar_t> env_block = EncodeEnvironmentBlock(prepared_env.entries);
  std::wstring cwd_wide = options.cwd.has_value() ? Utf8ToWide(*options.cwd) : std::wstring{};

  PROCESS_INFORMATION pi{};
  const DWORD creation_flags =
      CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;

  const BOOL created = CreateProcessW(
      nullptr,
      command_line.data(),
      nullptr,
      nullptr,
      inherited_handles.empty() ? FALSE : TRUE,
      creation_flags,
      env_block.data(),
      cwd_wide.empty() ? nullptr : cwd_wide.c_str(),
      &si.StartupInfo,
      &pi);
  const DWORD create_err = created ? 0 : GetLastError();

  // Restore original inheritance flags immediately after CreateProcessW returns.
  inherit_guard.Restore();
  boot_read.reset();

  if (!created) {
    throw std::runtime_error(FormatWin32(
        "CreateProcessW(PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT)",
        create_err,
        options.command));
  }

  UniqueHandle h_process(pi.hProcess);
  UniqueHandle h_thread(pi.hThread);

  if (has_control) {
    BootstrapPayload payload{};
    if (prepared_env.synthesized_localappdata) {
      payload.flags |= kBootstrapStripLocalAppData;
    }
    HANDLE child_control = nullptr;
    if (!DuplicateHandle(
            GetCurrentProcess(),
            h_control,
            h_process.h,
            &child_control,
            0,
            TRUE,
            DUPLICATE_SAME_ACCESS)) {
      const DWORD dup_err = GetLastError();
      TerminateProcess(h_process.h, 1);
      WaitForSingleObject(h_process.h, 5000);
      throw std::runtime_error(FormatWin32("DuplicateHandle(control pipe -> PSEC child)", dup_err));
    }
    payload.child_control = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(child_control));

    if (IsValidHandle(h_stdin)) {
      HANDLE child_stdin = nullptr;
      if (DuplicateHandle(
              GetCurrentProcess(),
              h_stdin,
              h_process.h,
              &child_stdin,
              0,
              TRUE,
              DUPLICATE_SAME_ACCESS)) {
        payload.child_stdin = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(child_stdin));
      }
    }

    if (!WriteAll(boot_write.h, &payload, sizeof(payload))) {
      const DWORD write_err = GetLastError();
      TerminateProcess(h_process.h, 1);
      WaitForSingleObject(h_process.h, 5000);
      throw std::runtime_error(FormatWin32("WriteFile(fd7 bootstrap)", write_err));
    }
    boot_write.reset();
  }

  if (!AssignProcessToJobObject(job.h, h_process.h)) {
    const DWORD assign_err = GetLastError();
    TerminateProcess(h_process.h, 1);
    WaitForSingleObject(h_process.h, 5000);
    throw std::runtime_error(FormatWin32("AssignProcessToJobObject", assign_err));
  }

  if (ResumeThread(h_thread.h) == static_cast<DWORD>(-1)) {
    const DWORD resume_err = GetLastError();
    TerminateJobObject(job.h, 1);
    WaitForSingleObject(h_process.h, 5000);
    throw std::runtime_error(FormatWin32("ResumeThread", resume_err));
  }

  h_thread.reset();

  return std::make_shared<PsecProcessSession>(
      pi.dwProcessId,
      h_process.release(),
      job.release(),
      std::move(security_env));
}

uint32_t RunFd7Trampoline(const TrampolineOptions& options) {
  if (options.command.empty()) {
    throw std::runtime_error("RunFd7Trampoline requires a non-empty command");
  }

  const HANDLE boot_in = GetStdHandle(STD_INPUT_HANDLE);
  if (!IsValidHandle(boot_in)) {
    throw std::runtime_error("RunFd7Trampoline: invalid bootstrap stdin handle");
  }

  BootstrapPayload payload{};
  if (!ReadAll(boot_in, &payload, sizeof(payload))) {
    throw std::runtime_error(FormatWin32("ReadFile(fd7 bootstrap)", GetLastError()));
  }

  UniqueHandle child_control(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(payload.child_control)));
  UniqueHandle child_stdin(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(payload.child_stdin)));

  if (!IsValidHandle(child_control.h)) {
    throw std::runtime_error("RunFd7Trampoline: received invalid duplicated control handle");
  }

  if ((payload.flags & kBootstrapStripLocalAppData) != 0) {
    SetEnvironmentVariableW(L"LOCALAPPDATA", nullptr);
  }

  const HANDLE h_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
  const HANDLE h_stderr = GetStdHandle(STD_ERROR_HANDLE);

  InheritHandleGuard inherit_guard;
  inherit_guard.Enable(child_stdin.h);
  inherit_guard.Enable(h_stdout);
  inherit_guard.Enable(h_stderr);
  inherit_guard.Enable(child_control.h);
  std::vector<HANDLE> inherited_handles = inherit_guard.Handles();

  std::vector<uint8_t> crt_reserved2 = BuildCrtReserved2(
      child_stdin.h,
      h_stdout,
      h_stderr,
      options.control_fd,
      child_control.h);

  ProcThreadAttrList attr_list(1);
  attr_list.Update(
      PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
      inherited_handles.data(),
      inherited_handles.size() * sizeof(HANDLE));

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.StartupInfo.wShowWindow = SW_HIDE;
  si.StartupInfo.hStdInput = child_stdin.h;
  si.StartupInfo.hStdOutput = h_stdout;
  si.StartupInfo.hStdError = h_stderr;
  si.StartupInfo.cbReserved2 = static_cast<WORD>(crt_reserved2.size());
  si.StartupInfo.lpReserved2 = crt_reserved2.data();
  si.lpAttributeList = attr_list.get();

  std::wstring command_line = BuildCommandLine(options.command, options.args);
  std::wstring cwd_wide = options.cwd.has_value() ? Utf8ToWide(*options.cwd) : std::wstring{};

  PROCESS_INFORMATION pi{};
  const BOOL created = CreateProcessW(
      nullptr,
      command_line.data(),
      nullptr,
      nullptr,
      TRUE,
      EXTENDED_STARTUPINFO_PRESENT,
      nullptr,
      cwd_wide.empty() ? nullptr : cwd_wide.c_str(),
      &si.StartupInfo,
      &pi);
  const DWORD create_err = created ? 0 : GetLastError();

  inherit_guard.Restore();
  // Close duplicated control & stdin handles in trampoline immediately so EOF propagates cleanly.
  child_control.reset();
  child_stdin.reset();

  if (!created) {
    throw std::runtime_error(FormatWin32("CreateProcessW(fd7 trampoline)", create_err, options.command));
  }

  UniqueHandle h_process(pi.hProcess);
  UniqueHandle h_thread(pi.hThread);
  h_thread.reset();

  if (WaitForSingleObject(h_process.h, INFINITE) != WAIT_OBJECT_0) {
    throw std::runtime_error(FormatWin32("WaitForSingleObject(fd7 trampoline)", GetLastError()));
  }

  DWORD exit_code = 0;
  if (!GetExitCodeProcess(h_process.h, &exit_code)) {
    throw std::runtime_error(FormatWin32("GetExitCodeProcess(fd7 trampoline)", GetLastError()));
  }
  return exit_code;
}

}  // namespace psec

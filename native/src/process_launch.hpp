#pragma once

#include "psec_api.hpp"
#include "psec_flatbuffer.hpp"

#include <windows.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace psec {

struct SpawnOptions {
  std::string command;
  std::vector<std::string> args;
  std::optional<std::string> cwd;
  std::unordered_map<std::string, std::string> env_overrides;
  std::optional<int> control_fd;
  std::vector<uint8_t> spec_bytes;
};

class PsecProcessSession {
 public:
  PsecProcessSession(
      DWORD pid,
      HANDLE process_handle,
      HANDLE job_handle,
      SecurityEnvironmentHandle security_env) noexcept;

  ~PsecProcessSession() noexcept;

  PsecProcessSession(const PsecProcessSession&) = delete;
  PsecProcessSession& operator=(const PsecProcessSession&) = delete;

  [[nodiscard]] DWORD pid() const noexcept { return pid_; }

  uint32_t WaitAndTeardown();
  void Terminate(uint32_t exit_code);
  void Close() noexcept;

 private:
  void CleanupLocked() noexcept;

  DWORD pid_ = 0;
  std::mutex mu_;
  HANDLE process_handle_ = nullptr;
  HANDLE job_handle_ = nullptr;
  SecurityEnvironmentHandle security_env_;
  bool exited_ = false;
  uint32_t exit_code_ = 0;
};

struct TrampolineOptions {
  std::string command;
  std::vector<std::string> args;
  std::optional<std::string> cwd;
  int control_fd = 7;
};

void IgnoreConsoleCtrlC();
std::unordered_map<std::string, std::string> GetDefaultHostDirs();
std::shared_ptr<PsecProcessSession> SpawnInSecurityEnvironment(const SpawnOptions& options);
uint32_t RunFd7Trampoline(const TrampolineOptions& options);

}  // namespace psec

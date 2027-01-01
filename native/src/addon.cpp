#include <napi.h>

#include "psec_api.hpp"
#include "psec_flatbuffer.hpp"
#include "process_launch.hpp"

#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

std::vector<std::string> ReadStringArray(const Napi::Object& obj, const char* key) {
  std::vector<std::string> out;
  if (!obj.Has(key) || obj.Get(key).IsUndefined() || obj.Get(key).IsNull()) {
    return out;
  }
  const Napi::Value val = obj.Get(key);
  if (!val.IsArray()) {
    throw std::runtime_error(std::string("Expected array for field '") + key + "'");
  }
  const Napi::Array arr = val.As<Napi::Array>();
  out.reserve(arr.Length());
  for (uint32_t i = 0; i < arr.Length(); ++i) {
    const Napi::Value item = arr.Get(i);
    if (!item.IsString()) {
      throw std::runtime_error(std::string("Expected string elements in field '") + key + "'");
    }
    out.push_back(item.As<Napi::String>().Utf8Value());
  }
  return out;
}

std::optional<psec::FilterAction> ReadOptionalFilterAction(
    const Napi::Object& obj,
    const char* key) {
  if (!obj.Has(key) || obj.Get(key).IsUndefined() || obj.Get(key).IsNull()) {
    return std::nullopt;
  }
  const Napi::Value val = obj.Get(key);
  if (!val.IsString()) {
    throw std::runtime_error(std::string("Expected 'allow' or 'deny' string for field '") + key + "'");
  }
  const std::string str = val.As<Napi::String>().Utf8Value();
  if (str == "allow") {
    return psec::FilterAction::kAllow;
  }
  if (str == "deny") {
    return psec::FilterAction::kDeny;
  }
  throw std::runtime_error(
      std::string("Invalid FilterAction '") + str + "' for field '" + key + "'");
}

psec::SpecInput ParseSpecInput(const Napi::Object& obj) {
  psec::SpecInput spec{};

  if (obj.Has("versionMinor") && !obj.Get("versionMinor").IsUndefined() && !obj.Get("versionMinor").IsNull()) {
    const int64_t minor = obj.Get("versionMinor").As<Napi::Number>().Int64Value();
    if (minor < 0 || minor > std::numeric_limits<uint16_t>::max()) {
      throw std::runtime_error("versionMinor out of uint16 range");
    }
    spec.version_minor = static_cast<uint16_t>(minor);
  }

  spec.capabilities = ReadStringArray(obj, "capabilities");

  if (obj.Has("disallowWin32kSystemCalls") && !obj.Get("disallowWin32kSystemCalls").IsUndefined()) {
    spec.disallow_win32k_system_calls =
        obj.Get("disallowWin32kSystemCalls").As<Napi::Boolean>().Value();
  }

  if (obj.Has("uiRestrictions") && !obj.Get("uiRestrictions").IsUndefined() && !obj.Get("uiRestrictions").IsNull()) {
    const Napi::Value ui_val = obj.Get("uiRestrictions");
    if (ui_val.IsBigInt()) {
      bool lossless = false;
      spec.ui_restrictions = ui_val.As<Napi::BigInt>().Uint64Value(&lossless);
      if (!lossless) {
        throw std::runtime_error("uiRestrictions BigInt out of uint64 range");
      }
    } else if (ui_val.IsNumber()) {
      const double num = ui_val.As<Napi::Number>().DoubleValue();
      if (num < 0) {
        throw std::runtime_error("uiRestrictions must be non-negative");
      }
      spec.ui_restrictions = static_cast<uint64_t>(num);
    } else {
      throw std::runtime_error("uiRestrictions must be a number or bigint");
    }
  }

  spec.fs_read_write = ReadStringArray(obj, "fsReadWrite");
  spec.fs_read_only = ReadStringArray(obj, "fsReadOnly");
  spec.fs_deny = ReadStringArray(obj, "fsDeny");
  spec.fs_enumerate = ReadStringArray(obj, "fsEnumerate");

  if (obj.Has("includeNetworkPolicy") && !obj.Get("includeNetworkPolicy").IsUndefined()) {
    spec.include_network_policy = obj.Get("includeNetworkPolicy").As<Napi::Boolean>().Value();
  }

  spec.egress_default = ReadOptionalFilterAction(obj, "egressDefault");
  spec.ingress_default = ReadOptionalFilterAction(obj, "ingressDefault");
  spec.ingress_host_loopback = ReadOptionalFilterAction(obj, "ingressHostLoopback");

  if (obj.Has("allowedAppContainerPeer") &&
      !obj.Get("allowedAppContainerPeer").IsUndefined() &&
      !obj.Get("allowedAppContainerPeer").IsNull()) {
    spec.allowed_appcontainer_peer =
        obj.Get("allowedAppContainerPeer").As<Napi::String>().Utf8Value();
  }

  return spec;
}

class WaitAsyncWorker final : public Napi::AsyncWorker {
 public:
  WaitAsyncWorker(
      Napi::Env env,
      std::shared_ptr<psec::PsecProcessSession> session,
      Napi::Promise::Deferred deferred)
      : Napi::AsyncWorker(env),
        session_(std::move(session)),
        deferred_(deferred) {}

  void Execute() override {
    try {
      exit_code_ = session_->WaitAndTeardown();
    } catch (const std::exception& ex) {
      SetError(ex.what());
    }
  }

  void OnOK() override {
    Napi::Env env = Env();
    Napi::Object result = Napi::Object::New(env);
    result.Set("exitCode", Napi::Number::New(env, static_cast<double>(exit_code_)));
    deferred_.Resolve(result);
  }

  void OnError(const Napi::Error& error) override {
    deferred_.Reject(error.Value());
  }

 private:
  std::shared_ptr<psec::PsecProcessSession> session_;
  Napi::Promise::Deferred deferred_;
  uint32_t exit_code_ = 0;
};

class PsecProcessHandle final : public Napi::ObjectWrap<PsecProcessHandle> {
 public:
  static Napi::Function Init(Napi::Env env) {
    return DefineClass(
        env,
        "PsecProcessHandle",
        {
            InstanceAccessor<&PsecProcessHandle::GetPid>("pid"),
            InstanceMethod<&PsecProcessHandle::Wait>("wait"),
            InstanceMethod<&PsecProcessHandle::Terminate>("terminate"),
            InstanceMethod<&PsecProcessHandle::Close>("close"),
        });
  }

  static Napi::Object NewInstance(
      Napi::Env env,
      std::shared_ptr<psec::PsecProcessSession> session) {
    Napi::EscapableHandleScope scope(env);
    auto* ctor = env.GetInstanceData<Napi::FunctionReference>();
    Napi::Object obj = ctor->New({});
    auto* unwrapped = Unwrap(obj);
    unwrapped->session_ = std::move(session);
    return scope.Escape(obj).ToObject();
  }

  explicit PsecProcessHandle(const Napi::CallbackInfo& info)
      : Napi::ObjectWrap<PsecProcessHandle>(info) {}

 private:
  Napi::Value GetPid(const Napi::CallbackInfo& info) {
    const uint32_t pid = session_ ? static_cast<uint32_t>(session_->pid()) : 0U;
    return Napi::Number::New(info.Env(), static_cast<double>(pid));
  }

  Napi::Value Wait(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!session_) {
      Napi::Error::New(env, "PsecProcessHandle is not initialized").ThrowAsJavaScriptException();
      return env.Undefined();
    }
    auto deferred = Napi::Promise::Deferred::New(env);
    auto* worker = new WaitAsyncWorker(env, session_, deferred);
    worker->Queue();
    return deferred.Promise();
  }

  Napi::Value Terminate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!session_) {
      return env.Undefined();
    }
    uint32_t exit_code = 1;
    if (info.Length() >= 1 && !info[0].IsUndefined() && !info[0].IsNull()) {
      exit_code = info[0].As<Napi::Number>().Uint32Value();
    }
    try {
      session_->Terminate(exit_code);
    } catch (const std::exception& ex) {
      Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    }
    return env.Undefined();
  }

  Napi::Value Close(const Napi::CallbackInfo& info) {
    if (session_) {
      session_->Close();
    }
    return info.Env().Undefined();
  }

  std::shared_ptr<psec::PsecProcessSession> session_;
};

Napi::Value ProbePsec(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    const psec::HostCapabilities caps = psec::ProbeHostCapabilities();
    Napi::Object out = Napi::Object::New(env);
    out.Set("v1Supported", Napi::Boolean::New(env, caps.v1_supported));
    out.Set("majorVersion", Napi::Number::New(env, caps.major_version));
    out.Set("minorVersion", Napi::Number::New(env, caps.minor_version));
    out.Set("supportFlags", Napi::Number::New(env, static_cast<double>(caps.support_flags)));
    out.Set("fsDeny", Napi::Boolean::New(env, caps.fs_deny));
    out.Set("fsEnumerate", Napi::Boolean::New(env, caps.fs_enumerate));
    out.Set("networkIngress", Napi::Boolean::New(env, caps.network_ingress));
    return out;
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    return env.Undefined();
  }
}

Napi::Value BuildPsecSpec(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    if (info.Length() < 1 || !info[0].IsObject()) {
      throw std::runtime_error("buildPsecSpec expects a spec options object");
    }
    const psec::SpecInput spec = ParseSpecInput(info[0].As<Napi::Object>());
    const std::vector<uint8_t> bytes = psec::BuildPsecFlatBuffer(spec);
    return Napi::Buffer<uint8_t>::Copy(env, bytes.data(), bytes.size());
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    return env.Undefined();
  }
}

Napi::Value IgnoreConsoleCtrlC(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    psec::IgnoreConsoleCtrlC();
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
  }
  return env.Undefined();
}

Napi::Value GetReadyDriveRoots(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    const auto roots = psec::GetReadyDriveRoots();
    Napi::Array out = Napi::Array::New(env, roots.size());
    for (size_t i = 0; i < roots.size(); ++i) {
      out.Set(static_cast<uint32_t>(i), Napi::String::New(env, roots[i]));
    }
    return out;
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    return env.Undefined();
  }
}

Napi::Value SpawnInSecurityEnvironment(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    if (info.Length() < 1 || !info[0].IsObject()) {
      throw std::runtime_error("spawnInSecurityEnvironment expects an options object");
    }
    const Napi::Object obj = info[0].As<Napi::Object>();

    psec::SpawnOptions opts{};
    if (!obj.Has("command") || !obj.Get("command").IsString()) {
      throw std::runtime_error("spawnInSecurityEnvironment requires string 'command'");
    }
    opts.command = obj.Get("command").As<Napi::String>().Utf8Value();
    opts.args = ReadStringArray(obj, "args");

    if (obj.Has("cwd") && !obj.Get("cwd").IsUndefined() && !obj.Get("cwd").IsNull()) {
      opts.cwd = obj.Get("cwd").As<Napi::String>().Utf8Value();
    }

    if (obj.Has("envOverrides") && !obj.Get("envOverrides").IsUndefined() && !obj.Get("envOverrides").IsNull()) {
      const Napi::Object env_obj = obj.Get("envOverrides").As<Napi::Object>();
      const Napi::Array keys = env_obj.GetPropertyNames();
      for (uint32_t i = 0; i < keys.Length(); ++i) {
        const std::string key = keys.Get(i).As<Napi::String>().Utf8Value();
        const Napi::Value val = env_obj.Get(key);
        if (!val.IsUndefined() && !val.IsNull()) {
          opts.env_overrides.emplace(key, val.As<Napi::String>().Utf8Value());
        }
      }
    }

    if (obj.Has("controlFd") && !obj.Get("controlFd").IsUndefined() && !obj.Get("controlFd").IsNull()) {
      opts.control_fd = obj.Get("controlFd").As<Napi::Number>().Int32Value();
    }

    if (obj.Has("specBuffer") && !obj.Get("specBuffer").IsUndefined() && !obj.Get("specBuffer").IsNull()) {
      const Napi::Value buf_val = obj.Get("specBuffer");
      if (!buf_val.IsBuffer()) {
        throw std::runtime_error("specBuffer must be a Buffer");
      }
      const auto buf = buf_val.As<Napi::Buffer<uint8_t>>();
      opts.spec_bytes.assign(buf.Data(), buf.Data() + buf.Length());
    } else if (obj.Has("spec") && obj.Get("spec").IsObject()) {
      const psec::SpecInput spec = ParseSpecInput(obj.Get("spec").As<Napi::Object>());
      opts.spec_bytes = psec::BuildPsecFlatBuffer(spec);
    } else {
      throw std::runtime_error("spawnInSecurityEnvironment requires 'spec' or 'specBuffer'");
    }

    auto session = psec::SpawnInSecurityEnvironment(opts);
    return PsecProcessHandle::NewInstance(env, std::move(session));
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    return env.Undefined();
  }
}

Napi::Value RunFd7Trampoline(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  try {
    if (info.Length() < 1 || !info[0].IsObject()) {
      throw std::runtime_error("runFd7Trampoline expects an options object");
    }
    const Napi::Object obj = info[0].As<Napi::Object>();
    psec::TrampolineOptions opts{};
    if (!obj.Has("command") || !obj.Get("command").IsString()) {
      throw std::runtime_error("runFd7Trampoline requires string 'command'");
    }
    opts.command = obj.Get("command").As<Napi::String>().Utf8Value();
    opts.args = ReadStringArray(obj, "args");
    if (obj.Has("cwd") && !obj.Get("cwd").IsUndefined() && !obj.Get("cwd").IsNull()) {
      opts.cwd = obj.Get("cwd").As<Napi::String>().Utf8Value();
    }
    if (obj.Has("controlFd") && !obj.Get("controlFd").IsUndefined() && !obj.Get("controlFd").IsNull()) {
      opts.control_fd = obj.Get("controlFd").As<Napi::Number>().Int32Value();
    }
    const uint32_t exit_code = psec::RunFd7Trampoline(opts);
    return Napi::Number::New(env, static_cast<double>(exit_code));
  } catch (const std::exception& ex) {
    Napi::Error::New(env, ex.what()).ThrowAsJavaScriptException();
    return env.Undefined();
  }
}

Napi::Object InitAddon(Napi::Env env, Napi::Object exports) {
  auto* ctor = new Napi::FunctionReference();
  *ctor = Napi::Persistent(PsecProcessHandle::Init(env));
  env.SetInstanceData(ctor);

  exports.Set("probePsec", Napi::Function::New(env, ProbePsec));
  exports.Set("buildPsecSpec", Napi::Function::New(env, BuildPsecSpec));
  exports.Set("ignoreConsoleCtrlC", Napi::Function::New(env, IgnoreConsoleCtrlC));
  exports.Set("getReadyDriveRoots", Napi::Function::New(env, GetReadyDriveRoots));
  exports.Set(
      "spawnInSecurityEnvironment",
      Napi::Function::New(env, SpawnInSecurityEnvironment));
  exports.Set("runFd7Trampoline", Napi::Function::New(env, RunFd7Trampoline));
  return exports;
}

}  // namespace

NODE_API_MODULE(psec_native, InitAddon)

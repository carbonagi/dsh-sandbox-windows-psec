#include "psec_flatbuffer.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace psec {
namespace {

constexpr uint16_t kVtPsecVersion = 4;
constexpr uint16_t kVtPsecCapabilities = 6;
constexpr uint16_t kVtPsecDisallowWin32k = 8;
constexpr uint16_t kVtPsecUiRestrictions = 10;
constexpr uint16_t kVtPsecFsReadWrite = 12;
constexpr uint16_t kVtPsecFsReadOnly = 14;
constexpr uint16_t kVtPsecFsDeny = 16;
constexpr uint16_t kVtPsecNetworkPolicy = 18;
constexpr uint16_t kVtPsecFsEnumerate = 20;

constexpr uint16_t kVtNetEgress = 6;
constexpr uint16_t kVtNetAllowedPeer = 8;
constexpr uint16_t kVtNetIngress = 10;

constexpr uint16_t kVtEndpointDefaultAction = 4;

constexpr uint16_t kVtIngressDefaultAction = 4;
constexpr uint16_t kVtIngressHostLoopback = 6;

class FlatBufferWriter {
 public:
  explicit FlatBufferWriter(size_t initial_capacity = 2048)
      : buf_(initial_capacity, 0), head_(initial_capacity) {}

  [[nodiscard]] uint32_t Offset() const {
    const size_t used = buf_.size() - head_;
    if (used > std::numeric_limits<uint32_t>::max()) {
      throw std::runtime_error("FlatBuffer exceeded 4 GiB limit");
    }
    return static_cast<uint32_t>(used);
  }

  void Prep(size_t alignment, size_t additional_bytes) {
    if (alignment > min_align_) {
      min_align_ = alignment;
    }
    const size_t align_size = (~(static_cast<size_t>(Offset()) + additional_bytes) + 1) & (alignment - 1);
    const size_t needed = align_size + alignment + additional_bytes;
    EnsureSpace(needed);
    if (align_size > 0) {
      head_ -= align_size;
      std::memset(buf_.data() + head_, 0, align_size);
    }
  }

  template <typename T>
  void PushScalar(T value) {
    Prep(sizeof(T), 0);
    PushRaw(value);
  }

  void PushUOffset(uint32_t target_offset) {
    Prep(sizeof(uint32_t), 0);
    const uint32_t rel = (Offset() + static_cast<uint32_t>(sizeof(uint32_t))) - target_offset;
    PushRaw(rel);
  }

  uint32_t CreateString(std::string_view text) {
    if (text.size() > std::numeric_limits<uint32_t>::max() - 1) {
      throw std::runtime_error("FlatBuffer string too long");
    }
    Prep(sizeof(uint32_t), text.size() + 1);
    EnsureSpace(text.size() + 1);
    head_ -= (text.size() + 1);
    if (!text.empty()) {
      std::memcpy(buf_.data() + head_, text.data(), text.size());
    }
    buf_[head_ + text.size()] = 0;
    PushRaw(static_cast<uint32_t>(text.size()));
    return Offset();
  }

  uint32_t CreateStringVector(const std::vector<std::string>& items) {
    std::vector<uint32_t> str_offsets;
    str_offsets.reserve(items.size());
    for (const auto& item : items) {
      str_offsets.push_back(CreateString(item));
    }

    const size_t count = str_offsets.size();
    Prep(sizeof(uint32_t), count * sizeof(uint32_t));
    for (size_t i = count; i > 0; --i) {
      PushUOffset(str_offsets[i - 1]);
    }
    PushRaw(static_cast<uint32_t>(count));
    return Offset();
  }

  struct TableState {
    uint32_t body_start = 0;
    std::vector<std::pair<uint16_t, uint32_t>> fields;
  };

  TableState StartTable() {
    return TableState{.body_start = Offset(), .fields = {}};
  }

  void AddFieldUOffset(TableState& table, uint16_t vtable_slot, uint32_t target_offset) {
    if (target_offset == 0) {
      return;
    }
    PushUOffset(target_offset);
    table.fields.emplace_back(vtable_slot, Offset());
  }

  template <typename T>
  void AddFieldScalar(TableState& table, uint16_t vtable_slot, T value, T default_value) {
    if (value == default_value) {
      return;
    }
    PushScalar(value);
    table.fields.emplace_back(vtable_slot, Offset());
  }

  void AddFieldSchemaVersion(TableState& table, uint16_t vtable_slot, uint16_t major, uint16_t minor) {
    Prep(alignof(uint16_t), sizeof(uint16_t) * 2);
    PushRaw(minor);
    PushRaw(major);
    table.fields.emplace_back(vtable_slot, Offset());
  }

  uint32_t EndTable(TableState& table) {
    // Placeholder for signed vtable offset at the beginning of the table.
    PushScalar<int32_t>(0);
    const uint32_t table_start = Offset();

    uint16_t max_slot = 2;
    for (const auto& [slot, _] : table.fields) {
      if (slot > max_slot) {
        max_slot = slot;
      }
    }

    const uint16_t vtable_byte_size = static_cast<uint16_t>(max_slot + 2);
    const size_t vtable_entries = vtable_byte_size / sizeof(uint16_t);
    std::vector<uint16_t> vtable(vtable_entries, 0);
    vtable[0] = vtable_byte_size;
    vtable[1] = static_cast<uint16_t>(table_start - table.body_start);

    for (const auto& [slot, field_offset] : table.fields) {
      vtable[slot / sizeof(uint16_t)] = static_cast<uint16_t>(table_start - field_offset);
    }

    Prep(sizeof(uint16_t), vtable_byte_size);
    for (size_t i = vtable.size(); i > 0; --i) {
      PushRaw(vtable[i - 1]);
    }
    const uint32_t vtable_start = Offset();

    // FlatBuffers table soffset_t points backward to the vtable: vtable_pos = table_pos - soff.
    const int32_t soff = static_cast<int32_t>(vtable_start) - static_cast<int32_t>(table_start);
    const size_t table_index = buf_.size() - table_start;
    std::memcpy(buf_.data() + table_index, &soff, sizeof(soff));
    return table_start;
  }

  std::vector<uint8_t> Finish(uint32_t root_table_offset, std::array<char, 4> file_identifier) {
    Prep(min_align_, sizeof(uint32_t) + file_identifier.size());
    EnsureSpace(file_identifier.size());
    head_ -= file_identifier.size();
    std::memcpy(buf_.data() + head_, file_identifier.data(), file_identifier.size());
    PushUOffset(root_table_offset);
    return std::vector<uint8_t>(buf_.begin() + static_cast<std::ptrdiff_t>(head_), buf_.end());
  }

 private:
  void EnsureSpace(size_t needed) {
    if (head_ >= needed) {
      return;
    }
    const size_t used = buf_.size() - head_;
    const size_t new_capacity = std::max(buf_.size() * 2, used + needed + 256);
    std::vector<uint8_t> grown(new_capacity, 0);
    const size_t new_head = new_capacity - used;
    if (used > 0) {
      std::memcpy(grown.data() + new_head, buf_.data() + head_, used);
    }
    buf_.swap(grown);
    head_ = new_head;
  }

  template <typename T>
  void PushRaw(T value) {
    EnsureSpace(sizeof(T));
    head_ -= sizeof(T);
    std::memcpy(buf_.data() + head_, &value, sizeof(T));
  }

  std::vector<uint8_t> buf_;
  size_t head_ = 0;
  size_t min_align_ = 1;
};

std::string JoinCapabilities(const std::vector<std::string>& caps) {
  std::string result;
  for (const auto& cap : caps) {
    if (cap.empty()) {
      continue;
    }
    if (!result.empty()) {
      result.push_back(',');
    }
    result.append(cap);
  }
  return result;
}

}  // namespace

std::vector<uint8_t> BuildPsecFlatBuffer(const SpecInput& input) {
  FlatBufferWriter writer;

  const bool uses_ingress =
      input.ingress_default.has_value() || input.ingress_host_loopback.has_value();
  const bool uses_v1_1_features = !input.fs_enumerate.empty() || uses_ingress;
  const uint16_t major_version = 1;
  uint16_t minor_version = input.version_minor.value_or(uses_v1_1_features ? 1 : 0);
  if (uses_v1_1_features && minor_version < 1) {
    minor_version = 1;
  }

  // Serialize nested strings/vectors/sub-tables before starting the root table.
  const std::string joined_caps = JoinCapabilities(input.capabilities);
  const uint32_t capabilities_off = joined_caps.empty() ? 0 : writer.CreateString(joined_caps);
  const uint32_t fs_rw_off =
      input.fs_read_write.empty() ? 0 : writer.CreateStringVector(input.fs_read_write);
  const uint32_t fs_ro_off =
      input.fs_read_only.empty() ? 0 : writer.CreateStringVector(input.fs_read_only);
  const uint32_t fs_deny_off =
      input.fs_deny.empty() ? 0 : writer.CreateStringVector(input.fs_deny);
  const uint32_t fs_enum_off =
      input.fs_enumerate.empty() ? 0 : writer.CreateStringVector(input.fs_enumerate);

  uint32_t network_policy_off = 0;
  if (input.include_network_policy) {
    uint32_t egress_off = 0;
    if (input.egress_default.has_value()) {
      auto egress_table = writer.StartTable();
      writer.AddFieldScalar<int8_t>(
          egress_table,
          kVtEndpointDefaultAction,
          static_cast<int8_t>(*input.egress_default),
          static_cast<int8_t>(FilterAction::kDeny));
      egress_off = writer.EndTable(egress_table);
    }

    uint32_t peer_off = 0;
    if (input.allowed_appcontainer_peer.has_value() && !input.allowed_appcontainer_peer->empty()) {
      peer_off = writer.CreateString(*input.allowed_appcontainer_peer);
    }

    uint32_t ingress_off = 0;
    if (uses_ingress) {
      auto ingress_table = writer.StartTable();
      writer.AddFieldScalar<int8_t>(
          ingress_table,
          kVtIngressHostLoopback,
          static_cast<int8_t>(input.ingress_host_loopback.value_or(FilterAction::kDeny)),
          static_cast<int8_t>(FilterAction::kDeny));
      writer.AddFieldScalar<int8_t>(
          ingress_table,
          kVtIngressDefaultAction,
          static_cast<int8_t>(input.ingress_default.value_or(FilterAction::kDeny)),
          static_cast<int8_t>(FilterAction::kDeny));
      ingress_off = writer.EndTable(ingress_table);
    }

    auto net_table = writer.StartTable();
    writer.AddFieldUOffset(net_table, kVtNetIngress, ingress_off);
    writer.AddFieldUOffset(net_table, kVtNetAllowedPeer, peer_off);
    writer.AddFieldUOffset(net_table, kVtNetEgress, egress_off);
    network_policy_off = writer.EndTable(net_table);
  }

  auto root = writer.StartTable();
  // Write larger fields first for compact alignment (same order as flatc-generated builders).
  writer.AddFieldScalar<uint64_t>(root, kVtPsecUiRestrictions, input.ui_restrictions, 0ULL);
  writer.AddFieldUOffset(root, kVtPsecFsEnumerate, fs_enum_off);
  writer.AddFieldUOffset(root, kVtPsecNetworkPolicy, network_policy_off);
  writer.AddFieldUOffset(root, kVtPsecFsDeny, fs_deny_off);
  writer.AddFieldUOffset(root, kVtPsecFsReadOnly, fs_ro_off);
  writer.AddFieldUOffset(root, kVtPsecFsReadWrite, fs_rw_off);
  writer.AddFieldUOffset(root, kVtPsecCapabilities, capabilities_off);
  writer.AddFieldSchemaVersion(root, kVtPsecVersion, major_version, minor_version);
  writer.AddFieldScalar<uint8_t>(
      root,
      kVtPsecDisallowWin32k,
      input.disallow_win32k_system_calls ? 1U : 0U,
      0U);
  const uint32_t root_off = writer.EndTable(root);

  return writer.Finish(root_off, {'P', 'S', 'E', 'C'});
}

}  // namespace psec

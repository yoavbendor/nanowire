// SPDX-License-Identifier: Apache-2.0
// nanowire/lldp.hpp — IEEE 802.1AB Link Layer Discovery Protocol (LLDP, EtherType 0x88CC):
// wire TLV header, zero-copy TLV range with structured accessors, and TLV builders.
//
//   wire::lldp_tlv_hdr                     2-byte [type:7][length:9] header layout
//   lldp_tlv, lldp_tlvs                    zero-copy TLV reader / range (stops at End TLV type 0)
//   lldp_sys_caps, lldp_mgmt_addr          decoded structured TLV values
//   lldp_tlv_builder, lldp_end             builders (stackable after eth{} / vlan{})
#ifndef NANOWIRE_LLDP_HPP_INCLUDED
#define NANOWIRE_LLDP_HPP_INCLUDED

#include <nanowire/core.hpp>

#include <optional>
#include <string_view>

namespace nanowire::wire {
/// 2-byte LLDP TLV header: [type:7][length:9] (big-endian / msb0).
struct lldp_tlv_hdr {
  nm::ubits<7> type;
  nm::ubits<9> length;
};
}  // namespace nanowire::wire

NANOM_DESCRIBE(nanowire::wire::lldp_tlv_hdr, type, length);

namespace nanowire {

static_assert(nm::wire_size_v<wire::lldp_tlv_hdr> == 2);

namespace lldp_tlv_type {
inline constexpr u8 end = 0, chassis_id = 1, port_id = 2, ttl = 3, port_description = 4, system_name = 5,
                    system_description = 6, system_capabilities = 7, management_address = 8, org_specific = 127;
}

/// Decoded System Capabilities TLV (type 7).
struct lldp_sys_caps {
  u16 supported = 0;
  u16 enabled = 0;
};

/// Decoded Management Address TLV (type 8).
struct lldp_mgmt_addr {
  u8 addr_subtype = 0;
  bytes addr{};
  u8 iface_subtype = 0;
  u32 iface_number = 0;
  bytes oid{};
};

/// One LLDP TLV (type 1..127; End-of-LLDPDU type 0 ends the range).
struct lldp_tlv {
  u8 type = 0;
  bytes value{};

  /// Leading subtype octet for Chassis ID (type 1) or Port ID (type 2).
  constexpr std::optional<u8> subtype() const noexcept {
    if ((type != lldp_tlv_type::chassis_id && type != lldp_tlv_type::port_id) || value.empty()) return std::nullopt;
    return u8(value[0]);
  }
  /// Payload after the subtype octet for Chassis ID / Port ID.
  constexpr bytes subtype_value() const noexcept { return value.size() > 1 ? value.subspan(1) : bytes{}; }

  /// Time-To-Live in seconds (type 3, >= 2 bytes).
  constexpr std::optional<u16> ttl_seconds() const noexcept {
    if (type != lldp_tlv_type::ttl || value.size() < 2) return std::nullopt;
    return detail::be16(value.data());
  }

  /// System Capabilities (type 7, >= 4 bytes).
  constexpr std::optional<lldp_sys_caps> sys_caps() const noexcept {
    if (type != lldp_tlv_type::system_capabilities || value.size() < 4) return std::nullopt;
    return lldp_sys_caps{detail::be16(value.data()), detail::be16(value.data() + 2)};
  }

  /// Management Address (type 8).
  constexpr std::optional<lldp_mgmt_addr> mgmt_addr() const noexcept {
    if (type != lldp_tlv_type::management_address || value.size() < 2) return std::nullopt;
    const u8 addr_str_len = u8(value[0]);
    if (addr_str_len < 1 || std::size_t(addr_str_len) + 1 > value.size()) return std::nullopt;
    lldp_mgmt_addr out{};
    out.addr_subtype = u8(value[1]);
    out.addr = value.subspan(2, std::size_t(addr_str_len) - 1);
    const std::size_t after = 1 + std::size_t(addr_str_len);
    if (after + 1 <= value.size()) out.iface_subtype = u8(value[after]);
    if (after + 5 <= value.size()) out.iface_number = detail::be32(value.data() + after + 1);
    if (after + 6 <= value.size()) {
      const u8 oid_len = u8(value[after + 5]);
      if (after + 6 + std::size_t(oid_len) <= value.size()) out.oid = value.subspan(after + 6, oid_len);
    }
    return out;
  }

  /// View value bytes as a UTF-8/ASCII string (System Name, System Description, Port Description).
  std::string_view as_string() const noexcept {
    return {reinterpret_cast<const char*>(value.data()), value.size()};
  }
};

/// Zero-copy range over LLDP TLVs. Stops at End-of-LLDPDU (type 0) or a truncated TLV.
class lldp_tlvs {
 public:
  constexpr explicit lldp_tlvs(bytes b) noexcept : b_(b) {}
  class iterator {
   public:
    using value_type = lldp_tlv;
    using difference_type = std::ptrdiff_t;
    constexpr iterator() = default;
    constexpr explicit iterator(bytes rest) noexcept : rest_(rest) { load(); }
    constexpr lldp_tlv operator*() const noexcept { return cur_; }
    constexpr iterator& operator++() noexcept {
      rest_ = rest_.subspan(step_);
      load();
      return *this;
    }
    constexpr iterator operator++(int) noexcept {
      auto t = *this;
      ++*this;
      return t;
    }
    constexpr bool operator==(std::default_sentinel_t) const noexcept { return step_ == 0; }

   private:
    constexpr void load() noexcept {
      step_ = 0;
      if (rest_.size() < 2) return;
      const u8 ty = field<wire::lldp_tlv_hdr, "type">(rest_.data());
      const u16 len = field<wire::lldp_tlv_hdr, "length">(rest_.data());
      if (ty == lldp_tlv_type::end || std::size_t(len) > rest_.size() - 2) return;
      cur_ = {ty, rest_.subspan(2, len)};
      step_ = 2 + std::size_t(len);
    }
    bytes rest_{};
    lldp_tlv cur_{};
    std::size_t step_ = 0;
  };
  constexpr iterator begin() const noexcept { return iterator(b_); }
  constexpr std::default_sentinel_t end() const noexcept { return {}; }

  /// True when every TLV fits and the sequence terminates cleanly with End-of-LLDPDU (type 0, length 0).
  constexpr bool well_formed() const noexcept {
    std::size_t i = 0;
    while (b_.size() - i >= 2) {
      const u8 ty = field<wire::lldp_tlv_hdr, "type">(b_.data() + i);
      const u16 len = field<wire::lldp_tlv_hdr, "length">(b_.data() + i);
      if (ty == lldp_tlv_type::end) return len == 0;
      if (std::size_t(len) > b_.size() - i - 2) return false;
      i += 2 + std::size_t(len);
    }
    return false;
  }

 private:
  bytes b_;
};

// ---------------------------------------------------------------------------------------------
// builders
// ---------------------------------------------------------------------------------------------

/// One LLDP TLV layer ([type:7][length:9][value]). Announces EtherType 0x88CC to eth{} / vlan{}.
struct lldp_tlv_layer {
  u8 type = 1;
  bytes value{};
  static constexpr u16 ethertype() noexcept { return nanowire::ethertype::lldp; }
  constexpr std::size_t size() const noexcept { return 2 + value.size(); }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    if (type > 127 || value.size() > 511) return false;
    if (emit_wire(wire::lldp_tlv_hdr{{type}, {u16(value.size())}}, p) != 2) return false;
    detail::copy_bytes(p + 2, value);
    return true;
  }
};

/// 2-byte End-of-LLDPDU terminator TLV (type 0, length 0).
struct lldp_end {
  static constexpr u16 ethertype() noexcept { return nanowire::ethertype::lldp; }
  static constexpr std::size_t size() noexcept { return 2; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    p[0] = std::byte{0};
    p[1] = std::byte{0};
    return true;
  }
};

}  // namespace nanowire

#endif  // NANOWIRE_LLDP_HPP_INCLUDED

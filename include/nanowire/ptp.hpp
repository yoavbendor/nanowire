// SPDX-License-Identifier: Apache-2.0
// nanowire/ptp.hpp — IEEE 1588v2 (PTPv2) & IEEE 802.1AS (gPTP) wire layouts, zero-copy views,
// TLV iteration, and fixed-size builders (L2 EtherType 0x88F7 and L4 UDP ports 319 / 320).
//
//   wire::ptp_hdr / wire::ptp_sync_body / wire::ptp_pdelay_req_body /
//   wire::ptp_delay_resp_body / wire::ptp_announce_body /
//   wire::ptp_tlv_hdr / wire::ptp_followup_info_tlv                     layouts
//   ptp_view, ptp_tlvs, ptp_timestamp, ptp_port_identity,
//   ptp_followup_info, ptp_announce_info                                zero-copy readers
//   ptp_header, ptp_sync_body, ptp_pdelay_req_body,
//   ptp_delay_resp_body, ptp_announce_body, ptp_followup_info_tlv       fixed-size builders
//
// Every wire struct is flat (no nested structs) so nanocraft frame templates can patch every field
// directly by path (e.g. "ptp.sequence_id", "ptp.correction_field", "ptp_sync.origin_seconds").
#ifndef NANOWIRE_PTP_HPP_INCLUDED
#define NANOWIRE_PTP_HPP_INCLUDED

#include <nanowire/core.hpp>

#include <array>
#include <cstdint>
#include <optional>

namespace nanowire::wire {

/// 34-byte common IEEE 1588v2 / 802.1AS header.
struct ptp_hdr {
  nm::ubits<4> transport_specific;
  nm::ubits<4> message_type;
  nm::ubits<4> reserved1;
  nm::ubits<4> version_ptp;
  nm::be<u16> message_length;
  u8 domain_number;
  u8 reserved2;
  nm::be<u16> flags;
  nm::be<std::int64_t> correction_field;  // scaled nanoseconds (ns * 2^16)
  nm::be<u32> reserved3;
  std::array<u8, 8> clock_identity;       // sourcePortIdentity.clockIdentity
  nm::be<u16> port_number;                // sourcePortIdentity.portNumber
  nm::be<u16> sequence_id;
  u8 control_field;
  std::int8_t log_message_interval;
};

/// 10-byte timestamp body used by Sync, Delay_Req, and Follow_Up (before TLVs).
struct ptp_sync_body {
  nm::ubits<48> origin_seconds;
  nm::be<u32> origin_nanoseconds;
};

/// 20-byte Pdelay_Req body (originTimestamp + 10 reserved bytes).
struct ptp_pdelay_req_body {
  nm::ubits<48> origin_seconds;
  nm::be<u32> origin_nanoseconds;
  std::array<u8, 10> reserved;
};

/// 20-byte body used by Delay_Resp, Pdelay_Resp, and Pdelay_Resp_Follow_Up.
struct ptp_delay_resp_body {
  nm::ubits<48> timestamp_seconds;
  nm::be<u32> timestamp_nanoseconds;
  std::array<u8, 8> requesting_clock_identity;
  nm::be<u16> requesting_port_number;
};

/// 30-byte fixed Announce body (before optional Path Trace TLV).
struct ptp_announce_body {
  nm::ubits<48> origin_seconds;
  nm::be<u32> origin_nanoseconds;
  nm::be<std::int16_t> current_utc_offset;
  u8 reserved;
  u8 grandmaster_priority1;
  u8 grandmaster_clock_class;
  u8 grandmaster_clock_accuracy;
  nm::be<u16> grandmaster_offset_scaled_log_variance;
  u8 grandmaster_priority2;
  std::array<u8, 8> grandmaster_identity;
  nm::be<u16> steps_removed;
  u8 time_source;
};

/// 4-byte PTP TLV header.
struct ptp_tlv_hdr {
  nm::be<u16> type;
  nm::be<u16> length;
};

/// 32-byte 802.1AS Follow_Up Information TLV (organization extension: 00-80-C2, subType 1).
struct ptp_followup_info_tlv {
  nm::be<u16> type;
  nm::be<u16> length;
  std::array<u8, 3> organization_id;
  std::array<u8, 3> organization_sub_type;
  nm::be<std::int32_t> cumulative_scaled_rate_offset;
  nm::be<u16> gm_time_base_indicator;
  std::array<u8, 12> last_gm_phase_change;
  nm::be<std::int32_t> scaled_last_gm_freq_change;
};

}  // namespace nanowire::wire

NANOM_DESCRIBE(nanowire::wire::ptp_hdr, transport_specific, message_type, reserved1, version_ptp, message_length,
               domain_number, reserved2, flags, correction_field, reserved3, clock_identity, port_number, sequence_id,
               control_field, log_message_interval);
NANOM_DESCRIBE(nanowire::wire::ptp_sync_body, origin_seconds, origin_nanoseconds);
NANOM_DESCRIBE(nanowire::wire::ptp_pdelay_req_body, origin_seconds, origin_nanoseconds, reserved);
NANOM_DESCRIBE(nanowire::wire::ptp_delay_resp_body, timestamp_seconds, timestamp_nanoseconds,
               requesting_clock_identity, requesting_port_number);
NANOM_DESCRIBE(nanowire::wire::ptp_announce_body, origin_seconds, origin_nanoseconds, current_utc_offset, reserved,
               grandmaster_priority1, grandmaster_clock_class, grandmaster_clock_accuracy,
               grandmaster_offset_scaled_log_variance, grandmaster_priority2, grandmaster_identity, steps_removed,
               time_source);
NANOM_DESCRIBE(nanowire::wire::ptp_tlv_hdr, type, length);
NANOM_DESCRIBE(nanowire::wire::ptp_followup_info_tlv, type, length, organization_id, organization_sub_type,
               cumulative_scaled_rate_offset, gm_time_base_indicator, last_gm_phase_change,
               scaled_last_gm_freq_change);

namespace nanowire {

static_assert(nm::wire_size_v<wire::ptp_hdr> == 34 && nm::wire_size_v<wire::ptp_sync_body> == 10 &&
              nm::wire_size_v<wire::ptp_pdelay_req_body> == 20 && nm::wire_size_v<wire::ptp_delay_resp_body> == 20 &&
              nm::wire_size_v<wire::ptp_announce_body> == 30 && nm::wire_size_v<wire::ptp_tlv_hdr> == 4 &&
              nm::wire_size_v<wire::ptp_followup_info_tlv> == 32);

namespace port {
inline constexpr u16 ptp_event = 319, ptp_general = 320;
}

namespace ptp_msg_type {
inline constexpr u8 sync = 0x0, delay_req = 0x1, pdelay_req = 0x2, pdelay_resp = 0x3, follow_up = 0x8,
                    delay_resp = 0x9, pdelay_resp_follow_up = 0xA, announce = 0xB, signaling = 0xC, management = 0xD;
}

namespace ptp_tlv_type {
inline constexpr u16 organization_extension = 0x0003, path_trace = 0x0008;
}

/// Decoded 80-bit PTP timestamp (48-bit seconds + 32-bit nanoseconds).
struct ptp_timestamp {
  u64 seconds = 0;
  u32 nanoseconds = 0;
  constexpr bool operator==(const ptp_timestamp&) const = default;
};

/// Decoded 10-byte PTP port identity.
struct ptp_port_identity {
  std::array<u8, 8> clock_identity{};
  u16 port_number = 0;
  constexpr bool operator==(const ptp_port_identity&) const = default;
};

/// Decoded 802.1AS Follow_Up Information TLV fields.
struct ptp_followup_info {
  std::array<u8, 3> organization_id{0x00, 0x80, 0xC2};
  std::array<u8, 3> organization_sub_type{0x00, 0x00, 0x01};
  std::int32_t cumulative_scaled_rate_offset = 0;
  u16 gm_time_base_indicator = 0;
  std::array<u8, 12> last_gm_phase_change{};
  std::int32_t scaled_last_gm_freq_change = 0;
};

/// Decoded fixed Announce body fields.
struct ptp_announce_info {
  ptp_timestamp origin_timestamp{};
  std::int16_t current_utc_offset = 0;
  u8 grandmaster_priority1 = 0;
  u8 grandmaster_clock_class = 0;
  u8 grandmaster_clock_accuracy = 0;
  u16 grandmaster_offset_scaled_log_variance = 0;
  u8 grandmaster_priority2 = 0;
  std::array<u8, 8> grandmaster_identity{};
  u16 steps_removed = 0;
  u8 time_source = 0;
};

/// One PTP TLV: [type:16][length:16][value:length bytes].
struct ptp_tlv {
  u16 type = 0;
  bytes value{};
};

/// Zero-copy range over PTP TLVs. Stops at the end or at a truncated TLV.
class ptp_tlvs {
 public:
  constexpr explicit ptp_tlvs(bytes b) noexcept : b_(b) {}
  class iterator {
   public:
    using value_type = ptp_tlv;
    using difference_type = std::ptrdiff_t;
    constexpr iterator() = default;
    constexpr explicit iterator(bytes rest) noexcept : rest_(rest) { load(); }
    constexpr ptp_tlv operator*() const noexcept { return cur_; }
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
      if (rest_.size() < 4) return;
      const u16 ty = detail::be16(rest_.data());
      const u16 len = detail::be16(rest_.data() + 2);
      if (std::size_t(len) > rest_.size() - 4) return;
      cur_ = {ty, rest_.subspan(4, len)};
      step_ = 4 + std::size_t(len);
    }
    bytes rest_{};
    ptp_tlv cur_{};
    std::size_t step_ = 0;
  };
  constexpr iterator begin() const noexcept { return iterator(b_); }
  constexpr std::default_sentinel_t end() const noexcept { return {}; }
  constexpr bool well_formed() const noexcept {
    std::size_t i = 0;
    while (i < b_.size()) {
      if (b_.size() - i < 4) return false;
      const u16 len = detail::be16(b_.data() + i + 2);
      if (std::size_t(len) > b_.size() - i - 4) return false;
      i += 4 + std::size_t(len);
    }
    return true;
  }

 private:
  bytes b_;
};

/// Zero-copy view of one IEEE 1588v2 / 802.1AS PTP message.
class ptp_view {
 public:
  static constexpr std::size_t header_size = 34;

  /// Validates once: >= 34 bytes and message_length >= 34.
  static constexpr std::optional<ptp_view> parse(bytes b) noexcept {
    if (b.size() < header_size) return std::nullopt;
    const u16 ml = detail::be16(b.data() + 2);
    if (ml < header_size) return std::nullopt;
    return ptp_view(b.data(), b.size());
  }
  constexpr ptp_view(const std::byte* p, std::size_t n) noexcept : p_(p), n_(n) {}

  constexpr u8 transport_specific() const noexcept { return field<wire::ptp_hdr, "transport_specific">(p_); }
  constexpr u8 message_type() const noexcept { return field<wire::ptp_hdr, "message_type">(p_); }
  constexpr u8 version() const noexcept { return field<wire::ptp_hdr, "version_ptp">(p_); }
  constexpr u16 message_length() const noexcept { return field<wire::ptp_hdr, "message_length">(p_); }
  constexpr u8 domain_number() const noexcept { return u8(p_[4]); }
  constexpr u16 flags() const noexcept { return field<wire::ptp_hdr, "flags">(p_); }
  constexpr std::int64_t correction_field() const noexcept { return field<wire::ptp_hdr, "correction_field">(p_); }
  constexpr std::array<u8, 8> clock_identity() const noexcept { return detail::load_array<8>(p_ + 20); }
  constexpr u16 port_number() const noexcept { return field<wire::ptp_hdr, "port_number">(p_); }
  constexpr ptp_port_identity source_port_identity() const noexcept { return {clock_identity(), port_number()}; }
  constexpr u16 sequence_id() const noexcept { return field<wire::ptp_hdr, "sequence_id">(p_); }
  constexpr u8 control_field() const noexcept { return u8(p_[32]); }
  constexpr std::int8_t log_message_interval() const noexcept { return static_cast<std::int8_t>(u8(p_[33])); }

  constexpr bool truncated() const noexcept { return message_length() > n_; }
  /// Message bytes bounded by message_length and available capture bytes.
  constexpr bytes raw() const noexcept {
    const std::size_t ml = message_length();
    return {p_, ml < n_ ? ml : n_};
  }
  /// Bytes after the 34-byte common header, bounded by message_length.
  constexpr bytes body() const noexcept {
    const bytes r = raw();
    return r.size() > header_size ? r.subspan(header_size) : bytes{};
  }

  /// Leading 10-byte timestamp present in Sync, Delay_Req, Pdelay_Req, Pdelay_Resp, Follow_Up,
  /// Delay_Resp, Pdelay_Resp_Follow_Up, and Announce.
  constexpr std::optional<ptp_timestamp> timestamp() const noexcept {
    const bytes b = body();
    if (b.size() < 10) return std::nullopt;
    return ptp_timestamp{field<wire::ptp_sync_body, "origin_seconds">(b.data()),
                         field<wire::ptp_sync_body, "origin_nanoseconds">(b.data())};
  }

  /// requestingPortIdentity for Delay_Resp, Pdelay_Resp, and Pdelay_Resp_Follow_Up.
  constexpr std::optional<ptp_port_identity> requesting_port_identity() const noexcept {
    const u8 mt = message_type();
    if (mt != ptp_msg_type::delay_resp && mt != ptp_msg_type::pdelay_resp && mt != ptp_msg_type::pdelay_resp_follow_up)
      return std::nullopt;
    const bytes b = body();
    if (b.size() < 20) return std::nullopt;
    return ptp_port_identity{detail::load_array<8>(b.data() + 10),
                             field<wire::ptp_delay_resp_body, "requesting_port_number">(b.data())};
  }

  /// Fixed Announce body fields (nullopt when message_type != Announce or body < 30 bytes).
  constexpr std::optional<ptp_announce_info> announce() const noexcept {
    if (message_type() != ptp_msg_type::announce) return std::nullopt;
    const bytes b = body();
    if (b.size() < 30) return std::nullopt;
    const std::byte* q = b.data();
    return ptp_announce_info{
        {field<wire::ptp_announce_body, "origin_seconds">(q), field<wire::ptp_announce_body, "origin_nanoseconds">(q)},
        field<wire::ptp_announce_body, "current_utc_offset">(q),
        u8(q[13]),
        u8(q[14]),
        u8(q[15]),
        field<wire::ptp_announce_body, "grandmaster_offset_scaled_log_variance">(q),
        u8(q[18]),
        detail::load_array<8>(q + 19),
        field<wire::ptp_announce_body, "steps_removed">(q),
        u8(q[29]),
    };
  }

  /// Byte offset within body() where trailing TLVs begin for known message types.
  constexpr std::size_t tlv_offset_in_body() const noexcept {
    switch (message_type()) {
      case ptp_msg_type::sync:
      case ptp_msg_type::delay_req:
      case ptp_msg_type::follow_up: return 10;
      case ptp_msg_type::pdelay_req:
      case ptp_msg_type::pdelay_resp:
      case ptp_msg_type::delay_resp:
      case ptp_msg_type::pdelay_resp_follow_up: return 20;
      case ptp_msg_type::announce: return 30;
      default: return 0;
    }
  }

  /// Zero-copy range over trailing TLVs after the message's fixed body.
  constexpr ptp_tlvs tlvs() const noexcept {
    const bytes b = body();
    const std::size_t off = tlv_offset_in_body();
    return ptp_tlvs(off <= b.size() ? b.subspan(off) : bytes{});
  }

  /// Decoded 802.1AS Follow_Up Information TLV (when present in a Follow_Up message).
  constexpr std::optional<ptp_followup_info> follow_up_info() const noexcept {
    if (message_type() != ptp_msg_type::follow_up) return std::nullopt;
    for (auto tlv : tlvs()) {
      if (tlv.type == ptp_tlv_type::organization_extension && tlv.value.size() >= 28) {
        const std::byte* v = tlv.value.data();
        return ptp_followup_info{
            detail::load_array<3>(v),
            detail::load_array<3>(v + 3),
            static_cast<std::int32_t>(detail::be32(v + 6)),
            detail::be16(v + 10),
            detail::load_array<12>(v + 12),
            static_cast<std::int32_t>(detail::be32(v + 24)),
        };
      }
    }
    return std::nullopt;
  }

  /// Raw Path Trace TLV value bytes (sequence of 8-byte clock identities) if present on Announce.
  constexpr bytes path_trace_bytes() const noexcept {
    if (message_type() != ptp_msg_type::announce) return {};
    for (auto tlv : tlvs())
      if (tlv.type == ptp_tlv_type::path_trace) return tlv.value;
    return {};
  }
  constexpr std::size_t path_trace_count() const noexcept { return path_trace_bytes().size() / 8; }
  constexpr std::array<u8, 8> path_trace_entry(std::size_t i) const noexcept {
    return detail::load_array<8>(path_trace_bytes().data() + i * 8);
  }

 private:
  const std::byte* p_;
  std::size_t n_;
};

// ---------------------------------------------------------------------------------------------
// builders (fixed-size layers, compatible with build_frame() and nanocraft::compile())
// ---------------------------------------------------------------------------------------------

/// 34-byte PTP / gPTP common header layer. `message_length` defaults to 34 + bytes after it.
/// Announces EtherType 0x88F7 to an enclosing eth{} / vlan{} layer; also stacks cleanly after udp{}.
struct ptp_header {
  u8 transport_specific = 1;  // 1 for 802.1AS gPTP, 0 for IEEE 1588 default
  u8 message_type = ptp_msg_type::sync;
  u8 version = 2;
  u8 domain_number = 0;
  u16 flags = 0;
  std::int64_t correction_field = 0;
  std::array<u8, 8> clock_identity{};
  u16 port_number = 1;
  u16 sequence_id = 0;
  u8 control_field = 0;
  std::int8_t log_message_interval = 0;
  std::optional<u16> message_length{};  // override (default: 34 + after)

  static constexpr std::size_t size() noexcept { return 34; }
  static constexpr u16 ethertype() noexcept { return nanowire::ethertype::ptp; }
  constexpr bool write(std::byte* p, const build_ctx& c = {}) const noexcept {
    if (transport_specific > 0xF || message_type > 0xF || version > 0xF) return false;
    if (!message_length && c.after > 0xFFFFu - 34) return false;
    wire::ptp_hdr h{};
    h.transport_specific = transport_specific;
    h.message_type = message_type;
    h.reserved1 = 0;
    h.version_ptp = version;
    h.message_length = message_length ? *message_length : u16(34 + c.after);
    h.domain_number = domain_number;
    h.reserved2 = 0;
    h.flags = flags;
    h.correction_field = correction_field;
    h.reserved3 = 0;
    h.clock_identity = clock_identity;
    h.port_number = port_number;
    h.sequence_id = sequence_id;
    h.control_field = control_field;
    h.log_message_interval = log_message_interval;
    return emit_wire(h, p) == 34;
  }
};

/// 10-byte timestamp body layer (Sync, Delay_Req, Follow_Up).
struct ptp_sync_body {
  u64 seconds = 0;
  u32 nanoseconds = 0;
  static constexpr std::size_t size() noexcept { return 10; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    if (seconds > 0xFFFFFFFFFFFFull) return false;
    return emit_wire(wire::ptp_sync_body{{seconds}, nanoseconds}, p) == 10;
  }
};

/// 20-byte Pdelay_Req body layer.
struct ptp_pdelay_req_body {
  u64 seconds = 0;
  u32 nanoseconds = 0;
  static constexpr std::size_t size() noexcept { return 20; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    if (seconds > 0xFFFFFFFFFFFFull) return false;
    return emit_wire(wire::ptp_pdelay_req_body{{seconds}, nanoseconds, {}}, p) == 20;
  }
};

/// 20-byte Delay_Resp / Pdelay_Resp / Pdelay_Resp_Follow_Up body layer.
struct ptp_delay_resp_body {
  u64 seconds = 0;
  u32 nanoseconds = 0;
  std::array<u8, 8> requesting_clock_identity{};
  u16 requesting_port_number = 1;
  static constexpr std::size_t size() noexcept { return 20; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    if (seconds > 0xFFFFFFFFFFFFull) return false;
    return emit_wire(wire::ptp_delay_resp_body{{seconds}, nanoseconds, requesting_clock_identity,
                                               requesting_port_number},
                     p) == 20;
  }
};

/// 30-byte fixed Announce body layer.
struct ptp_announce_body {
  u64 seconds = 0;
  u32 nanoseconds = 0;
  std::int16_t current_utc_offset = 37;
  u8 grandmaster_priority1 = 128;
  u8 grandmaster_clock_class = 248;
  u8 grandmaster_clock_accuracy = 0xFE;
  u16 grandmaster_offset_scaled_log_variance = 0x4E5D;
  u8 grandmaster_priority2 = 128;
  std::array<u8, 8> grandmaster_identity{};
  u16 steps_removed = 0;
  u8 time_source = 0xA0;  // internal oscillator
  static constexpr std::size_t size() noexcept { return 30; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    if (seconds > 0xFFFFFFFFFFFFull) return false;
    return emit_wire(wire::ptp_announce_body{{seconds},
                                             nanoseconds,
                                             current_utc_offset,
                                             0,
                                             grandmaster_priority1,
                                             grandmaster_clock_class,
                                             grandmaster_clock_accuracy,
                                             grandmaster_offset_scaled_log_variance,
                                             grandmaster_priority2,
                                             grandmaster_identity,
                                             steps_removed,
                                             time_source},
                     p) == 30;
  }
};

/// 32-byte 802.1AS Follow_Up Information TLV layer.
struct ptp_followup_info_tlv {
  std::array<u8, 3> organization_id{0x00, 0x80, 0xC2};
  std::array<u8, 3> organization_sub_type{0x00, 0x00, 0x01};
  std::int32_t cumulative_scaled_rate_offset = 0;
  u16 gm_time_base_indicator = 0;
  std::array<u8, 12> last_gm_phase_change{};
  std::int32_t scaled_last_gm_freq_change = 0;
  static constexpr std::size_t size() noexcept { return 32; }
  constexpr bool write(std::byte* p, const build_ctx& = {}) const noexcept {
    return emit_wire(wire::ptp_followup_info_tlv{ptp_tlv_type::organization_extension, 28, organization_id,
                                                 organization_sub_type, cumulative_scaled_rate_offset,
                                                 gm_time_base_indicator, last_gm_phase_change,
                                                 scaled_last_gm_freq_change},
                     p) == 32;
  }
};

}  // namespace nanowire

#endif  // NANOWIRE_PTP_HPP_INCLUDED

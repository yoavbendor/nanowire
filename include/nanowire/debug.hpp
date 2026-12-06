// SPDX-License-Identifier: Apache-2.0
// nanowire/debug.hpp — Wireshark-style field-by-field packet & wire-header explainer built on
// <nanom/debug.hpp>. Opt-in diagnostic header (never included by packet.hpp or core.hpp).
//
//   auto pkt = nanowire::packet::parse(frame);
//   std::puts(nanowire::explain_packet(pkt).c_str());
//   std::puts(nanowire::explain_layer<nanowire::wire::ipv4_hdr>(ip_bytes).c_str());
#ifndef NANOWIRE_DEBUG_HPP_INCLUDED
#define NANOWIRE_DEBUG_HPP_INCLUDED

#include <nanom/debug.hpp>
#include <nanowire/lldp.hpp>
#include <nanowire/packet.hpp>
#include <nanowire/ptp.hpp>

#include <string>

namespace nanowire {

/// Field-by-field wire breakdown of a single described nanowire::wire::* struct.
template <nm::Described W>
inline std::string explain_layer(bytes b, std::endian order = std::endian::big) {
  return nm::explain<W>(b, order);
}

/// Multi-layer Wireshark-style dump of a parsed packet (L2 Ethernet/VLAN, L3 IPv4/IPv6, L4 UDP/TCP,
/// and L2/L5 PTP, LLDP, or SOME/IP when recognized).
inline std::string explain_packet(const packet& pkt) {
  std::string out;
  out += "=== packet (" + std::to_string(pkt.size()) + " bytes";
  if (pkt.is_fragment()) out += ", fragment";
  if (pkt.is_malformed()) out += ", malformed";
  out += ") ===\n";

  if (auto e = pkt.eth()) {
    out += "-- Ethernet [offset 0] --\n";
    out += nm::explain<wire::eth_hdr>(pkt.data().first(14), std::endian::big);
  }
  for (std::size_t i = 0; i < pkt.vlan_count(); ++i) {
    const std::size_t off = 14 + 4 * i;
    out += "-- VLAN[" + std::to_string(i) + "] [offset " + std::to_string(off) + "] --\n";
    out += nm::explain<wire::vlan_tag>(pkt.data().subspan(off, 4), std::endian::big);
  }

  if (auto ip4 = pkt.ipv4()) {
    out += "-- IPv4 [offset " + std::to_string(pkt.l3_offset()) + ", hdr " + std::to_string(ip4->header_size()) +
           "B] --\n";
    out += nm::explain<wire::ipv4_hdr>(ip4->header().first(20), std::endian::big);
  } else if (auto ip6 = pkt.ipv6()) {
    out += "-- IPv6 [offset " + std::to_string(pkt.l3_offset()) + "] --\n";
    out += nm::explain<wire::ipv6_hdr>(ip6->header(), std::endian::big);
  }

  if (auto u = pkt.udp()) {
    out += "-- UDP [offset " + std::to_string(pkt.l4_offset()) + "] --\n";
    out += nm::explain<wire::udp_hdr>(pkt.data().subspan(pkt.l4_offset(), 8), std::endian::big);
  } else if (auto t = pkt.tcp()) {
    out += "-- TCP [offset " + std::to_string(pkt.l4_offset()) + ", hdr " + std::to_string(t->header_size()) +
           "B] --\n";
    out += nm::explain<wire::tcp_hdr>(pkt.data().subspan(pkt.l4_offset(), 20), std::endian::big);
  }

  if (auto p = pkt.ptp()) {
    out += "-- PTP [msg_type " + std::to_string(p->message_type()) + ", len " + std::to_string(p->message_length()) +
           "B] --\n";
    out += nm::explain<wire::ptp_hdr>(p->raw().first(34), std::endian::big);
  } else if (pkt.ethertype() == ethertype::lldp) {
    out += "-- LLDP [offset " + std::to_string(pkt.l3_offset()) + "] --\n";
    std::size_t idx = 0;
    for (auto tlv : pkt.lldp()) {
      out += "  tlv[" + std::to_string(idx++) + "] type=" + std::to_string(tlv.type) +
             " len=" + std::to_string(tlv.value.size()) + "\n";
    }
  } else if (auto s = pkt.someip()) {
    out += "-- SOME/IP [offset " + std::to_string(pkt.payload_offset()) + "] --\n";
    out += nm::explain<wire::someip_hdr>(pkt.payload().first(16), std::endian::big);
  } else if (!pkt.payload().empty()) {
    out += "-- Payload (" + std::to_string(pkt.payload().size()) + " bytes) --\n";
  }

  return out;
}

}  // namespace nanowire

#endif  // NANOWIRE_DEBUG_HPP_INCLUDED

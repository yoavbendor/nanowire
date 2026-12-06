// SPDX-License-Identifier: Apache-2.0
// nanowire/e2e.hpp — AUTOSAR E2E (End-to-End) protection bridge for nanowire PDUs.
//
// Thin zero-allocation wrapper over <nanom/layout/e2e.hpp> supporting Profiles 1, 2, 4, 5, 6, 7,
// 11, and 22 on nanowire::pdu_view (SoAd / IpduM) and raw payload spans, plus an `e2e_soad_pdu`
// builder layer that protects the PDU payload in place during build_frame().
//
//   nanowire::e2e::config cfg{.prof = nanowire::e2e::profile::p05, .data_id = 0x1234};
//   nanowire::e2e::protector tx(cfg);
//   nanowire::e2e::checker   rx(cfg);
//
//   // Protect on send (SoAd PDU):
//   auto frame = nanowire::make_frame(eth{}, ipv4{}, udp{},
//                                     nanowire::e2e_soad_pdu{.id = 0x42, .data = payload, .protector = &tx});
//   // Verify on receive:
//   for (auto pdu : nanowire::soad_pdus(pkt.payload()))
//     auto st = nanowire::e2e::check_pdu(rx, pdu);
#ifndef NANOWIRE_E2E_HPP_INCLUDED
#define NANOWIRE_E2E_HPP_INCLUDED

#include <nanom/layout/e2e.hpp>
#include <nanowire/autosar_pdu.hpp>

namespace nanowire {

namespace e2e {

using nanom::layout::e2e::checker;
using nanom::layout::e2e::config;
using nanom::layout::e2e::counter_max;
using nanom::layout::e2e::data_id_mode;
using nanom::layout::e2e::header_bytes;
using nanom::layout::e2e::profile;
using nanom::layout::e2e::protector;
using nanom::layout::e2e::required_length;
using nanom::layout::e2e::status;
using nanom::layout::e2e::status_name;
using nanom::layout::e2e::usable;

/// Verify an AUTOSAR E2E-protected PDU view (from soad_pdus / ipdum_pdus).
inline status check_pdu(checker& rx, pdu_view pdu) noexcept { return rx.check(pdu.data); }

/// Protect a mutable PDU payload buffer in place.
inline bool protect_pdu(protector& tx, mut_bytes data) noexcept { return tx.protect(data); }

}  // namespace e2e

/// One SoAd PDU-over-IP record whose payload is E2E-protected in place while writing.
/// `data` must already reserve space for the E2E header at `protector`'s configured offset.
struct e2e_soad_pdu {
  u32 id = 0;
  bytes data{};
  e2e::protector* protector = nullptr;
  std::optional<u32> length{};  // override

  constexpr std::size_t size() const noexcept { return 8 + data.size(); }
  bool write(std::byte* p, const build_ctx&) const noexcept {
    if (!protector) return false;
    if (!length && data.size() > 0xffffffffu) return false;
    if (emit_wire(wire::soad_pdu_hdr{id, length ? *length : u32(data.size())}, p) != 8) return false;
    detail::copy_bytes(p + 8, data);
    return protector->protect(mut_bytes{p + 8, data.size()});
  }
};

}  // namespace nanowire

#endif  // NANOWIRE_E2E_HPP_INCLUDED

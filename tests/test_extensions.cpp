// SPDX-License-Identifier: Apache-2.0
// Tests for nanom-181cfad integration: property round-trips across all nanowire::wire::* structs,
// IEEE 1588v2 / 802.1AS PTP, IEEE 802.1AB LLDP, AUTOSAR E2E, and nanowire/debug.hpp.
#include "check.hpp"

#include <nanom/testing.hpp>
#include <nanowire/debug.hpp>
#include <nanowire/nanowire.hpp>

#include <array>
#include <cstdint>
#include <string_view>
#include <vector>

using namespace nanowire;

namespace {
template <class W>
void verify_wire_roundtrip(const char* name) {
  auto rep = nm::test::check_roundtrip<W>({.trials = 64, .seed = 0xC0FFEE1234ULL, .order = std::endian::big});
  if (!rep.ok) {
    std::fprintf(stderr, "roundtrip failed for %s: %s\n", name, rep.failure.c_str());
  }
  CHECK(rep.ok);
}
}  // namespace

TEST(wire_struct_property_roundtrips) {
  verify_wire_roundtrip<wire::eth_hdr>("eth_hdr");
  verify_wire_roundtrip<wire::vlan_tag>("vlan_tag");
  verify_wire_roundtrip<wire::ipv4_hdr>("ipv4_hdr");
  verify_wire_roundtrip<wire::ipv6_hdr>("ipv6_hdr");
  verify_wire_roundtrip<wire::ipv6_frag_hdr>("ipv6_frag_hdr");
  verify_wire_roundtrip<wire::ipv6_srh_hdr>("ipv6_srh_hdr");
  verify_wire_roundtrip<wire::udp_hdr>("udp_hdr");
  verify_wire_roundtrip<wire::tcp_hdr>("tcp_hdr");
  verify_wire_roundtrip<wire::someip_hdr>("someip_hdr");
  verify_wire_roundtrip<wire::someip_tp_hdr>("someip_tp_hdr");
  verify_wire_roundtrip<wire::sd_header>("sd_header");
  verify_wire_roundtrip<wire::sd_service_entry>("sd_service_entry");
  verify_wire_roundtrip<wire::sd_eventgroup_entry>("sd_eventgroup_entry");
  verify_wire_roundtrip<wire::sd_options_length>("sd_options_length");
  verify_wire_roundtrip<wire::sd_option_hdr>("sd_option_hdr");
  verify_wire_roundtrip<wire::sd_ipv4_option>("sd_ipv4_option");
  verify_wire_roundtrip<wire::sd_ipv6_option>("sd_ipv6_option");
  verify_wire_roundtrip<wire::sd_load_balancing_option>("sd_load_balancing_option");
  verify_wire_roundtrip<wire::soad_pdu_hdr>("soad_pdu_hdr");
  verify_wire_roundtrip<wire::ipdum_short_hdr>("ipdum_short_hdr");
  verify_wire_roundtrip<wire::ipdum_long_hdr>("ipdum_long_hdr");
  verify_wire_roundtrip<wire::ipdum_short_hdr_le>("ipdum_short_hdr_le");
  verify_wire_roundtrip<wire::ipdum_long_hdr_le>("ipdum_long_hdr_le");
  verify_wire_roundtrip<wire::ptp_hdr>("ptp_hdr");
  verify_wire_roundtrip<wire::ptp_sync_body>("ptp_sync_body");
  verify_wire_roundtrip<wire::ptp_pdelay_req_body>("ptp_pdelay_req_body");
  verify_wire_roundtrip<wire::ptp_delay_resp_body>("ptp_delay_resp_body");
  verify_wire_roundtrip<wire::ptp_announce_body>("ptp_announce_body");
  verify_wire_roundtrip<wire::ptp_tlv_hdr>("ptp_tlv_hdr");
  verify_wire_roundtrip<wire::ptp_followup_info_tlv>("ptp_followup_info_tlv");
  verify_wire_roundtrip<wire::lldp_tlv_hdr>("lldp_tlv_hdr");
}

TEST(ptp_l2_and_udp_roundtrip) {
  static_assert(sizeof(packet) == 48);
  const std::array<u8, 8> cid{0x00, 0x1B, 0x19, 0xFF, 0xFE, 0x00, 0x12, 0x34};
  const std::array<u8, 8> rcid{0xAA, 0xBB, 0xCC, 0xFF, 0xFE, 0xDD, 0xEE, 0x01};

  // 1. L2 gPTP Follow_Up + 802.1AS Follow_Up Info TLV
  auto f1 = make_frame(
      eth{.dst = mac("01:80:c2:00:00:0e"), .src = mac("02:00:00:00:00:01")},
      vlan{.vid = 10, .pcp = 6},
      ptp_header{.transport_specific = 1,
                 .message_type = ptp_msg_type::follow_up,
                 .version = 2,
                 .domain_number = 0,
                 .flags = 0x0200,
                 .correction_field = -123456,
                 .clock_identity = cid,
                 .port_number = 3,
                 .sequence_id = 42,
                 .control_field = 2,
                 .log_message_interval = -3},
      ptp_sync_body{.seconds = 0x000012345678ULL, .nanoseconds = 987654321u},
      ptp_followup_info_tlv{.cumulative_scaled_rate_offset = -512,
                            .gm_time_base_indicator = 7,
                            .scaled_last_gm_freq_change = 1024});
  CHECK(bool(f1));
  const auto pkt1 = packet::parse(*f1);
  CHECK_EQ(pkt1.ethertype(), ethertype::ptp);
  auto p1 = pkt1.ptp();
  CHECK(p1.has_value());
  CHECK_EQ(p1->transport_specific(), 1u);
  CHECK_EQ(p1->message_type(), ptp_msg_type::follow_up);
  CHECK_EQ(p1->version(), 2u);
  CHECK_EQ(p1->message_length(), 34u + 10u + 32u);
  CHECK_EQ(p1->correction_field(), -123456);
  CHECK(p1->source_port_identity() == (ptp_port_identity{cid, 3}));
  CHECK_EQ(p1->sequence_id(), 42u);
  CHECK_EQ(p1->log_message_interval(), -3);
  CHECK(!p1->truncated());
  CHECK(p1->timestamp().has_value());
  CHECK_EQ(p1->timestamp()->seconds, 0x000012345678ULL);
  CHECK_EQ(p1->timestamp()->nanoseconds, 987654321u);
  CHECK(p1->tlvs().well_formed());
  auto fui = p1->follow_up_info();
  CHECK(fui.has_value());
  CHECK_EQ(fui->cumulative_scaled_rate_offset, -512);
  CHECK_EQ(fui->gm_time_base_indicator, 7u);
  CHECK_EQ(fui->scaled_last_gm_freq_change, 1024);

  // 2. L4 PTPv2 over UDP port 319 (Sync)
  auto f2 = make_frame(eth{}, ipv4{.src = ip4("10.0.0.1"), .dst = ip4("224.0.1.129")},
                       udp{.src_port = port::ptp_event, .dst_port = port::ptp_event},
                       ptp_header{.transport_specific = 0, .message_type = ptp_msg_type::sync, .sequence_id = 99},
                       ptp_sync_body{.seconds = 1700000000ULL, .nanoseconds = 500u});
  CHECK(bool(f2));
  const auto pkt2 = packet::parse(*f2);
  auto p2 = pkt2.ptp();
  CHECK(p2.has_value());
  CHECK_EQ(p2->message_type(), ptp_msg_type::sync);
  CHECK_EQ(p2->sequence_id(), 99u);
  CHECK_EQ(p2->timestamp()->seconds, 1700000000ULL);
  CHECK(!p2->requesting_port_identity().has_value());

  // 3. Pdelay_Resp (requestingPortIdentity)
  auto f3 = make_frame(eth{},
                       ptp_header{.message_type = ptp_msg_type::pdelay_resp, .sequence_id = 5},
                       ptp_delay_resp_body{.seconds = 100,
                                           .nanoseconds = 200,
                                           .requesting_clock_identity = rcid,
                                           .requesting_port_number = 9});
  CHECK(bool(f3));
  auto p3 = packet::parse(*f3).ptp();
  CHECK(p3.has_value());
  CHECK(p3->requesting_port_identity().has_value());
  CHECK(*p3->requesting_port_identity() == (ptp_port_identity{rcid, 9}));

  // 4. Announce + Path Trace TLV (2 entries)
  std::array<std::byte, 4 + 16> pt_tlv{};
  pt_tlv[0] = std::byte{0x00};
  pt_tlv[1] = std::byte{0x08};  // path_trace
  pt_tlv[2] = std::byte{0x00};
  pt_tlv[3] = std::byte{0x10};  // 16 bytes
  for (std::size_t i = 0; i < 8; ++i) {
    pt_tlv[4 + i] = std::byte(cid[i]);
    pt_tlv[12 + i] = std::byte(rcid[i]);
  }
  auto f4 = make_frame(
      eth{}, ptp_header{.message_type = ptp_msg_type::announce, .sequence_id = 11},
      ptp_announce_body{.seconds = 55,
                        .nanoseconds = 66,
                        .current_utc_offset = 37,
                        .grandmaster_priority1 = 100,
                        .grandmaster_clock_class = 6,
                        .grandmaster_clock_accuracy = 0x20,
                        .grandmaster_offset_scaled_log_variance = 0x1234,
                        .grandmaster_priority2 = 128,
                        .grandmaster_identity = cid,
                        .steps_removed = 2,
                        .time_source = 0x20},
      raw{pt_tlv});
  CHECK(bool(f4));
  auto p4 = packet::parse(*f4).ptp();
  CHECK(p4.has_value());
  auto ann = p4->announce();
  CHECK(ann.has_value());
  CHECK_EQ(ann->current_utc_offset, 37);
  CHECK_EQ(ann->grandmaster_priority1, 100u);
  CHECK_EQ(ann->grandmaster_clock_class, 6u);
  CHECK_EQ(ann->steps_removed, 2u);
  CHECK(ann->grandmaster_identity == cid);
  CHECK_EQ(p4->path_trace_count(), 2u);
  CHECK(p4->path_trace_entry(0) == cid);
  CHECK(p4->path_trace_entry(1) == rcid);

  // 5. Edge / malformed cases
  std::array<std::byte, 20> too_short{};
  CHECK(!ptp_view::parse(too_short).has_value());
  std::array<std::byte, 34> bad_len{};
  bad_len[3] = std::byte{10};  // message_length = 10 < 34
  CHECK(!ptp_view::parse(bad_len).has_value());
  CHECK(!make_frame(eth{}, ptp_header{.transport_specific = 16}).has_value());
  CHECK(!make_frame(eth{}, ptp_header{}, ptp_sync_body{.seconds = (1ULL << 48)}).has_value());
}

TEST(lldp_roundtrip_and_malformed) {
  const std::array<u8, 7> chassis{4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01};  // subtype 4 (MAC)
  const std::array<u8, 5> port_id{5, 'e', 't', 'h', '0'};
  const std::array<u8, 2> ttl{0x00, 0x78};  // 120s
  const std::string_view sys_name = "ecu-gw-1";
  const std::array<u8, 4> caps{0x00, 0x14, 0x00, 0x04};  // Bridge+Router, Bridge enabled
  const std::array<u8, 12> mgmt{5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 7, 0};

  auto f = make_frame(eth{.dst = mac("01:80:c2:00:00:0e")},
                      lldp_tlv_layer{lldp_tlv_type::chassis_id, as_bytes(chassis)},
                      lldp_tlv_layer{lldp_tlv_type::port_id, as_bytes(port_id)},
                      lldp_tlv_layer{lldp_tlv_type::ttl, as_bytes(ttl)},
                      lldp_tlv_layer{lldp_tlv_type::system_name, as_bytes(sys_name)},
                      lldp_tlv_layer{lldp_tlv_type::system_capabilities, as_bytes(caps)},
                      lldp_tlv_layer{lldp_tlv_type::management_address, as_bytes(mgmt)}, lldp_end{});
  CHECK(bool(f));
  const auto pkt = packet::parse(*f);
  CHECK_EQ(pkt.ethertype(), ethertype::lldp);
  auto tlvs = pkt.lldp();
  CHECK(tlvs.well_formed());

  std::size_t count = 0;
  for (auto t : tlvs) {
    ++count;
    if (t.type == lldp_tlv_type::chassis_id) {
      CHECK_EQ(t.subtype().value_or(0), 4u);
      CHECK_EQ(t.subtype_value().size(), 6u);
    } else if (t.type == lldp_tlv_type::ttl) {
      CHECK_EQ(t.ttl_seconds().value_or(0), 120u);
    } else if (t.type == lldp_tlv_type::system_name) {
      CHECK(t.as_string() == "ecu-gw-1");
    } else if (t.type == lldp_tlv_type::system_capabilities) {
      CHECK(t.sys_caps().has_value());
      CHECK_EQ(t.sys_caps()->supported, 0x0014u);
      CHECK_EQ(t.sys_caps()->enabled, 0x0004u);
    } else if (t.type == lldp_tlv_type::management_address) {
      auto m = t.mgmt_addr();
      CHECK(m.has_value());
      CHECK_EQ(m->addr_subtype, 1u);
      CHECK_EQ(m->addr.size(), 4u);
      CHECK_EQ(m->iface_subtype, 2u);
      CHECK_EQ(m->iface_number, 7u);
    }
  }
  CHECK_EQ(count, 6u);

  // Missing End TLV -> well_formed() == false
  auto no_end = make_frame(eth{}, lldp_tlv_layer{lldp_tlv_type::ttl, as_bytes(ttl)});
  CHECK(bool(no_end));
  CHECK(!packet::parse(*no_end).lldp().well_formed());

  // Invalid builder inputs
  std::array<std::byte, 512> big{};
  CHECK(!make_frame(eth{}, lldp_tlv_layer{128, as_bytes(ttl)}).has_value());
  CHECK(!make_frame(eth{}, lldp_tlv_layer{1, big}).has_value());
}

TEST(e2e_soad_protect_and_check) {
  e2e::config cfg{.prof = e2e::profile::p05, .data_id = 0x1234, .max_delta_counter = 2};
  e2e::protector tx(cfg);
  e2e::checker rx(cfg);

  std::array<std::byte, 12> payload{};
  payload[3] = std::byte{0xDE};
  payload[4] = std::byte{0xAD};

  auto f1 = make_frame(eth{}, ipv4{.src = ip4("10.0.0.1"), .dst = ip4("10.0.0.2")},
                       udp{.src_port = 30500, .dst_port = 30500},
                       e2e_soad_pdu{.id = 0x1001, .data = payload, .protector = &tx});
  CHECK(bool(f1));
  const auto pkt1 = packet::parse(*f1);
  bool saw = false;
  for (auto pdu : soad_pdus(pkt1.payload())) {
    saw = true;
    CHECK_EQ(pdu.id, 0x1001u);
    CHECK(e2e::check_pdu(rx, pdu) == e2e::status::ok);
    // Re-checking identical PDU reports repeated
    CHECK(e2e::check_pdu(rx, pdu) == e2e::status::repeated);
  }
  CHECK(saw);

  // Second frame advances counter -> ok
  auto f2 = make_frame(eth{}, ipv4{}, udp{}, e2e_soad_pdu{.id = 0x1001, .data = payload, .protector = &tx});
  CHECK(bool(f2));
  for (auto pdu : soad_pdus(packet::parse(*f2).payload())) {
    CHECK(e2e::check_pdu(rx, pdu) == e2e::status::ok);
  }

  // Flip a payload byte -> wrong_crc
  (*f2)[f2->size() - 1] ^= std::byte{0x01};
  for (auto pdu : soad_pdus(packet::parse(*f2).payload())) {
    CHECK(e2e::check_pdu(rx, pdu) == e2e::status::wrong_crc);
  }

  // Profile P04 check + protect_pdu directly
  e2e::config p04_cfg{.prof = e2e::profile::p04, .data_id = 0xCAFEBABEu};
  e2e::protector tx4(p04_cfg);
  e2e::checker rx4(p04_cfg);
  std::array<std::byte, 20> p04_buf{};
  CHECK(e2e::protect_pdu(tx4, p04_buf));
  CHECK(e2e::check_pdu(rx4, pdu_view{1, p04_buf}) == e2e::status::ok);

  // Null protector fails build_frame cleanly
  CHECK(!make_frame(eth{}, ipv4{}, udp{}, e2e_soad_pdu{.id = 1, .data = payload, .protector = nullptr}).has_value());
}

TEST(debug_explain_packet) {
  auto f = make_frame(eth{.dst = mac("02:00:00:00:00:02"), .src = mac("02:00:00:00:00:01")}, vlan{.vid = 42},
                      ipv4{.src = ip4("10.0.0.1"), .dst = ip4("10.0.0.2")},
                      udp{.src_port = 30501, .dst_port = 30502},
                      someip{.service_id = 0x1234, .method_id = 0x8001}, fill{4});
  CHECK(bool(f));
  const std::string dump = explain_packet(packet::parse(*f));
  CHECK(dump.find("Ethernet") != std::string::npos);
  CHECK(dump.find("VLAN[0]") != std::string::npos);
  CHECK(dump.find("IPv4") != std::string::npos);
  CHECK(dump.find("UDP") != std::string::npos);
  CHECK(dump.find("SOME/IP") != std::string::npos);

  const std::string layer_dump = explain_layer<wire::ipv4_hdr>(packet::parse(*f).ipv4()->header().first(20));
  CHECK(layer_dump.find("ttl") != std::string::npos);

  // PTP & LLDP explain smoke
  auto fp = make_frame(eth{}, ptp_header{.sequence_id = 7}, ptp_sync_body{});
  CHECK(explain_packet(packet::parse(*fp)).find("PTP") != std::string::npos);
  auto fl = make_frame(eth{}, lldp_end{});
  CHECK(explain_packet(packet::parse(*fl)).find("LLDP") != std::string::npos);
}

TEST_MAIN()

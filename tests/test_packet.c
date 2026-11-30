#include "packet.h"

#include <assert.h>
#include <string.h>

static const uint8_t udp_packet[31] = {
	[0] = 0x45,             /* IPv4, заголовок 20 байт */
	[3] = 31,               /* IPv4 Total Length */
	[9] = TRANSPORT_UDP,
	[25] = 11,              /* UDP Length: заголовок 8 байт и данные 3 байта */
	[28] = 'a', 'b', 'c'
};

static void test_udp_payload(void)
{
	PacketView view;
	assert(parse_packet(udp_packet, sizeof udp_packet, &view) == PARSE_OK);
	assert(view.transport == TRANSPORT_UDP);
	assert(view.payload == udp_packet + 28);
	assert(view.payload_len == 3);
}

static void test_truncated_capture(void)
{
	PacketView view;
	assert(parse_packet(udp_packet, sizeof udp_packet, &view) == PARSE_OK);
	assert(parse_packet(udp_packet, sizeof udp_packet - 1, &view) == PARSE_TRUNCATED);
	assert(view.transport == 0);
	assert(view.payload == NULL);
	assert(view.payload_len == 0);
}

static void test_invalid_udp_length(void)
{
	uint8_t ip[sizeof udp_packet];
	PacketView view;

	memcpy(ip, udp_packet, sizeof ip);
	ip[25] = 12;
	assert(parse_packet(ip, sizeof ip, &view) == PARSE_INVALID);
}

static void test_empty_udp_payload(void)
{
	uint8_t ip[sizeof udp_packet];
	PacketView view;

	memcpy(ip, udp_packet, sizeof ip);
	ip[3] = 28;
	ip[25] = 8;
	assert(parse_packet(ip, sizeof ip, &view) == PARSE_OK);
	assert(view.transport == TRANSPORT_UDP);
	assert(view.payload_len == 0);
}

int main(void)
{
	test_udp_payload();
	test_truncated_capture();
	test_invalid_udp_length();
	test_empty_udp_payload();
	return 0;
}

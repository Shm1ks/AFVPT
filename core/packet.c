#include "packet.h"

ParseStatus parse_packet(const uint8_t *ip, size_t captured_len, PacketView *out)
{
	*out = (PacketView){0};

	if (captured_len == 0)
		return PARSE_TRUNCATED;

	uint8_t ihl = ip[0] & 0x0F;
	uint8_t version = ip[0] >> 4;

	if (version != 4)
		return PARSE_UNSUPPORTED;

	if (ihl < 5)
		return PARSE_INVALID;

	if (captured_len < 4)
		return PARSE_TRUNCATED;

	uint16_t total_len = (ip[2] << 8) | ip[3];

	size_t ip_header_len = 4u * ihl;
	if (ip_header_len > total_len)
		return PARSE_INVALID;
	if (captured_len < total_len)
		return PARSE_TRUNCATED;

	uint16_t fragment = (ip[6] << 8) | ip[7];
	uint8_t more_fragments = (fragment & 0x2000) >> 13;
	uint16_t fragment_offset = fragment & 0x1FFF;

	if (more_fragments != 0 || fragment_offset != 0)
		return PARSE_UNSUPPORTED;

	size_t segment_len = total_len - ip_header_len;
	const uint8_t *segment = ip + ip_header_len;

	switch (ip[9]) {
	case TRANSPORT_TCP: {
		if (segment_len < 20)
			return PARSE_INVALID;

		uint8_t tcp_header_words = segment[12] >> 4;
		size_t tcp_header_len = tcp_header_words * 4u;

		if (tcp_header_len < 20 || tcp_header_len > segment_len)
			return PARSE_INVALID;

		out->transport = TRANSPORT_TCP;
		out->payload = segment + tcp_header_len;
		out->payload_len = segment_len - tcp_header_len;
		return PARSE_OK;
	}
	case TRANSPORT_UDP: {
		if (segment_len < 8)
			return PARSE_INVALID;

		uint16_t udp_len = (segment[4] << 8) | segment[5];

		if (udp_len < 8 || udp_len > segment_len)
			return PARSE_INVALID;

		out->transport = TRANSPORT_UDP;
		out->payload = segment + 8;
		out->payload_len = udp_len - 8u;
		return PARSE_OK;
	}
	default:
		return PARSE_UNSUPPORTED;
	}

}


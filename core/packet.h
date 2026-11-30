#ifndef VPNFILTER_PACKET_H
#define VPNFILTER_PACKET_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    TRANSPORT_TCP = 6,
    TRANSPORT_UDP = 17
} Transport;

typedef enum {
    PARSE_OK = 0,
    PARSE_UNSUPPORTED, /* IPv6, IP fragment, or unsupported transport */
    PARSE_TRUNCATED,   /* capture ends before the packet is complete */
    PARSE_INVALID      /* malformed header or inconsistent lengths */
} ParseStatus;

typedef struct {
    Transport transport;
    const uint8_t *payload; /* borrowed; may be NULL for empty payload */
    size_t payload_len;     /* TCP/UDP data only, in bytes */
} PacketView;

/* ip points at the IP version byte. captured_len counts available bytes
 * starting there. Both pointers must be non-NULL. On failure *out is zeroed.
 * On success the full transport payload is present; trailing link padding
 * is ignored. The view expires when the input buffer changes or expires. */
ParseStatus parse_packet(const uint8_t *ip, size_t captured_len, PacketView *out);

#endif

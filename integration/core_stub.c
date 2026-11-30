/* Link only while the real core is being developed. */
#include "classify.h"

ParseStatus parse_packet(const uint8_t *ip, size_t captured_len, PacketView *out)
{
    (void)ip;
    (void)captured_len;
    *out = (PacketView){0};
    return PARSE_UNSUPPORTED;
}

const Rule *classify(const PacketView *packet, const RuleSet *rules)
{
    (void)packet;
    (void)rules;
    return NULL;
}

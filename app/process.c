#include "process.h"
#include "classify.h"

PacketResult process_packet(const uint8_t *ip, size_t captured_len,
                            const RuleSet *rules)
{
    PacketView view;
    PacketResult result = {0};
    result.status = parse_packet(ip, captured_len, &view);
    if (result.status == PARSE_OK) {
        result.match = classify(&view, rules);
        result.would_drop = result.match && result.match->action == RULE_DROP;
    }
    return result;
}

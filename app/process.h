#ifndef VPNFILTER_PROCESS_H
#define VPNFILTER_PROCESS_H

#include "rules.h"

typedef struct {
    ParseStatus status;
    const Rule *match; /* Действителен до free_rules(). */
    bool would_drop;
} PacketResult;

PacketResult process_packet(const uint8_t *ip, size_t captured_len,
                            const RuleSet *rules);

#endif

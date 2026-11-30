#ifndef VPNFILTER_RULES_H
#define VPNFILTER_RULES_H

#include <stdbool.h>
#include "packet.h"

typedef enum {
    RULE_LOG = 0,
    RULE_DROP
} RuleAction;

typedef struct {
    const char *id;    /* unique, nonempty, NUL-terminated */
    const char *label; /* optional, NUL-terminated or NULL */
    RuleAction action;

    bool has_transport;
    Transport transport;
    bool has_payload_length;
    size_t payload_length;
    const uint8_t *prefix; /* raw bytes for both YAML prefix formats */
    size_t prefix_len;     /* zero means no prefix condition */
} Rule;

typedef struct {
    const Rule *items; /* YAML order; may be NULL when count is zero */
    size_t count;
} RuleSet;

#endif

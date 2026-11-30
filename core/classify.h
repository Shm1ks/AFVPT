#ifndef VPNFILTER_CLASSIFY_H
#define VPNFILTER_CLASSIFY_H

#include "rules.h"

/* Both arguments must be non-NULL. packet must be a valid complete view.
 * Conditions are ANDed. First match wins. Returns a borrowed pointer into
 * rules->items, or NULL if none match. Does not allocate or retain data. */
const Rule *classify(const PacketView *packet, const RuleSet *rules);

#endif

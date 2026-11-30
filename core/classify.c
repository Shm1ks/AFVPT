#include "classify.h"

#include <string.h>

const Rule *classify(const PacketView *packet, const RuleSet *rules)
{
	for (size_t i = 0; i < rules->count; ++i) {
		const Rule *rule = &rules->items[i];

		if (rule->has_transport && rule->transport != packet->transport)
			continue;
		if (rule->has_payload_length && rule->payload_length != packet->payload_len)
			continue;

		if (rule->prefix_len > packet->payload_len)
			continue;
		if (rule->prefix_len > 0 &&
		    memcmp(packet->payload, rule->prefix, rule->prefix_len) != 0)
			continue;

		return rule;
	}

	return NULL;
}

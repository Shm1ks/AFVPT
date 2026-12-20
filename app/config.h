#ifndef VPNFILTER_CONFIG_H
#define VPNFILTER_CONFIG_H

#include "rules.h"

/* Передавать пустой набор. При ошибке он останется пустым. */
bool load_rules(const char *path, RuleSet *out);
void free_rules(RuleSet *rules);

#endif

#ifndef VPNFILTER_SOURCES_H
#define VPNFILTER_SOURCES_H

#include <stdio.h>
#include "rules.h"

int run_pcap(const char *path, const RuleSet *rules, FILE *log);
int run_live(uint16_t queue, bool block, const RuleSet *rules, FILE *log);

#endif

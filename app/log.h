#ifndef VPNFILTER_LOG_H
#define VPNFILTER_LOG_H

#include <stdio.h>
#include "process.h"

bool log_event(FILE *log, const char *source, uint64_t packet_id,
               PacketResult result, const char *actual);

#endif

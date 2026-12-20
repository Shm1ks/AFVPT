#include "log.h"
#include <inttypes.h>

static void write_id(FILE *log, const Rule *match)
{
    if (!match) {
        fputs("null", log);
        return;
    }
    fputc('"', log);
    for (const unsigned char *p = (const unsigned char *)match->id; *p; ++p) {
        if (*p < 32)
            fprintf(log, "\\u%04x", (unsigned)*p);
        else {
            if (*p == '"' || *p == '\\')
                fputc('\\', log);
            fputc(*p, log);
        }
    }
    fputc('"', log);
}

bool log_event(FILE *log, const char *source, uint64_t packet_id,
               PacketResult result, const char *actual)
{
    static const char *const names[] = {
        [PARSE_OK] = "OK", [PARSE_UNSUPPORTED] = "UNSUPPORTED",
        [PARSE_TRUNCATED] = "TRUNCATED", [PARSE_INVALID] = "INVALID"
    };
    fprintf(log, "{\"source\":\"%s\",\"packet_id\":%" PRIu64
            ",\"status\":\"%s\",\"rule_id\":", source, packet_id, names[result.status]);
    write_id(log, result.match);
    fprintf(log, ",\"calculated\":\"%s\",\"actual\":\"%s\"}\n",
            result.would_drop ? "DROP" : "ALLOW", actual);
    if (fflush(log) || ferror(log)) {
        fprintf(stderr, "Ошибка записи журнала\n");
        return false;
    }
    return true;
}

#include "sources.h"
#include "log.h"
#include <pcap/pcap.h>

static PacketResult ethernet(const uint8_t *frame, size_t len, const RuleSet *rules)
{
    if (len < 14)
        return (PacketResult){.status = PARSE_TRUNCATED};
    size_t offset = 14;
    unsigned type = (frame[12] << 8) | frame[13];
    /* Учитываем 802.1Q и вложенные VLAN. */
    while (type == 0x8100 || type == 0x88a8) {
        if (len - offset < 4)
            return (PacketResult){.status = PARSE_TRUNCATED};
        type = (frame[offset + 2] << 8) | frame[offset + 3];
        offset += 4;
    }
    if (type != 0x0800)
        return (PacketResult){.status = PARSE_UNSUPPORTED};
    return process_packet(frame + offset, len - offset, rules);
}

int run_pcap(const char *path, const RuleSet *rules, FILE *log)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *file = pcap_open_offline(path, error);
    if (!file) {
        fprintf(stderr, "PCAP: %s\n", error);
        return 1;
    }
    int rc = 1;
    int link = pcap_datalink(file);
    if (link != DLT_EN10MB) {
        fprintf(stderr, "PCAP: канальный тип %d не поддерживается, нужен Ethernet\n", link);
        goto done;
    }
    uint64_t number = 0;
    for (;;) {
        struct pcap_pkthdr *header;
        const u_char *data;
        int n = pcap_next_ex(file, &header, &data);
        if (n == PCAP_ERROR_BREAK) {
            rc = 0;
            break;
        }
        if (n < 0) {
            fprintf(stderr, "PCAP: %s\n", pcap_geterr(file));
            break;
        }
        if (n == 0)
            continue;
        PacketResult result = ethernet(data, header->caplen, rules);
        if (!log_event(log, "pcap", ++number, result, "SIMULATED"))
            break;
    }
done:
    pcap_close(file);
    return rc;
}

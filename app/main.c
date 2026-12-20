#include "config.h"
#include "sources.h"
#include <getopt.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int usage(FILE *stream)
{
    fputs("vpnfilter (--pcap FILE | --queue N [--block] | --check)\n"
          "          [--rules FILE] [--log FILE]\n"
          "  --pcap FILE   анализ Ethernet PCAP без блокировки\n"
          "  --queue N     Linux NFQUEUE 0..65535, по умолчанию наблюдение\n"
          "  --block       применять DROP в очереди\n"
          "  --check       только проверить YAML\n"
          "  --rules FILE  по умолчанию rules.yaml\n"
          "  --log FILE    дописывать JSON Lines (по умолчанию stdout)\n", stream);
    return stream == stdout ? 0 : 2;
}

static bool same_file(FILE *log, const char *input)
{
    struct stat a, b;
    return !fstat(fileno(log), &a) && S_ISREG(a.st_mode) && !stat(input, &b)
           && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"pcap", required_argument, NULL, 'p'}, {"queue", required_argument, NULL, 'q'},
        {"rules", required_argument, NULL, 'r'}, {"log", required_argument, NULL, 'l'},
        {"block", no_argument, NULL, 'b'}, {"check", no_argument, NULL, 'c'},
        {"help", no_argument, NULL, 'h'}, {0}
    };
    const char *path = "rules.yaml", *pcap = NULL, *logpath = NULL;
    bool block = false, check = false;
    int sources = 0;
    unsigned long queue = 0;
    int opt;
    while ((opt = getopt_long(argc, argv, "p:q:r:l:bch", options, NULL)) != -1) {
        switch (opt) {
        case 'p': pcap = optarg; ++sources; break;
        case 'q':
            if (!*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(stderr);
            queue = strtoul(optarg, NULL, 10);
            if (queue > UINT16_MAX)
                return usage(stderr);
            ++sources;
            break;
        case 'r': path = optarg; break;
        case 'l': logpath = optarg; break;
        case 'b': block = true; break;
        case 'c': check = true; ++sources; break;
        case 'h': return usage(stdout);
        default: return usage(stderr);
        }
    }
    if (sources != 1 || optind != argc || (block && (pcap || check)) || (check && logpath))
        return usage(stderr);

    RuleSet rules;
    if (!load_rules(path, &rules))
        return 1;
    if (check) {
        printf("OK: %zu\n", rules.count);
        free_rules(&rules);
        return 0;
    }
    int rc = 1;
    signal(SIGPIPE, SIG_IGN);
    FILE *log = logpath ? fopen(logpath, "a") : stdout;
    if (!log)
        perror(logpath);
    else if (same_file(log, path) || (pcap && same_file(log, pcap)))
        fprintf(stderr, "Журнал совпадает с входным файлом\n");
    else if (pcap)
        rc = run_pcap(pcap, &rules, log);
    else
        rc = run_live((uint16_t)queue, block, &rules, log);
    if (log && log != stdout && fclose(log)) {
        perror(logpath);
        rc = 1;
    }
    free_rules(&rules);
    return rc;
}

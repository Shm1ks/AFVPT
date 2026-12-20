#include "sources.h"
#include "log.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>

typedef struct {
    const RuleSet *rules;
    FILE *log;
    bool block;
    bool failed;
} Live;

static volatile sig_atomic_t stopping;

static void stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static int on_packet(struct nfq_q_handle *queue, struct nfgenmsg *msg,
                     struct nfq_data *data, void *user)
{
    (void)msg;
    Live *live = user;
    struct nfqnl_msg_packet_hdr *header = nfq_get_msg_packet_hdr(data);
    if (!header) {
        fprintf(stderr, "NFQUEUE: пакет без идентификатора\n");
        live->failed = true;
        return 0;
    }
    uint32_t id = ntohl(header->packet_id);
    unsigned char *ip = NULL;
    int len = nfq_get_payload(data, &ip);
    /* Даже при отсутствии данных пакет с известным ID получает вердикт. */
    const uint8_t empty = 0;
    PacketResult result = ip && len > 0
        ? process_packet(ip, (size_t)len, live->rules)
        : process_packet(&empty, 0, live->rules);
    bool drop = live->block && result.would_drop;
    const char *actual = drop ? "NF_DROP" : "NF_ACCEPT";
    int rc;
    do {
        rc = nfq_set_verdict(queue, id, drop ? NF_DROP : NF_ACCEPT, 0, NULL);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        perror("nfq_set_verdict");
        actual = "VERDICT_ERROR";
        live->failed = true;
    }
    if (!log_event(live->log, live->block ? "live-block" : "live-observe",
                   id, result, actual))
        live->failed = true;
    return 0;
}

static int receive_packets(struct nfq_handle *handle, Live *live)
{
    struct pollfd fd = {.fd = nfq_fd(handle), .events = POLLIN};
    /* Запас для заголовков Netlink сверх максимальной длины IPv4. */
    _Alignas(max_align_t) char buffer[131072];
    while (!stopping && !live->failed) {
        int ready = poll(&fd, 1, 250);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            return 1;
        }
        if (!ready)
            continue;
        ssize_t n = recv(fd.fd, buffer, sizeof buffer, MSG_TRUNC | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            if (errno == ENOBUFS) {
                fprintf(stderr, "NFQUEUE: переполнение буфера, возможны потери\n");
                continue;
            }
            perror("recv");
            return 1;
        }
        if (!n || (size_t)n > sizeof buffer ||
            nfq_handle_packet(handle, buffer, (int)n) < 0) {
            fprintf(stderr, "Ошибка обработки сообщения NFQUEUE\n");
            return 1;
        }
    }
    return live->failed ? 1 : 0;
}

int run_live(uint16_t queue, bool block, const RuleSet *rules, FILE *log)
{
    Live live = {.rules = rules, .log = log, .block = block};
    stopping = 0;
    struct sigaction action = {.sa_handler = stop}, old_int, old_term;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, &old_int) < 0) {
        perror("SIGINT");
        return 1;
    }
    if (sigaction(SIGTERM, &action, &old_term) < 0) {
        perror("SIGTERM");
        sigaction(SIGINT, &old_int, NULL);
        return 1;
    }
    int rc = 1;
    struct nfq_handle *handle = nfq_open();
    struct nfq_q_handle *q = NULL;
    if (!handle) {
        perror("nfq_open");
        goto done;
    }
    if (nfq_bind_pf(handle, AF_INET) < 0) {
        perror("nfq_bind_pf (IPv4, CAP_NET_ADMIN)");
        goto done;
    }
    q = nfq_create_queue(handle, queue, on_packet, &live);
    if (!q) {
        perror("nfq_create_queue");
        goto done;
    }
    if (nfq_set_mode(q, NFQNL_COPY_PACKET, 0xffff) < 0) {
        perror("nfq_set_mode");
        goto done;
    }
    fprintf(stderr, "NFQUEUE %u: %s, Ctrl+C для выхода\n", (unsigned)queue,
            block ? "блокировка" : "наблюдение");
    rc = receive_packets(handle, &live);
done:
    if (q) nfq_destroy_queue(q);
    if (handle) nfq_close(handle);
    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGTERM, &old_term, NULL);
    return rc;
}

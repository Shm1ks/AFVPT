/* Подменяем только операции с конкретным сообщением, сеть не нужна. */
#define nfq_set_verdict fake_verdict
#define nfq_get_payload fake_payload
#define nfq_get_msg_packet_hdr fake_header
#include "../app/nfqueue.c"
#include <assert.h>
#include <string.h>

static struct nfqnl_msg_packet_hdr header;
static unsigned char packet[28] = {[0]=0x45, [3]=28, [9]=17, [25]=8};
static int length, calls;
static uint32_t verdict;
static bool fail_send;

struct nfqnl_msg_packet_hdr *fake_header(struct nfq_data *data)
{
    (void)data;
    return &header;
}

int fake_payload(struct nfq_data *data, unsigned char **bytes)
{
    (void)data;
    *bytes = length < 0 ? NULL : packet;
    return length;
}

int fake_verdict(struct nfq_q_handle *q, uint32_t id, uint32_t decision,
                 uint32_t size, const unsigned char *buf)
{
    (void)q;
    assert(id == 123456 && size == 0 && !buf);
    verdict = decision;
    ++calls;
    if (fail_send) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void check(bool block, RuleAction action, int len, uint32_t expected,
                  const char *status, const char *actual)
{
    Rule rule = {.id="test", .action=action, .has_transport=true, .transport=TRANSPORT_UDP};
    RuleSet rules = {&rule, 1};
    Live live = {.rules=&rules, .log=tmpfile(), .block=block};
    assert(live.log);
    header.packet_id = htonl(123456);
    calls = 0;
    length = len;
    on_packet(NULL, NULL, NULL, &live);
    assert(calls == 1 && verdict == expected && live.failed == fail_send);
    rewind(live.log);
    char line[512];
    assert(fgets(line, sizeof line, live.log));
    assert(strstr(line, status) && strstr(line, actual));
    assert(strstr(line, action == RULE_DROP && strcmp(status, "OK") == 0 ?
                  "\"calculated\":\"DROP\"" : "\"calculated\":\"ALLOW\""));
    fclose(live.log);
}

int main(void)
{
    check(false, RULE_DROP, 28, NF_ACCEPT, "OK", "NF_ACCEPT");
    check(true, RULE_DROP, 28, NF_DROP, "OK", "NF_DROP");
    check(true, RULE_LOG, 28, NF_ACCEPT, "OK", "NF_ACCEPT");
    check(true, RULE_DROP, 4, NF_ACCEPT, "TRUNCATED", "NF_ACCEPT");
    check(true, RULE_DROP, -1, NF_ACCEPT, "TRUNCATED", "NF_ACCEPT");
    packet[0] = 0x44;
    check(true, RULE_DROP, 28, NF_ACCEPT, "INVALID", "NF_ACCEPT");
    packet[0] = 0x45;
    fail_send = true;
    fprintf(stderr, "Тест ошибки отправки (ожидается Input/output error): ");
    check(true, RULE_DROP, 28, NF_DROP, "OK", "VERDICT_ERROR");
    return 0;
}

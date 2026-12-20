#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <yaml.h>

void free_rules(RuleSet *rules)
{
    for (size_t i = 0; i < rules->count; ++i) {
        free((void *)rules->items[i].id);
        free((void *)rules->items[i].label);
        free((void *)rules->items[i].prefix);
    }
    free((void *)rules->items);
    *rules = (RuleSet){0};
}

static const char *scalar(yaml_document_t *doc, int index)
{
    yaml_node_t *node = yaml_document_get_node(doc, index);
    if (!node || node->type != YAML_SCALAR_NODE ||
        memchr(node->data.scalar.value, 0, node->data.scalar.length))
        return NULL;
    return (const char *)node->data.scalar.value;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const char *make_prefix(Rule *rule, const char *value, bool hex)
{
    size_t len = strlen(value);
    if (!len || (hex && len % 2))
        return "пустой префикс или неполный hex-байт";
    if (hex)
        len /= 2;
    if (len > (rule->transport == TRANSPORT_TCP ? 65495u : 65507u) ||
        (rule->has_payload_length && len > rule->payload_length))
        return "префикс длиннее возможной полезной нагрузки";
    uint8_t *bytes = malloc(len);
    if (!bytes)
        return "не хватает памяти";
    if (hex) {
        for (size_t i = 0; i < len; ++i) {
            int a = hex_digit(value[2*i]);
            int b = hex_digit(value[2*i+1]);
            if (a < 0 || b < 0) {
                free(bytes);
                return "prefix_hex должен состоять из пар hex-цифр";
            }
            bytes[i] = (uint8_t)(16*a + b);
        }
    } else {
        memcpy(bytes, value, len);
    }
    rule->prefix = bytes;
    rule->prefix_len = len;
    return NULL;
}

static const char *read_rule(yaml_document_t *doc, yaml_node_t *node, Rule *r)
{
    enum { ID, LABEL, ACTION, TRANSPORT, LENGTH, TEXT, HEX, FIELDS };
    static const char *const keys[FIELDS] = {
        "id", "label", "action", "transport", "payload_length", "prefix_text", "prefix_hex"
    };
    const char *v[FIELDS] = {0};
    if (!node || node->type != YAML_MAPPING_NODE)
        return "ожидается набор полей";
    for (yaml_node_pair_t *p = node->data.mapping.pairs.start;
         p < node->data.mapping.pairs.top; ++p) {
        const char *key = scalar(doc, p->key);
        if (!key)
            return "неверное имя поля";
        int i = 0;
        while (i < FIELDS && strcmp(keys[i], key))
            ++i;
        if (i == FIELDS || v[i]) {
            fprintf(stderr, "поле '%s': ", key);
            return i == FIELDS ? "неизвестное поле" : "повтор поля";
        }
        v[i] = scalar(doc, p->value);
        if (!v[i])
            return "ожидается скаляр без нулевых байтов";
    }
    if (!v[ID] || !v[ID][strspn(v[ID], " \t\r\n")])
        return "требуется непустой id";
    if (!v[ACTION] || (strcmp(v[ACTION], "drop") && strcmp(v[ACTION], "log")))
        return "требуется action со значением log или drop";
    r->id = strdup(v[ID]);
    if (v[LABEL])
        r->label = strdup(v[LABEL]);
    if (!r->id || (v[LABEL] && !r->label))
        return "не хватает памяти";
    r->action = !strcmp(v[ACTION], "drop") ? RULE_DROP : RULE_LOG;
    if (v[TRANSPORT]) {
        r->has_transport = true;
        if (!strcasecmp(v[TRANSPORT], "tcp"))
            r->transport = TRANSPORT_TCP;
        else if (!strcasecmp(v[TRANSPORT], "udp"))
            r->transport = TRANSPORT_UDP;
        else
            return "transport должен быть tcp или udp";
    }
    if (v[LENGTH]) {
        if (!*v[LENGTH] || v[LENGTH][strspn(v[LENGTH], "0123456789")])
            return "payload_length должен быть целым неотрицательным числом";
        unsigned long len = strtoul(v[LENGTH], NULL, 10);
        if (len > (r->transport == TRANSPORT_TCP ? 65495UL : 65507UL))
            return "payload_length превышает предел IPv4";
        r->has_payload_length = true;
        r->payload_length = len;
    }
    if (v[TEXT] && v[HEX])
        return "выберите один из prefix_text и prefix_hex";
    if (v[TEXT] || v[HEX])
        return make_prefix(r, v[HEX] ? v[HEX] : v[TEXT], v[HEX] != NULL);
    if (!r->has_transport && !r->has_payload_length)
        return "нет условий";
    return NULL;
}

static bool decode(yaml_document_t *doc, RuleSet *out)
{
    yaml_node_t *seq = yaml_document_get_root_node(doc);
    if (seq && seq->type == YAML_MAPPING_NODE) {
        yaml_node_pair_t *p = seq->data.mapping.pairs.start;
        if (seq->data.mapping.pairs.top - p == 1) {
            const char *name = scalar(doc, p->key);
            if (name && !strcmp(name, "rules"))
                seq = yaml_document_get_node(doc, p->value);
        }
    }
    if (!seq || seq->type != YAML_SEQUENCE_NODE) {
        fprintf(stderr, "Ожидается список правил, например rules: []\n");
        return false;
    }
    size_t count = seq->data.sequence.items.top - seq->data.sequence.items.start;
    if (!count)
        return true;
    Rule *items = calloc(count, sizeof *items);
    if (!items) {
        perror("calloc");
        return false;
    }
    out->items = items;
    for (size_t i = 0; i < count; ++i) {
        yaml_node_t *node = yaml_document_get_node(doc, seq->data.sequence.items.start[i]);
        out->count = i + 1; /* Освободить и частично заполненное правило при ошибке. */
        const char *error = read_rule(doc, node, &items[i]);
        if (error) {
            fprintf(stderr, "правило №%zu (строка %zu): %s\n", i+1,
                    node ? node->start_mark.line+1 : 0, error);
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (!strcmp(items[i].id, items[j].id)) {
                fprintf(stderr, "правило №%zu: id '%s' уже есть в правиле №%zu\n",
                        i+1, items[i].id, j+1);
                return false;
            }
        }
    }
    return true;
}

bool load_rules(const char *path, RuleSet *out)
{
    *out = (RuleSet){0};
    FILE *file = fopen(path, "rb");
    if (!file) {
        perror(path);
        return false;
    }
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) {
        fprintf(stderr, "Не удалось создать YAML-парсер\n");
        fclose(file);
        return false;
    }
    yaml_parser_set_input_file(&parser, file);
    yaml_document_t doc;
    bool ok = false;
    if (!yaml_parser_load(&parser, &doc))
        goto syntax;
    bool valid = decode(&doc, out);
    yaml_document_delete(&doc);
    if (!valid)
        goto done;
    if (!yaml_parser_load(&parser, &doc))
        goto syntax;
    ok = yaml_document_get_root_node(&doc) == NULL;
    if (!ok)
        fprintf(stderr, "%s: допускается только один YAML-документ\n", path);
    yaml_document_delete(&doc);
    goto done;
syntax:
    fprintf(stderr, "%s:%zu:%zu: %s\n", path, parser.problem_mark.line+1,
            parser.problem_mark.column+1, parser.problem ? parser.problem : "ошибка YAML");
done:
    yaml_parser_delete(&parser);
    fclose(file);
    if (!ok)
        free_rules(out);
    return ok;
}

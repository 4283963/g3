#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#ifndef BPF_PROBE_H
#define BPF_PROBE_H

#define MAX_PAYLOAD_SIZE 4096
#define MAX_COMM_SIZE 16

#ifdef __cplusplus
extern "C" {
#endif

struct packet_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t uid;
    char comm[MAX_COMM_SIZE];
    uint8_t ip_version;
    uint8_t protocol;
    uint32_t saddr;
    uint32_t daddr;
    uint16_t sport;
    uint16_t dport;
    uint32_t payload_len;
    uint8_t payload[MAX_PAYLOAD_SIZE];
} __attribute__((packed));

struct target_config {
    uint16_t *ports;
    uint32_t ports_len;
    char **cidrs;
    uint32_t cidrs_len;
};

struct probe_context;

typedef void (*event_callback_t)(const struct packet_event *event, void *ctx);

struct probe_context *probe_init(const struct target_config *config);
int probe_start(struct probe_context *ctx);
int probe_set_callback(struct probe_context *ctx, event_callback_t cb, void *cb_ctx);
void probe_stop(struct probe_context *ctx);
void probe_cleanup(struct probe_context *ctx);

char *format_ip(uint32_t addr, char *buf);
const char *get_protocol_name(uint8_t protocol);

#ifdef __cplusplus
}
#endif

#endif

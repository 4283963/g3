#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

#define MAX_PAYLOAD_SIZE 4096
#define RING_BUFFER_SIZE (1024 * 1024 * 64)
#define MAX_BLOCKED_IPS 65536

struct event {
    __u64 timestamp;
    __u32 pid;
    __u32 uid;
    __u8 comm[16];
    __u8 ip_version;
    __u8 protocol;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u32 payload_len;
    __u8 payload[MAX_PAYLOAD_SIZE];
} __attribute__((packed));

struct block_entry {
    __u64 blocked_at;
    __u64 expire_at;
    __u32 block_reason;
    __u32 blocked_packets;
};

struct stats {
    __u64 events_total;
    __u64 events_dropped_ringbuf_full;
    __u64 events_sampled;
    __u64 events_filtered;
    __u64 payload_truncated;
    __u64 packets_blocked;
};

struct runtime_config {
    __u32 sample_rate;
    __u32 max_payload_size;
    __u32 enabled;
    __u32 blocking_enabled;
};

struct block_command {
    __u32 ip_addr;
    __u32 action;
    __u32 duration_ms;
    __u32 reason;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BUFFER_SIZE);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u16);
    __type(value, __u32);
} target_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, __u32[4]);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} target_cidrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stats);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct runtime_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_BLOCKED_IPS);
    __type(key, __u32);
    __type(value, struct block_entry);
} blocked_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_QUEUE);
    __uint(max_entries, 1024);
    __type(value, struct block_command);
} block_commands SEC(".maps");

static __always_inline int is_target_port(__u16 port) {
    __u32 *val = bpf_map_lookup_elem(&target_ports, &port);
    return val != NULL;
}

static __always_inline int is_target_ip(__u32 addr) {
    __u32 key[4] = {32, addr, 0, 0};
    __u32 *val = bpf_map_lookup_elem(&target_cidrs, &key);
    return val != NULL;
}

static __always_inline int is_ip_blocked(__u32 addr) {
    struct block_entry *entry = bpf_map_lookup_elem(&blocked_ips, &addr);
    if (!entry) return 0;

    __u64 now = bpf_ktime_get_ns();
    if (entry->expire_at != 0 && now > entry->expire_at) {
        bpf_map_delete_elem(&blocked_ips, &addr);
        return 0;
    }

    __sync_fetch_and_add(&entry->blocked_packets, 1);
    return 1;
}

static __always_inline void inc_stat(__u32 offset) {
    __u32 key = 0;
    struct stats *s = bpf_map_lookup_elem(&stats_map, &key);
    if (!s) return;

    switch (offset) {
        case 0: __sync_fetch_and_add(&s->events_total, 1); break;
        case 1: __sync_fetch_and_add(&s->events_dropped_ringbuf_full, 1); break;
        case 2: __sync_fetch_and_add(&s->events_sampled, 1); break;
        case 3: __sync_fetch_and_add(&s->events_filtered, 1); break;
        case 4: __sync_fetch_and_add(&s->payload_truncated, 1); break;
        case 5: __sync_fetch_and_add(&s->packets_blocked, 1); break;
    }
}

static __always_inline int should_sample() {
    __u32 key = 0;
    struct runtime_config *cfg = bpf_map_lookup_elem(&config_map, &key);
    if (!cfg || !cfg->enabled) return 1;

    if (cfg->sample_rate <= 1) return 1;

    __u32 rand = bpf_get_prandom_u32();
    return (rand % cfg->sample_rate) == 0;
}

static __always_inline __u32 get_max_payload_size() {
    __u32 key = 0;
    struct runtime_config *cfg = bpf_map_lookup_elem(&config_map, &key);
    if (!cfg || cfg->max_payload_size == 0) return MAX_PAYLOAD_SIZE;
    return cfg->max_payload_size > MAX_PAYLOAD_SIZE ? MAX_PAYLOAD_SIZE : cfg->max_payload_size;
}

static __always_inline int is_blocking_enabled() {
    __u32 key = 0;
    struct runtime_config *cfg = bpf_map_lookup_elem(&config_map, &key);
    if (!cfg) return 0;
    return cfg->blocking_enabled;
}

SEC("xdp")
int xdp_block(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 h_proto = bpf_htons(eth->h_proto);

    if (h_proto == ETH_P_IP) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return XDP_PASS;

        if (is_blocking_enabled()) {
            if (is_ip_blocked(ip->saddr)) {
                inc_stat(5);
                return XDP_DROP;
            }
            if (is_ip_blocked(ip->daddr)) {
                inc_stat(5);
                return XDP_DROP;
            }
        }
    }

    return XDP_PASS;
}

SEC("tc")
int tc_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;

    inc_stat(0);

    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 h_proto = bpf_htons(eth->h_proto);
    __u8 ip_version = 0;
    __u8 protocol = 0;
    __u32 saddr = 0, daddr = 0;
    __u16 sport = 0, dport = 0;
    void *payload_start = NULL;
    __u32 payload_len = 0;
    __u32 max_payload = get_max_payload_size();

    if (h_proto == ETH_P_IP) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return TC_ACT_OK;

        ip_version = 4;
        protocol = ip->protocol;
        saddr = ip->saddr;
        daddr = ip->daddr;

        if (is_blocking_enabled()) {
            if (is_ip_blocked(saddr) || is_ip_blocked(daddr)) {
                inc_stat(5);
                return TC_ACT_SHOT;
            }
        }

        if (!is_target_ip(saddr) && !is_target_ip(daddr)) {
            inc_stat(3);
            return TC_ACT_OK;
        }

        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (struct tcphdr *)(ip + 1);
            if ((void *)(tcp + 1) > data_end)
                return TC_ACT_OK;
            sport = bpf_htons(tcp->source);
            dport = bpf_htons(tcp->dest);
            payload_start = (void *)tcp + (tcp->doff << 2);
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (struct udphdr *)(ip + 1);
            if ((void *)(udp + 1) > data_end)
                return TC_ACT_OK;
            sport = bpf_htons(udp->source);
            dport = bpf_htons(udp->dest);
            payload_start = (void *)(udp + 1);
        } else {
            return TC_ACT_OK;
        }
    } else if (h_proto == ETH_P_IPV6) {
        return TC_ACT_OK;
    } else {
        return TC_ACT_OK;
    }

    if (!is_target_port(sport) && !is_target_port(dport)) {
        inc_stat(3);
        return TC_ACT_OK;
    }

    if (!should_sample()) {
        inc_stat(2);
        return TC_ACT_OK;
    }

    if (payload_start) {
        payload_len = data_end - payload_start;
        if (payload_len > max_payload) {
            payload_len = max_payload;
            inc_stat(4);
        }
    }

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e) - (MAX_PAYLOAD_SIZE - payload_len), 0);
    if (!e) {
        inc_stat(1);
        return TC_ACT_OK;
    }

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->ip_version = ip_version;
    e->protocol = protocol;
    e->saddr = saddr;
    e->daddr = daddr;
    e->sport = sport;
    e->dport = dport;
    e->payload_len = payload_len;

    if (payload_len > 0 && payload_start) {
        bpf_probe_read_kernel(&e->payload, payload_len, payload_start);
    }

    bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
    return TC_ACT_OK;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    __u16 dport = 0;
    __u32 daddr = 0;
    __u32 max_payload = get_max_payload_size();

    inc_stat(0);

    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    BPF_CORE_READ_INTO(&daddr, sk, __sk_common.skc_daddr);

    dport = bpf_htons(dport);

    if (is_blocking_enabled() && is_ip_blocked(daddr)) {
        inc_stat(5);
        return 0;
    }

    if (!is_target_port(dport)) {
        inc_stat(3);
        return 0;
    }

    if (!should_sample()) {
        inc_stat(2);
        return 0;
    }

    __u32 payload_len = size > max_payload ? max_payload : size;
    if (size > max_payload) {
        inc_stat(4);
    }

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e) - (MAX_PAYLOAD_SIZE - payload_len), 0);
    if (!e) {
        inc_stat(1);
        return 0;
    }

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->ip_version = 4;
    e->protocol = IPPROTO_TCP;
    e->saddr = 0;
    e->daddr = daddr;
    e->sport = 0;
    e->dport = dport;
    e->payload_len = payload_len;

    struct iovec *iov = msg->msg_iter.iov;
    if (iov && payload_len > 0) {
        void *iov_base = NULL;
        BPF_CORE_READ_INTO(&iov_base, iov, iov_base);
        if (iov_base) {
            bpf_probe_read_user(&e->payload, payload_len, iov_base);
        }
    }

    bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
    return 0;
}

char _license[] SEC("license") = "GPL";

// SPDX-License-Identifier: GPL-2.0
// Connections, for a kernel that cannot be traced: every program's are passed by its control group, and the kernel lets
// us look at each. It only looks: the answer is always "go on". Whose they are is worked out by the recorder.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// The head of `struct event` in kernel.h, field by field, and room for an address.
struct connection {
  __u64 t, ino, size;
  __u32 kind, pid, ppid, tid, root, dev, a, b, c, len;
  __u16 family, port;
  __u32 v4;
  __u32 v6[4];
  __u32 scope;
};
_Static_assert(sizeof(struct connection) == 96, "64 bytes of head, and an address of 28 with 4 to spare");

enum { K_CONNECT = 17, K_SEND = 18 };

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} connections SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} unseen SEC(".maps");

static __always_inline int tell(struct bpf_sock_addr *c, __u32 kind, __u16 family) {
  __u64 id = bpf_get_current_pid_tgid();
  struct connection *e = bpf_ringbuf_reserve(&connections, sizeof(*e), 0);
  if (!e) {
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&unseen, &zero);
    if (n)
      __sync_fetch_and_add(n, 1);
    return 1;
  }
  __builtin_memset(e, 0, sizeof(*e));
  e->t = bpf_ktime_get_ns();
  e->kind = kind;
  e->pid = id >> 32;
  e->tid = id;
  e->a = c->type;
  e->len = 28;
  e->family = family;
  e->port = c->user_port;
  if (family == 2) {
    e->v4 = c->user_ip4;
  } else {
    e->v6[0] = c->user_ip6[0];
    e->v6[1] = c->user_ip6[1];
    e->v6[2] = c->user_ip6[2];
    e->v6[3] = c->user_ip6[3];
  }
  bpf_ringbuf_submit(e, 0);
  return 1;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *c) { return tell(c, K_CONNECT, 2); }

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *c) { return tell(c, K_CONNECT, 10); }

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *c) { return tell(c, K_SEND, 2); }

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *c) { return tell(c, K_SEND, 10); }

char LICENSE[] SEC("license") = "GPL";

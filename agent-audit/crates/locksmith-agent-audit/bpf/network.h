// SPDX-License-Identifier: GPL-2.0
// Connections that are made and listened for. A part of agent-audit.bpf.c.
static __always_inline int net_from(__u32 kind, struct socket *s, void *address, __u32 len, bool user) {
  __u32 r = root();
  struct event *e;
  if (!r || !(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, kind, r);
  e->h.a = BPF_CORE_READ(s, type);
  e->h.len = len > 110 ? 110 : len;
  // A program's own address can end where its memory does, so only as much as it said is read.
  if (user) {
    __u32 n = e->h.len;
    // Without this the compiler drops the mask below, and the kernel can't tell that the length is small.
    barrier_var(n);
    __builtin_memset(e->data, 0, 112);
    bpf_probe_read_user(e->data, n & 127, address);
  } else {
    bpf_probe_read_kernel(e->data, 110, address);
  }
  // The other side reads up to the first zero of a socket's name: there is one even when the name fills the space.
  if (e->h.len < 110)
    e->data[e->h.len & 127] = 0;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

static __always_inline int net(__u32 kind, struct socket *s, void *address, __u32 len) {
  return net_from(kind, s, address, len, false);
}

SEC("fentry/security_socket_bind")
int BPF_PROG(on_bind, struct socket *s, struct sockaddr *a, int n) { return net(K_BIND, s, a, n); }

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_send, struct socket *s, struct msghdr *m, int n) {
  void *a = BPF_CORE_READ(m, msg_name);
  return a ? net(K_SEND, s, a, BPF_CORE_READ(m, msg_namelen)) : 0;
}

static __always_inline int listens(struct socket *s) {
  __u32 r = root();
  struct sock *k = BPF_CORE_READ(s, sk);
  struct event *e;
  __u16 family;
  if (!r || !(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, K_LISTEN, r);
  family = BPF_CORE_READ(k, __sk_common.skc_family);
  __builtin_memset(e->data, 0, 32);
  *(__u16 *)e->data = family;
  *(__u16 *)(e->data + 2) = bpf_htons(BPF_CORE_READ(k, __sk_common.skc_num));
  if (family == 2)
    *(__u32 *)(e->data + 4) = BPF_CORE_READ(k, __sk_common.skc_rcv_saddr);
  else if (family == 10)
    bpf_core_read(e->data + 8, 16, &k->__sk_common.skc_v6_rcv_saddr);
  e->h.a = BPF_CORE_READ(s, type);
  e->h.len = 32;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("fentry/security_socket_listen")
int BPF_PROG(on_listen, struct socket *s, int backlog) { return listens(s); }

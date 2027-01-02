// SPDX-License-Identifier: GPL-2.0
// What is sent and received over a connection. A part of agent-audit.bpf.c.
#define RECEIVED 1 // a
#define OPENED 2   // a: read inside the program, before it is encrypted
#define OVER 4     // a: the program gave the connection up
#define HALF 8     // a: what names the connection names this direction of it only
#define ADDRESS 28
// Bytes of one connection that are copied, or of one question or answer of an opened one. A question to a model holds all
// that was said before. What comes matters less than what leaves, except the answer to a question that was asked in the
// open: MORE is added for that one.
#define QUESTION (8 * 1024 * 1024)
#define LOOK(a) (((a) & (RECEIVED | OPENED)) == RECEIVED ? 64 * 1024 : QUESTION)
#define MORE (QUESTION - 64 * 1024)
struct data {
  struct header h;
  char address[ADDRESS];
  char data[PIECE - ADDRESS];
};
struct flow {
  __u64 conn;
  __u32 way, pid;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow);
  __type(value, __s64); // Below 0 with MORE.
} copied SEC(".maps");
// Where a thread wants what it receives.
struct waiting {
  __u64 conn, at, got;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct waiting);
} receiving SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct waiting);
} opening SEC(".maps");

// One call. Nothing here changes from piece to piece: the kernel would check the function again for each new value.
struct call {
  __u64 conn, k, name, at, n, all;
  __u32 a, root, user;
};

static long copy_piece(__u32 i, void *of) {
  struct call *c = of;
  __u64 from = (__u64)i * (PIECE - ADDRESS), l = c->n > from ? c->n - from : 0;
  struct data *e;
  if (i && !l)
    return 1;
  if (!(e = slot(sizeof(*e))))
    return 1;
  fill(&e->h, K_DATA, c->root);
  e->h.a = c->a;
  e->h.ino = c->conn;
  e->h.size = i ? 0 : c->all;
  __builtin_memset(e->address, 0, ADDRESS);
  if (c->name && c->user) {
    // A name of the older kind is shorter than the space, and its program's memory may end there.
    if (bpf_probe_read_user(e->address, ADDRESS, (void *)c->name))
      bpf_probe_read_user(e->address, 16, (void *)c->name);
  } else if (c->name) {
    bpf_probe_read_kernel(e->address, ADDRESS, (void *)c->name);
  } else if (c->k) {
    struct sock *k = (struct sock *)c->k;
    __u16 family = BPF_CORE_READ(k, __sk_common.skc_family);
    *(__u16 *)e->address = family;
    *(__u16 *)(e->address + 2) = BPF_CORE_READ(k, __sk_common.skc_dport);
    if (family == 2)
      *(__u32 *)(e->address + 4) = BPF_CORE_READ(k, __sk_common.skc_daddr);
    else
      bpf_core_read(e->address + 8, 16, &k->__sk_common.skc_v6_daddr);
  }
  barrier_var(l);
  if (l > sizeof(e->data))
    l = sizeof(e->data);
  if (l && bpf_probe_read_user(e->data, l, (void *)(c->at + from)))
    l = 0;
  e->h.len = ADDRESS + l;
  bpf_ringbuf_submit(e, 0);
  return !l;
}

// Up to 8 MB of one call, in pieces: a question to a model can be sent in one. Of an encrypted one 16 KB: only its
// beginning says something. The first piece says how long the whole was.
// The kernel checks a function that `bpf_loop` calls once, and a loop written out as often as it runs.
__noinline int copy_call(struct call *in) {
  if (!in)
    return 0;
  struct call c = *in;
  __u32 a = c.a;
  __u64 conn = c.conn;
  // The two directions of a connection must know of each other here. With `HALF` those of the whole program do.
  struct flow f = {.conn = a & HALF ? 0 : conn, .way = a, .pid = bpf_get_current_pid_tgid() >> 32};
  __s64 *had, zero = 0, more = -MORE;
  unsigned char begin[5] = {};
  bool sealed;
  if (!(c.root = root()))
    return 0;
  if (!(a & OPENED) && c.n >= sizeof(begin))
    bpf_probe_read_user(begin, sizeof(begin), (void *)c.at);
  sealed = begin[0] >= 0x14 && begin[0] <= 0x17 && begin[1] == 3;
  had = bpf_map_lookup_elem(&copied, &f);
  if (!had) {
    bpf_map_update_elem(&copied, &f, &zero, BPF_ANY);
    if (!(had = bpf_map_lookup_elem(&copied, &f)))
      return 0;
  }
  // An agent talks to its model for hours over one connection: each question and each answer counts anew.
  if (a & OPENED) {
    struct flow other = {.conn = f.conn, .way = a ^ RECEIVED, .pid = f.pid};
    bpf_map_delete_elem(&copied, &other);
  } else if (!(a & RECEIVED) && begin[0] == 'P' && begin[1] == 'O' && begin[2] == 'S' && begin[3] == 'T' && begin[4] == ' ') {
    struct flow answer = {.conn = conn, .way = RECEIVED, .pid = f.pid};
    *had = 0;
    bpf_map_update_elem(&copied, &answer, &more, BPF_ANY);
  }
  if (*had >= LOOK(a))
    c.n = 0;
  *had += c.n;
  bpf_loop(sealed ? 4 : QUESTION / (PIECE - ADDRESS) + 1, copy_piece, &c, 0);
  return 0;
}

static __always_inline int copy(__u32 a, __u64 conn, struct sock *k, void *name, unsigned long at, __u64 n, __u64 all) {
  struct call c = {.conn = conn, .k = (__u64)k, .name = (__u64)name, .at = at, .n = n, .all = all, .a = a};
  return copy_call(&c);
}

// The place of a closed connection is given to the next one, which starts to count anew.
static __always_inline void forget(__u64 conn, __u32 way) {
  struct flow f = {.conn = conn, .way = way, .pid = bpf_get_current_pid_tgid() >> 32};
  bpf_map_delete_elem(&copied, &f);
  f.way |= RECEIVED;
  bpf_map_delete_elem(&copied, &f);
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *s, struct sockaddr *a, int n) {
  if (root())
    forget((__u64)BPF_CORE_READ(s, sk), 0);
  return net(K_CONNECT, s, a, n);
}

static __always_inline bool internet(struct sock *k) {
  __u16 family = BPF_CORE_READ(k, __sk_common.skc_family);
  return family == 2 || family == 10;
}

// One part of what a message is made of: its address in the program, and its length.
static __always_inline __u64 part(struct msghdr *m, __u32 i, unsigned long *at) {
  __u8 type = BPF_CORE_READ(m, msg_iter.iter_type);
  __u64 off = i ? 0 : BPF_CORE_READ(m, msg_iter.iov_offset), n;
  const struct iovec *v = BPF_CORE_READ(m, msg_iter.kvec);
  if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
      type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
    *at = (unsigned long)v + off;
    return i ? 0 : BPF_CORE_READ(m, msg_iter.count);
  }
  if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC) || i >= BPF_CORE_READ(m, msg_iter.nr_segs))
    return 0;
  *at = (unsigned long)BPF_CORE_READ(v + i, iov_base) + off;
  n = BPF_CORE_READ(v + i, iov_len);
  return n > off ? n - off : 0;
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_sent, struct socket *s, struct msghdr *m, int n) {
  struct sock *k = BPF_CORE_READ(s, sk);
  void *name = BPF_CORE_READ(m, msg_name);
  if (!root() || !internet(k))
    return 0;
  for (__u32 i = 0; i < 3; i++) {
    unsigned long at = 0;
    __u64 l = part(m, i, &at);
    if (!l && i)
      break;
    copy(0, (__u64)k, k, name, at, l, i ? 0 : n);
  }
  return 0;
}

SEC("fentry/security_socket_recvmsg")
int BPF_PROG(on_receive, struct socket *s, struct msghdr *m, int n, int flags) {
  struct sock *k = BPF_CORE_READ(s, sk);
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)k};
  unsigned long at = 0;
  // 2 is a look ahead: the same bytes are received again.
  if (!root() || !internet(k) || flags & 2 || !part(m, 0, &at))
    return 0;
  w.at = at;
  bpf_map_update_elem(&receiving, &id, &w, BPF_ANY);
  return 0;
}

SEC("fexit/sock_recvmsg")
int BPF_PROG(on_received, struct socket *s, struct msghdr *m, int flags, int n) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting *w = bpf_map_lookup_elem(&receiving, &id);
  if (!w)
    return 0;
  if (n > 0)
    copy(RECEIVED, w->conn, (struct sock *)w->conn, 0, w->at, n, n);
  bpf_map_delete_elem(&receiving, &id);
  return 0;
}

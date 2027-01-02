// SPDX-License-Identifier: GPL-2.0
// What encrypting libraries are given and give back, read inside the program. A part of agent-audit.bpf.c.
// Libraries that encrypt take the text from the program: read it there.
SEC("uprobe")
int BPF_KPROBE(tls_write, void *conn, void *at, __u64 n) {
  n &= 0xffffffff;
  return n ? copy(OPENED, (__u64)conn, 0, 0, (unsigned long)at, n, n) : 0;
}
static __always_inline int over(__u64 conn) {
  __u32 r = root();
  struct data *e;
  if (!r)
    return 0;
  forget(conn, OPENED);
  if (!(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, K_DATA, r);
  e->h.a = OPENED | OVER;
  e->h.ino = conn;
  e->h.size = 0;
  __builtin_memset(e->address, 0, ADDRESS);
  e->h.len = ADDRESS;
  bpf_ringbuf_submit(e, 0);
  return 0;
}
SEC("uprobe")
int BPF_KPROBE(tls_over, void *conn) { return over((__u64)conn); }
SEC("uprobe")
int BPF_KPROBE(tls_read, void *conn, void *at, __u64 n, void *got) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)conn, .at = (__u64)at};
  if (root())
    bpf_map_update_elem(&opening, &id, &w, BPF_ANY);
  return 0;
}
SEC("uprobe")
int BPF_KPROBE(tls_read_ex, void *conn, void *at, __u64 n, void *got) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)conn, .at = (__u64)at, .got = (__u64)got};
  if (root())
    bpf_map_update_elem(&opening, &id, &w, BPF_ANY);
  return 0;
}
SEC("uretprobe")
int BPF_KRETPROBE(tls_read_done, int r) {
  __u64 id = bpf_get_current_pid_tgid(), n = 0;
  struct waiting *w = bpf_map_lookup_elem(&opening, &id);
  if (!w)
    return 0;
  if (r > 0 && w->got)
    bpf_probe_read_user(&n, sizeof(n), (void *)w->got);
  else if (r > 0)
    n = r;
  if (n)
    copy(OPENED | RECEIVED, w->conn, 0, 0, w->at, n, n);
  bpf_map_delete_elem(&opening, &id);
  return 0;
}

// Programs with AWS-LC and no functions of its own around it (rustls, so most in Rust, such as Codex) are read where each
// message of a connection is sealed and opened: agent-audit-core::aead finds the functions. They are of a library for any
// encryption, so what is no message of TLS is left alone. What is encrypted together with a message says that, and what
// is in it: version 1.3 always writes "text" (0x17) there and puts the real kind after the text. A connection has a key
// for each direction, so these are two connections here, and `Wire` finds which belong together.
#if defined(__TARGET_ARCH_x86)
#define ARG_5(c) ((c)->r8)
#define ARG_6(c) ((c)->r9)
#define ARG_7(c) on_stack(c, 1)
#define ARG_8(c) on_stack(c, 2)
#define ARG_9(c) on_stack(c, 3)
#define ARG_10(c) on_stack(c, 4)
#define ARG_12(c) on_stack(c, 6)
#define ARG_13(c) on_stack(c, 7)
#else
#define ARG_5(c) (((struct user_pt_regs *)(c))->regs[4])
#define ARG_6(c) (((struct user_pt_regs *)(c))->regs[5])
#define ARG_7(c) (((struct user_pt_regs *)(c))->regs[6])
#define ARG_8(c) (((struct user_pt_regs *)(c))->regs[7])
#define ARG_9(c) on_stack(c, 0)
#define ARG_10(c) on_stack(c, 1)
#define ARG_12(c) on_stack(c, 3)
#define ARG_13(c) on_stack(c, 4)
#endif
static __always_inline __u64 on_stack(struct pt_regs *c, int i) {
  __u64 v = 0;
  bpf_probe_read_user(&v, sizeof(v), (void *)(PT_REGS_SP(c) + i * 8));
  return v;
}

#define TEXT 0x17
#define ALERT 0x15
// What kind of message it is; `inner`: that is after the text. 0: no message of TLS.
static __always_inline __u8 kind_of(__u64 with, __u64 long_, bool *inner) {
  __u8 b[13] = {};
  *inner = long_ == 5;
  if (long_ == 5) {
    if (bpf_probe_read_user(b, 5, (void *)with) || b[0] != TEXT || b[1] != 3 || b[2] != 3)
      return 0;
    return TEXT;
  }
  // Its number, its kind, the version and how long it is.
  if (long_ != 13 || bpf_probe_read_user(b, 13, (void *)with) || b[9] != 3 || b[10] != 3)
    return 0;
  return b[8];
}
struct end {
  __u64 at, n;
  __u32 kind;
};
static long shorten(__u32 i, void *of) {
  struct end *e = of;
  __u8 b = 0;
  if (!e->n || bpf_probe_read_user(&b, 1, (void *)(e->at + e->n - 1)))
    return 1;
  e->n--;
  e->kind = b;
  return b != 0;
}
// The kind after the text. There can be zeros behind it, to hide how long the text is.
static __always_inline void to_end(struct end *e) {
  e->kind = 0;
  bpf_loop(16385, shorten, e, 0);
}
// A key is used for one direction of one connection. Its place in memory is given to the next one, but the part of the
// number used once that does not change (`nonce`) comes from the connection.
static __always_inline __u64 key_of(__u64 key, __u64 nonce) {
  __u32 fixed = 0;
  bpf_probe_read_user(&fixed, sizeof(fixed), (void *)nonce);
  return (__u64)fixed << 32 | (key & 0xffffffff);
}

static __always_inline int seal(__u64 key, __u64 nonce, __u64 at, __u64 n, __u64 with, __u64 with_n) {
  struct end e = {.at = at, .n = n};
  bool inner;
  if (!root() || !(e.kind = kind_of(with, with_n, &inner)))
    return 0;
  if (inner)
    to_end(&e);
  // The program says goodbye.
  if (e.kind == ALERT)
    return over(key_of(key, nonce));
  if (e.kind != TEXT || !e.n)
    return 0;
  return copy(OPENED | HALF, key_of(key, nonce), 0, 0, at, e.n, e.n);
}
SEC("uprobe")
int aead_seal(struct pt_regs *c) {
  return seal(PT_REGS_PARM1(c), ARG_5(c), ARG_7(c), ARG_8(c), ARG_9(c), ARG_10(c));
}
SEC("uprobe")
int aead_seal_scatter(struct pt_regs *c) {
  return seal(PT_REGS_PARM1(c), ARG_6(c), ARG_8(c), ARG_9(c), ARG_12(c), ARG_13(c));
}

struct unsealing {
  __u64 conn, at, got, n;
  __u32 inner;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct unsealing);
} unsealing SEC(".maps");

static __always_inline int unseal(struct unsealing *u, __u64 key, __u64 nonce, __u64 with, __u64 with_n) {
  __u64 id = bpf_get_current_pid_tgid();
  bool inner;
  if (!root() || kind_of(with, with_n, &inner) != TEXT)
    return 0;
  u->conn = key_of(key, nonce);
  u->inner = inner;
  // `open` may call `open_gather` for the same message: the first one counts.
  bpf_map_update_elem(&unsealing, &id, u, u->got ? BPF_ANY : BPF_NOEXIST);
  return 0;
}
SEC("uprobe")
int aead_open(struct pt_regs *c) {
  struct unsealing u = {.at = PT_REGS_PARM2(c), .got = PT_REGS_PARM3(c)};
  return unseal(&u, PT_REGS_PARM1(c), ARG_5(c), ARG_9(c), ARG_10(c));
}
SEC("uprobe")
int aead_open_gather(struct pt_regs *c) {
  struct unsealing u = {.at = PT_REGS_PARM2(c), .n = ARG_6(c)};
  return unseal(&u, PT_REGS_PARM1(c), PT_REGS_PARM3(c), ARG_9(c), ARG_10(c));
}
static __always_inline int unsealed(int worked, bool whole) {
  __u64 id = bpf_get_current_pid_tgid();
  struct unsealing *u = bpf_map_lookup_elem(&unsealing, &id);
  struct end e = {.kind = TEXT};
  // `open_gather` inside `open`, which is not done yet.
  if (!u || (u->got && !whole))
    return 0;
  e.at = u->at;
  e.n = u->n;
  if (u->got)
    bpf_probe_read_user(&e.n, sizeof(e.n), (void *)u->got);
  if (worked == 1 && u->inner)
    to_end(&e);
  if (worked == 1 && e.kind == TEXT && e.n)
    copy(OPENED | RECEIVED | HALF, u->conn, 0, 0, e.at, e.n, e.n);
  bpf_map_delete_elem(&unsealing, &id);
  return 0;
}
SEC("uretprobe")
int BPF_KRETPROBE(aead_open_done, int worked) { return unsealed(worked, true); }
SEC("uretprobe")
int BPF_KRETPROBE(aead_open_gather_done, int worked) { return unsealed(worked, false); }

// Programs in Go bring their own encryption. Go passes values in registers of its own choice, and moves its stacks, so
// a return is seen at the instruction itself and never by a changed return address. `GO_SELF` is the goroutine: it can
// go on in another thread.
#if defined(__TARGET_ARCH_x86)
#define GO_1(c) ((c)->rax)
#define GO_2(c) ((c)->rbx)
#define GO_3(c) ((c)->rcx)
#define GO_SELF(c) ((c)->r14)
#else
#define GO_1(c) (((struct user_pt_regs *)(c))->regs[0])
#define GO_2(c) (((struct user_pt_regs *)(c))->regs[1])
#define GO_3(c) (((struct user_pt_regs *)(c))->regs[2])
#define GO_SELF(c) (((struct user_pt_regs *)(c))->regs[28])
#endif
struct goroutine {
  __u64 self, pid;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct goroutine);
  __type(value, struct waiting);
} going SEC(".maps");

SEC("uprobe")
int go_write(struct pt_regs *c) {
  __u64 n = GO_3(c) & 0xffffffff;
  return n ? copy(OPENED, GO_1(c), 0, 0, GO_2(c), n, n) : 0;
}
SEC("uprobe")
int go_over(struct pt_regs *c) { return over(GO_1(c)); }
SEC("uprobe")
int go_read(struct pt_regs *c) {
  struct goroutine g = {.self = GO_SELF(c), .pid = bpf_get_current_pid_tgid() >> 32};
  struct waiting w = {.conn = GO_1(c), .at = GO_2(c)};
  if (root())
    bpf_map_update_elem(&going, &g, &w, BPF_ANY);
  return 0;
}
SEC("uprobe")
int go_read_done(struct pt_regs *c) {
  struct goroutine g = {.self = GO_SELF(c), .pid = bpf_get_current_pid_tgid() >> 32};
  struct waiting *w = bpf_map_lookup_elem(&going, &g);
  __s64 n = GO_1(c);
  if (!w)
    return 0;
  if (n > 0) {
    n &= 0xffffffff;
    copy(OPENED | RECEIVED, w->conn, 0, 0, w->at, n, n);
  }
  bpf_map_delete_elem(&going, &g);
  return 0;
}
